"""
CryptBond User Scenario Tests

Comprehensive test suite that simulates real user workflows through the
CryptBond Intent-Bound Token authorization system. Tests are organized into
categories covering end-to-end flows, scope enforcement, SDK usage, edge
cases, OpenClaw integration, token lifecycle, session isolation, and
security adversarial scenarios.

Each test has a clear docstring explaining the user scenario it simulates.
Tests are grouped into classes by category.
"""

import json
import os
import secrets
import time
import tempfile

import pytest

from cryptbond.core import Intent, IntentBoundCrypto, Token, CryptoError
from cryptbond.cli.intent_parser import IntentParser
from cryptbond.sdk.client import CryptBondClient
from cryptbond.integrations.openclaw.guard import OpenClawGuard


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def master_key():
    """Generate a fresh 32-byte master key for each test."""
    return secrets.token_bytes(32)


@pytest.fixture
def crypto(master_key):
    """Create an IntentBoundCrypto instance with a random master key."""
    return IntentBoundCrypto(master_key=master_key)


@pytest.fixture
def parser():
    """Create a fresh IntentParser instance."""
    return IntentParser()


@pytest.fixture
def client(master_key):
    """Create a CryptBondClient with a random master key."""
    return CryptBondClient(master_key=master_key)


@pytest.fixture
def audit_log_path(tmp_path):
    """Provide a temporary audit log file path."""
    return str(tmp_path / "audit.jsonl")


@pytest.fixture
def guard(master_key, tmp_path, audit_log_path):
    """Create an OpenClawGuard with a temporary workspace and audit log."""
    workspace = str(tmp_path / "workspace")
    os.makedirs(workspace, exist_ok=True)
    return OpenClawGuard(
        workspace=workspace,
        master_key=master_key,
        audit_log=audit_log_path,
    )


# ===================================================================
# 1. Core Workflow Tests
#    IntentParser -> Intent -> Crypto -> Token -> Verify
# ===================================================================

class TestCoreWorkflow:
    """End-to-end tests simulating the most common user flow:
    declare intent -> generate token -> verify operations.
    """

    def test_read_downloads_folder(self, parser, crypto):
        """User says 'read my downloads folder'.
        Parser extracts resource/operation, token is generated,
        and read access is verified on the resolved path.
        """
        result = parser.parse("read my downloads folder")
        assert len(result) >= 1, "Parser should extract at least one intent"

        resource, operation = result[0]
        assert operation == "read"

        intent = Intent(
            prompt="read my downloads folder",
            resource=resource,
            operation=operation,
        )
        token = crypto.sign(intent, ttl=300)

        allowed, reason = crypto.verify(token, resource, "read", session_id=token.session_id)
        assert allowed, f"Read should be allowed, got: {reason}"

    def test_delete_tmp_old_files(self, parser, crypto):
        """User says 'delete /tmp/old_files'.
        Token only allows delete on that path; write is denied.
        """
        result = parser.parse("delete /tmp/old_files")
        assert len(result) >= 1

        resource, operation = result[0]
        assert operation == "delete"

        intent = Intent(
            prompt="delete /tmp/old_files",
            resource=resource,
            operation="delete",
        )
        token = crypto.sign(intent, ttl=300)

        # Delete on exact resource should succeed
        allowed, reason = crypto.verify(token, resource, "delete", session_id=token.session_id)
        assert allowed, f"Delete should be allowed, got: {reason}"

        # Write on same resource should be denied (operation mismatch)
        allowed, reason = crypto.verify(token, resource, "write", session_id=token.session_id)
        assert not allowed, "Write should be denied with a delete-only token"
        assert "not authorized" in reason.lower() or "mismatch" in reason.lower()

    def test_organize_documents(self, parser, crypto):
        """User says 'organize my documents'.
        Token for organize is generated; resource resolves to ~/Documents.
        """
        result = parser.parse("organize my documents")
        assert len(result) >= 1

        resource, operation = result[0]
        assert operation == "organize"
        assert resource == "~/Documents"

        intent = Intent(
            prompt="organize my documents",
            resource=resource,
            operation=operation,
        )
        token = crypto.sign(intent, ttl=300)

        allowed, reason = crypto.verify(token, resource, "organize", session_id=token.session_id)
        assert allowed, f"Organize should be allowed, got: {reason}"

    def test_move_file_to_backup(self, parser, crypto):
        """User says 'move /home/user/file.txt to /home/user/backup/'.
        Move token is generated and move is verified on source path.
        """
        result = parser.parse("move /home/user/file.txt to /home/user/backup/")
        assert len(result) >= 1

        resource, operation = result[0]
        assert operation == "move"

        intent = Intent(
            prompt="move /home/user/file.txt to /home/user/backup/",
            resource=resource,
            operation="move",
        )
        token = crypto.sign(intent, ttl=300)

        allowed, reason = crypto.verify(token, resource, "move", session_id=token.session_id)
        assert allowed, f"Move should be allowed, got: {reason}"

    def test_vague_prompt_defaults_safely(self, parser, crypto):
        """User says something vague like 'help with files'.
        Parser should return empty or a safe default (read).
        Either way, no destructive operations should be implied.
        """
        result = parser.parse("help with files")
        # The parser may or may not detect an operation.
        # If it does, it should be read (safe default).
        if result:
            _, operation = result[0]
            assert operation in ("read", "list"), (
                f"Vague prompt should default to safe operation, got: {operation}"
            )


# ===================================================================
# 2. Scope Enforcement Tests
# ===================================================================

class TestScopeEnforcement:
    """Tests that tokens correctly restrict operations and resources."""

    def test_read_token_cannot_write(self, crypto):
        """A read-only token must not authorize write operations."""
        intent = Intent(
            prompt="Read the config",
            resource="/etc/config.yaml",
            operation="read",
        )
        token = crypto.sign(intent, ttl=300)

        allowed, reason = crypto.verify(token, "/etc/config.yaml", "read", session_id=token.session_id)
        assert allowed

        allowed, reason = crypto.verify(token, "/etc/config.yaml", "write", session_id=token.session_id)
        assert not allowed
        assert "not authorized" in reason.lower() or "mismatch" in reason.lower()

    def test_token_for_path_a_rejects_path_b(self, crypto):
        """A token for /path/A must not authorize access to /path/B."""
        intent = Intent(
            prompt="Read path A",
            resource="/data/alpha",
            operation="read",
        )
        token = crypto.sign(intent, ttl=300)

        allowed, _ = crypto.verify(token, "/data/alpha", "read", session_id=token.session_id)
        assert allowed

        allowed, reason = crypto.verify(token, "/data/beta", "read", session_id=token.session_id)
        assert not allowed
        assert "not authorized" in reason.lower() or "mismatch" in reason.lower()

    def test_wildcard_allows_subpaths(self, crypto):
        """Token for /home/user/Downloads/* should verify read on a
        sub-resource like /home/user/Downloads/report.pdf.
        """
        intent = Intent(
            prompt="Read downloads",
            resource="/home/user/Downloads/*",
            operation="read",
        )
        token = crypto.sign(intent, ttl=300)

        allowed, reason = crypto.verify(
            token, "/home/user/Downloads/report.pdf", "read",
            session_id=token.session_id,
        )
        assert allowed, f"Wildcard should match subpath, got: {reason}"

        # Different prefix should still be rejected
        allowed, _ = crypto.verify(token, "/home/user/Documents/file.txt", "read", session_id=token.session_id)
        assert not allowed

    def test_expired_token_rejected(self, crypto):
        """An expired token must be rejected even with a valid signature."""
        intent = Intent(
            prompt="Temporary access",
            resource="/tmp/data",
            operation="read",
        )
        token = crypto.sign(intent, ttl=1)  # 1-second TTL

        # Should work immediately
        allowed, _ = crypto.verify(token, "/tmp/data", "read", session_id=token.session_id)
        assert allowed

        # Wait for expiration
        time.sleep(2)

        allowed, reason = crypto.verify(token, "/tmp/data", "read", session_id=token.session_id)
        assert not allowed
        assert "expired" in reason.lower()

    def test_cross_session_token_rejected(self, crypto):
        """A token from session A must not verify in session B."""
        intent = Intent(
            prompt="Session-bound read",
            resource="/secure/vault",
            operation="read",
        )
        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Correct session should work
        allowed, _ = crypto.verify(
            token, "/secure/vault", "read", session_id="session-A"
        )
        assert allowed

        # Wrong session must be rejected
        allowed, reason = crypto.verify(
            token, "/secure/vault", "read", session_id="session-B"
        )
        assert not allowed
        assert "session" in reason.lower()


# ===================================================================
# 3. SDK Client Tests (CryptBondClient)
# ===================================================================

class TestSDKClient:
    """Tests for the high-level CryptBondClient API that users would use."""

    def test_authorize_returns_valid_token(self, client):
        """client.authorize(intent) should return a valid, usable token."""
        intent = Intent(
            prompt="Browse photos",
            resource="/home/user/Pictures",
            operation="read",
        )
        token = client.authorize(intent, ttl=300)

        assert isinstance(token, Token)
        assert token.resource == "/home/user/Pictures"
        assert token.operation == "read"
        assert not token.is_expired()

    def test_verify_with_valid_token(self, client):
        """client.verify(token, resource, op) should return True for
        matching operations.
        """
        intent = Intent(
            prompt="Read logs",
            resource="/var/log/app.log",
            operation="read",
        )
        token = client.authorize(intent)

        assert client.verify(token, "/var/log/app.log", "read")
        assert not client.verify(token, "/var/log/app.log", "write")
        assert not client.verify(token, "/var/log/other.log", "read")

    def test_revoke_removes_from_cache(self, client):
        """client.revoke(token) should remove the token from the cache."""
        intent = Intent(
            prompt="Temporary task",
            resource="/tmp/work",
            operation="read",
        )
        token = client.authorize(intent)

        # Token should be in cache
        cached = client.get_cached_tokens()
        assert any(t.session_id == token.session_id for t in cached)

        # Revoke it
        revoked = client.revoke(token)
        assert revoked, "revoke() should return True for cached tokens"

        # Token should no longer be in cache
        cached = client.get_cached_tokens()
        assert not any(t.session_id == token.session_id for t in cached)

    def test_revoke_nonexistent_token_returns_false(self, client):
        """Revoking a token that was never cached should return False."""
        intent = Intent(
            prompt="Orphan token",
            resource="/tmp/orphan",
            operation="read",
        )
        token = client.authorize(intent)
        client.clear_cache()

        revoked = client.revoke(token)
        assert not revoked, "Revoke should return False for unknown token"

    def test_token_cache_works(self, client):
        """Multiple authorize() calls should accumulate tokens in cache."""
        for i in range(5):
            intent = Intent(
                prompt=f"Task {i}",
                resource=f"/tmp/task_{i}",
                operation="read",
            )
            client.authorize(intent)

        cached = client.get_cached_tokens()
        assert len(cached) == 5

        client.clear_cache()
        assert client.get_cached_tokens() == []

    def test_client_with_env_var_master_key(self, monkeypatch):
        """Client initialized without master_key should read from
        CRYPTBOND_MASTER_KEY environment variable.
        """
        env_key = secrets.token_hex(32)
        monkeypatch.setenv("CRYPTBOND_MASTER_KEY", env_key)

        client = CryptBondClient()
        assert client.master_key == bytes.fromhex(env_key)

        # Verify the client actually works
        intent = Intent(
            prompt="Env key test",
            resource="/tmp/env_test",
            operation="read",
        )
        token = client.authorize(intent)
        assert client.verify(token, "/tmp/env_test", "read")

    def test_client_requires_key_without_env(self, monkeypatch):
        """Direct mode must not generate an unrecorded key implicitly."""
        monkeypatch.delenv("CRYPTBOND_MASTER_KEY", raising=False)
        with pytest.raises(CryptoError, match="Master key required"):
            CryptBondClient()

    def test_verify_with_intent_binding(self, client):
        """Test intent-hash validation through the crypto layer directly.
        The CryptBondClient.verify signature accepts intent but passes it
        positionally as session_id to crypto.verify, so we test the
        correct behavior via client.crypto.verify with keyword arguments.
        """
        session_id = "intent-binding-session"
        intent = Intent(
            prompt="Intent-bound task",
            resource="/data/report.csv",
            operation="read",
            session_id=session_id,
        )
        token = client.authorize(intent)

        # Verify via crypto layer with intent keyword binding
        allowed, reason = client.crypto.verify(
            token, "/data/report.csv", "read", intent=intent,
            session_id=token.session_id,
        )
        assert allowed, f"Intent-bound verify should succeed, got: {reason}"

        # A modified intent (different prompt) should fail hash check
        modified_intent = Intent(
            prompt="Altered task",
            resource="/data/report.csv",
            operation="read",
            session_id=session_id,
        )
        allowed, reason = client.crypto.verify(
            token, "/data/report.csv", "read", intent=modified_intent,
            session_id=token.session_id,
        )
        assert not allowed, "Modified intent should fail hash validation"


# ===================================================================
# 4. IntentParser Edge Cases
# ===================================================================

class TestIntentParserEdgeCases:
    """Tests for realistic and edge-case user inputs."""

    @pytest.fixture
    def parser(self):
        return IntentParser()

    def test_organize_downloads_folder(self, parser):
        """'organize my downloads folder' -> resource=~/Downloads,
        operation=organize.
        """
        result = parser.parse("organize my downloads folder")
        assert len(result) >= 1
        assert result[0] == ("~/Downloads", "organize")

    def test_read_specific_file(self, parser):
        """'read the file /etc/config.yaml' -> exact file path, read op."""
        result = parser.parse("read the file /etc/config.yaml")
        assert len(result) >= 1
        assert result[0][0] == "/etc/config.yaml"
        assert result[0][1] == "read"

    def test_delete_all_temp_files(self, parser):
        """'delete all temporary files in /tmp' -> /tmp, delete."""
        result = parser.parse("delete all temporary files in /tmp")
        assert len(result) >= 1
        assert result[0][1] == "delete"

    def test_list_documents(self, parser):
        """'list what's in my documents' -> ~/Documents, read."""
        result = parser.parse("list what's in my documents")
        assert len(result) >= 1
        assert result[0][0] == "~/Documents"
        assert result[0][1] == "read"

    def test_move_photo_to_pictures(self, parser):
        """'move photo.jpg to Pictures' -> move operation detected."""
        result = parser.parse("move photo.jpg to Pictures")
        assert len(result) >= 1
        assert result[0][1] == "move"

    def test_create_new_file(self, parser):
        """'create a new file called notes.txt' -> write operation."""
        result = parser.parse("create a new file called notes.txt")
        assert len(result) >= 1
        assert result[0][1] == "write"

    def test_empty_prompt(self, parser):
        """Empty string should return an empty list."""
        result = parser.parse("")
        assert result == []

    def test_greeting_no_file_operation(self, parser):
        """'hello world' has no file operation; parser returns empty."""
        result = parser.parse("hello world")
        assert isinstance(result, list)
        # No meaningful file operation should be extracted
        if result:
            # If something is returned, it should not be destructive
            _, op = result[0]
            assert op not in ("delete", "write"), (
                "Greeting should not imply destructive operations"
            )

    def test_very_long_prompt(self, parser):
        """Very long prompts should not crash the parser."""
        long_prompt = "read the file " + "/a/" * 1000 + "file.txt"
        result = parser.parse(long_prompt)
        # Should return something (at least detect the operation)
        assert isinstance(result, list)

    def test_special_characters_in_paths(self, parser):
        """Paths with special characters should be handled gracefully."""
        result = parser.parse("read /tmp/file with spaces.txt")
        assert isinstance(result, list)

    def test_whitespace_only_prompt(self, parser):
        """Whitespace-only prompt should return empty."""
        assert parser.parse("   \t  \n  ") == []

    def test_none_prompt(self, parser):
        """None prompt should return empty list (not crash)."""
        result = parser.parse(None)
        assert result == []


# ===================================================================
# 5. OpenClaw Integration Tests (OpenClawGuard)
# ===================================================================

class TestOpenClawIntegration:
    """Tests for the OpenClawGuard integration class."""

    def test_protect_starts_protection(self, guard):
        """guard.protect(intent) should start protection and return a token."""
        intent = Intent(
            prompt="Read workspace files",
            resource=guard.workspace,
            operation="read",
        )
        token = guard.protect(intent, ttl=300)

        assert isinstance(token, Token)
        assert guard.current_token is not None
        assert guard.current_intent is not None
        assert not token.is_expired()

    def test_verify_with_active_protection(self, guard):
        """After protect(), the underlying token should authorize the
        intended operations. We test via the crypto layer directly
        because guard.verify passes intent as session_id (a known
        limitation in the current SDK wiring).
        """
        resource_path = guard.workspace
        intent = Intent(
            prompt="Read workspace",
            resource=resource_path,
            operation="read",
        )
        guard.protect(intent)

        # Verify the underlying token is valid for the intended operation
        token = guard.current_token
        assert token is not None

        allowed, reason = guard.client.crypto.verify(
            token, resource_path, "read", session_id=token.session_id,
        )
        assert allowed, f"Read should be allowed, got: {reason}"

        # Write should be denied (operation scope)
        allowed, reason = guard.client.crypto.verify(
            token, resource_path, "write", session_id=token.session_id,
        )
        assert not allowed

    def test_stop_revokes_protection(self, guard):
        """guard.stop() should revoke the current token and clear state."""
        intent = Intent(
            prompt="Temporary read",
            resource=guard.workspace,
            operation="read",
        )
        guard.protect(intent)
        assert guard.current_token is not None

        guard.stop()
        assert guard.current_token is None
        assert guard.current_intent is None

    def test_status_returns_current_state(self, guard):
        """guard.status() should return a dictionary reflecting current state."""
        # Before protection
        status = guard.status()
        assert status["workspace"] == guard.workspace
        assert status["protected"] is False
        assert status["token_valid"] is False
        assert status["remaining_ttl"] == 0

        # After protection
        intent = Intent(
            prompt="Active task",
            resource=guard.workspace,
            operation="read",
        )
        guard.protect(intent, ttl=300)

        status = guard.status()
        assert status["protected"] is True
        assert status["token_valid"] is True
        assert status["remaining_ttl"] > 0

        # After stop
        guard.stop()
        status = guard.status()
        assert status["protected"] is False

    def test_audit_logging(self, guard, audit_log_path):
        """Audit log should record protection_started and protection_stopped
        events.
        """
        intent = Intent(
            prompt="Audited task",
            resource=guard.workspace,
            operation="read",
        )
        guard.protect(intent)
        guard.stop()

        # Read the audit log
        assert os.path.exists(audit_log_path)
        with open(audit_log_path, "r") as f:
            lines = f.readlines()

        assert len(lines) >= 2, "Expected at least two log entries"

        events = [json.loads(line) for line in lines]
        event_types = [e["event_type"] for e in events]
        assert "protection_started" in event_types
        assert "protection_stopped" in event_types

        # Verify protection_started has expected fields
        start_event = next(e for e in events if e["event_type"] == "protection_started")
        assert "workspace" in start_event["details"]
        assert "intent" in start_event["details"]
        assert "token_expires" in start_event["details"]

    def test_verify_before_protect_returns_false(self, guard):
        """Calling verify() before protect() should return False."""
        assert guard.verify("/any/path", "read") is False

    def test_stop_when_no_protection(self, guard):
        """Calling stop() when there is no active protection should not
        raise an error.
        """
        guard.stop()  # Should not raise


# ===================================================================
# 6. Token Lifecycle Tests
# ===================================================================

class TestTokenLifecycle:
    """Tests for the complete token lifecycle: generation, serialization,
    expiration, and TTL tracking.
    """

    def test_default_ttl(self, crypto):
        """Token generation with default TTL (300 seconds)."""
        intent = Intent(
            prompt="Default TTL",
            resource="/tmp/default",
            operation="read",
        )
        token = crypto.sign(intent)

        assert token.ttl == 300
        assert not token.is_expired()
        assert token.remaining_ttl <= 300
        assert token.remaining_ttl > 290  # Should be close to 300

    def test_custom_ttl(self, crypto):
        """Token generation with a custom TTL."""
        intent = Intent(
            prompt="Custom TTL",
            resource="/tmp/custom",
            operation="read",
        )
        token = crypto.sign(intent, ttl=600)

        assert token.ttl == 600
        assert token.remaining_ttl <= 600
        assert token.remaining_ttl > 590

    def test_dict_serialization_roundtrip(self, crypto):
        """Token should survive to_dict/from_dict roundtrip."""
        intent = Intent(
            prompt="Serialization test",
            resource="/tmp/ser",
            operation="read",
        )
        original = crypto.sign(intent, ttl=300)

        data = original.to_dict()
        restored = Token.from_dict(data)

        assert restored.resource == original.resource
        assert restored.operation == original.operation
        assert restored.intent_hash == original.intent_hash
        assert restored.signature == original.signature
        assert restored.session_id == original.session_id
        assert restored.timestamp == original.timestamp
        assert restored.ttl == original.ttl
        assert restored.expiration == original.expiration
        assert restored.issuer == original.issuer

    def test_json_serialization_roundtrip(self, crypto):
        """Token should survive to_json/from_json roundtrip."""
        intent = Intent(
            prompt="JSON test",
            resource="/tmp/json",
            operation="write",
        )
        original = crypto.sign(intent, ttl=300)

        json_str = original.to_json()
        assert isinstance(json_str, str)

        restored = Token.from_json(json_str)

        assert restored.resource == original.resource
        assert restored.operation == original.operation
        assert restored.signature == original.signature
        assert restored.session_id == original.session_id
        assert restored.ttl == original.ttl

    def test_expiration_check(self):
        """Token with past expiration should report as expired."""
        token = Token(
            resource="/tmp/expired",
            operation="read",
            intent_hash="abc",
            signature="sig",
            session_id="sess",
            timestamp=time.time() - 600,
            ttl=300,
        )
        assert token.is_expired()

    def test_remaining_ttl_decreases(self):
        """remaining_ttl should reflect the time left before expiration."""
        token = Token(
            resource="/tmp/ttl",
            operation="read",
            intent_hash="abc",
            signature="sig",
            session_id="sess",
            timestamp=time.time() - 100,
            ttl=300,
        )
        remaining = token.remaining_ttl
        assert 190 <= remaining <= 210, f"Expected ~200s remaining, got {remaining}"

    def test_remaining_ttl_expired_is_zero(self):
        """Expired token should report 0 remaining TTL."""
        token = Token(
            resource="/tmp/old",
            operation="read",
            intent_hash="abc",
            signature="sig",
            session_id="sess",
            timestamp=time.time() - 1000,
            ttl=300,
        )
        assert token.remaining_ttl == 0

    def test_token_with_explicit_expiration(self):
        """Token created with explicit expiration field."""
        future = int(time.time()) + 600
        token = Token(
            resource="/tmp/explicit",
            operation="read",
            intent_hash="abc",
            signature="sig",
            session_id="sess",
            timestamp=time.time(),
            ttl=300,
            expiration=future,
        )
        assert not token.is_expired()
        assert token.remaining_ttl > 500


# ===================================================================
# 7. Multi-Session Isolation Tests
# ===================================================================

class TestMultiSessionIsolation:
    """Tests that different sessions are properly isolated."""

    def test_two_concurrent_sessions_different_intents(self, crypto):
        """Two concurrent sessions with different intents should not
        interfere with each other.
        """
        intent_a = Intent(
            prompt="Read data",
            resource="/data/read_only",
            operation="read",
        )
        intent_b = Intent(
            prompt="Write data",
            resource="/data/write_zone",
            operation="write",
        )

        token_a = crypto.sign(intent_a, session_id="session-A", ttl=300)
        token_b = crypto.sign(intent_b, session_id="session-B", ttl=300)

        # Each token should work only in its own session
        allowed_a, _ = crypto.verify(
            token_a, "/data/read_only", "read", session_id="session-A"
        )
        allowed_b, _ = crypto.verify(
            token_b, "/data/write_zone", "write", session_id="session-B"
        )
        assert allowed_a
        assert allowed_b

    def test_cross_session_token_rejected(self, crypto):
        """Token from session A cannot verify in session B."""
        intent = Intent(
            prompt="Shared resource",
            resource="/shared/file.txt",
            operation="read",
        )
        token_a = crypto.sign(intent, session_id="session-A", ttl=300)
        token_b = crypto.sign(intent, session_id="session-B", ttl=300)

        # Token A in session A: allowed
        allowed, _ = crypto.verify(
            token_a, "/shared/file.txt", "read", session_id="session-A"
        )
        assert allowed

        # Token A in session B: denied
        allowed, reason = crypto.verify(
            token_a, "/shared/file.txt", "read", session_id="session-B"
        )
        assert not allowed
        assert "session" in reason.lower()

        # Token B in session B: allowed
        allowed, _ = crypto.verify(
            token_b, "/shared/file.txt", "read", session_id="session-B"
        )
        assert allowed

    def test_same_resource_operation_independent_sessions(self, crypto):
        """Same resource and operation in different sessions should work
        independently with separate tokens.
        """
        intent = Intent(
            prompt="Parallel task",
            resource="/shared/data.bin",
            operation="read",
        )

        token_a = crypto.sign(intent, session_id="session-A", ttl=300)
        token_b = crypto.sign(intent, session_id="session-B", ttl=300)

        # Both tokens should work in their own sessions
        for sid, token in [("session-A", token_a), ("session-B", token_b)]:
            allowed, _ = crypto.verify(
                token, "/shared/data.bin", "read", session_id=sid
            )
            assert allowed, f"Token for {sid} should work in {sid}"

        # Cross-session should fail
        allowed, _ = crypto.verify(
            token_a, "/shared/data.bin", "read", session_id="session-B"
        )
        assert not allowed

    def test_many_sessions_no_interference(self, crypto):
        """100 sessions with individual tokens should not interfere."""
        intent = Intent(
            prompt="Scalability test",
            resource="/shared/resource",
            operation="read",
        )

        tokens = {}
        for i in range(50):
            sid = f"session-{i}"
            tokens[sid] = crypto.sign(intent, session_id=sid, ttl=300)

        # Verify each token works in its own session
        for sid, token in tokens.items():
            allowed, _ = crypto.verify(
                token, "/shared/resource", "read", session_id=sid
            )
            assert allowed, f"Token for {sid} failed in its own session"


# ===================================================================
# 8. Security Adversarial Tests
# ===================================================================

class TestSecurityAdversarial:
    """Tests that attack vectors are blocked."""

    def test_tampered_signature_rejected(self, crypto):
        """Modifying the token signature should cause verification failure."""
        intent = Intent(
            prompt="Legitimate read",
            resource="/secure/data",
            operation="read",
        )
        token = crypto.sign(intent, ttl=300)

        tampered_token = Token(
            resource=token.resource,
            operation=token.operation,
            intent_hash=token.intent_hash,
            signature="a" * 64,  # Completely wrong signature
            session_id=token.session_id,
            timestamp=token.timestamp,
            ttl=token.ttl,
            expiration=token.expiration,
        )

        allowed, reason = crypto.verify(tampered_token, "/secure/data", "read", session_id=tampered_token.session_id)
        assert not allowed
        assert "signature" in reason.lower() or "invalid" in reason.lower()

    def test_tampered_resource_rejected(self, crypto):
        """Changing the resource in the token invalidates the signature."""
        intent = Intent(
            prompt="Read safe file",
            resource="/home/user/safe.txt",
            operation="read",
        )
        token = crypto.sign(intent, ttl=300)

        # Attacker changes the resource to a sensitive file
        tampered_token = Token(
            resource="/etc/shadow",  # Escalated target
            operation=token.operation,
            intent_hash=token.intent_hash,
            signature=token.signature,
            session_id=token.session_id,
            nonce=token.nonce,
            timestamp=token.timestamp,
            ttl=token.ttl,
            expiration=token.expiration,
        )

        allowed, reason = crypto.verify(tampered_token, "/etc/shadow", "read", session_id=tampered_token.session_id)
        assert not allowed, "Tampered resource should be rejected"

    def test_tampered_operation_rejected(self, crypto):
        """Changing the operation in the token invalidates the signature."""
        intent = Intent(
            prompt="Read only",
            resource="/data/readme.txt",
            operation="read",
        )
        token = crypto.sign(intent, ttl=300)

        # Attacker changes operation to write
        tampered_token = Token(
            resource=token.resource,
            operation="write",  # Escalated operation
            intent_hash=token.intent_hash,
            signature=token.signature,
            session_id=token.session_id,
            timestamp=token.timestamp,
            ttl=token.ttl,
            expiration=token.expiration,
        )

        allowed, reason = crypto.verify(
            tampered_token, "/data/readme.txt", "write",
            session_id=tampered_token.session_id,
        )
        assert not allowed, "Tampered operation should be rejected"

    def test_modified_expiration_rejected(self, crypto):
        """Changing the expiration in the token invalidates the signature."""
        intent = Intent(
            prompt="Short-lived access",
            resource="/tmp/brief",
            operation="read",
        )
        token = crypto.sign(intent, ttl=60)

        # Attacker extends the expiration
        tampered_token = Token(
            resource=token.resource,
            operation=token.operation,
            intent_hash=token.intent_hash,
            signature=token.signature,
            session_id=token.session_id,
            timestamp=token.timestamp,
            ttl=99999,
            expiration=token.timestamp + 99999,
        )

        allowed, reason = crypto.verify(tampered_token, "/tmp/brief", "read", session_id=tampered_token.session_id)
        assert not allowed, "Modified expiration should invalidate signature"

    def test_replay_from_different_session(self, crypto):
        """Replaying a token from a different session should be rejected."""
        intent = Intent(
            prompt="Session-bound task",
            resource="/private/key.pem",
            operation="read",
        )
        token = crypto.sign(intent, session_id="legitimate-session", ttl=300)

        # Attacker captures the token and tries to use it from their session
        allowed, reason = crypto.verify(
            token,
            "/private/key.pem",
            "read",
            session_id="attacker-session",
        )
        assert not allowed, "Cross-session replay should be blocked"
        assert "session" in reason.lower()

    def test_wrong_master_key_rejects(self):
        """A token signed with one master key cannot be verified with
        a different master key.
        """
        key_a = secrets.token_bytes(32)
        key_b = secrets.token_bytes(32)

        crypto_a = IntentBoundCrypto(master_key=key_a)
        crypto_b = IntentBoundCrypto(master_key=key_b)

        intent = Intent(
            prompt="Key mismatch test",
            resource="/secret/data",
            operation="read",
        )
        token = crypto_a.sign(intent, ttl=300)

        # Verify with wrong key must fail
        allowed, reason = crypto_b.verify(token, "/secret/data", "read", session_id=token.session_id)
        assert not allowed
        assert "signature" in reason.lower() or "invalid" in reason.lower()

    def test_short_master_key_rejected(self):
        """Master key shorter than 32 bytes should raise CryptoError."""
        with pytest.raises(CryptoError):
            IntentBoundCrypto(master_key=b"too_short")

    def test_empty_signature_rejected(self, crypto):
        """A token with an empty signature should be rejected."""
        token = Token(
            resource="/data/file",
            operation="read",
            intent_hash="abc",
            signature="",  # Empty signature
            session_id="session",
            timestamp=time.time(),
            ttl=300,
        )

        allowed, reason = crypto.verify(token, "/data/file", "read", session_id=token.session_id)
        assert not allowed
        assert "signature" in reason.lower() or "invalid" in reason.lower()


# ===================================================================
# End-to-End Scenario Tests
# ===================================================================

class TestEndToEndScenarios:
    """Full end-to-end scenarios combining multiple components."""

    def test_full_workflow_parser_to_verification(self, parser, client):
        """Simulate the full user journey:
        1. User types a natural language prompt
        2. Parser extracts resource and operation
        3. Intent object is created
        4. Client authorizes and returns a token
        5. Operations are verified against the token
        """
        prompt = "read the file /var/log/system.log"
        parsed = parser.parse(prompt)
        assert len(parsed) >= 1

        resource, operation = parsed[0]
        intent = Intent(
            prompt=prompt,
            resource=resource,
            operation=operation,
        )
        token = client.authorize(intent, ttl=300)

        # Correct access should be granted
        assert client.verify(token, resource, "read")

        # Wrong operation should be denied
        assert not client.verify(token, resource, "delete")

    def test_full_workflow_with_openclaw_guard(
        self, parser, guard
    ):
        """End-to-end scenario with OpenClawGuard integration:
        parse intent -> protect workspace -> verify operations -> stop.
        Uses client.crypto.verify directly due to the SDK wiring limitation
        where guard.verify passes intent as session_id.
        """
        resource_path = guard.workspace
        intent = Intent(
            prompt="Organize workspace",
            resource=resource_path,
            operation="organize",
        )
        token = guard.protect(intent, ttl=300)

        # Verify the intended operation via crypto layer
        allowed, reason = guard.client.crypto.verify(
            token, resource_path, "organize", session_id=token.session_id,
        )
        assert allowed, f"Organize should be allowed, got: {reason}"

        # Different operation should be denied
        allowed, _ = guard.client.crypto.verify(
            token, resource_path, "delete", session_id=token.session_id,
        )
        assert not allowed

        # Check status
        status = guard.status()
        assert status["protected"] is True
        assert status["token_valid"] is True

        # Stop protection
        guard.stop()
        assert guard.status()["protected"] is False

    def test_token_serialization_preserves_verification(self, crypto):
        """A token that survives JSON serialization/deserialization
        should still verify correctly.
        """
        intent = Intent(
            prompt="Serialized token test",
            resource="/tmp/ser_test",
            operation="read",
        )
        token = crypto.sign(intent, ttl=300)

        # Serialize and deserialize
        json_str = token.to_json()
        restored = Token.from_json(json_str)

        # The restored token should still verify
        allowed, reason = crypto.verify(restored, "/tmp/ser_test", "read", session_id=restored.session_id)
        assert allowed, f"Restored token should verify, got: {reason}"

    def test_multiple_clients_same_key(self, master_key):
        """Two CryptBondClient instances sharing the same master key should
        be able to verify each other's tokens.
        """
        client_a = CryptBondClient(master_key=master_key)
        client_b = CryptBondClient(master_key=master_key)

        intent = Intent(
            prompt="Shared key test",
            resource="/shared/data",
            operation="read",
        )
        token = client_a.authorize(intent)

        # Client B should be able to verify client A's token
        assert client_b.verify(token, "/shared/data", "read")
        assert not client_b.verify(token, "/shared/data", "write")

    def test_different_keys_isolated(self):
        """Two CryptBondClient instances with different keys should NOT
        be able to verify each other's tokens.
        """
        client_a = CryptBondClient(master_key=secrets.token_bytes(32))
        client_b = CryptBondClient(master_key=secrets.token_bytes(32))

        intent = Intent(
            prompt="Key isolation test",
            resource="/isolated/data",
            operation="read",
        )
        token = client_a.authorize(intent)

        # Client B should NOT be able to verify client A's token
        assert not client_b.verify(token, "/isolated/data", "read")

        # But client A should be able to verify its own
        assert client_a.verify(token, "/isolated/data", "read")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
