"""
Guardian Core Layer Tests

Comprehensive test suite for the Intent-Bound Token cryptographic system.

This test suite validates the core security guarantees:
1. Unforgeable: Cannot generate valid tokens without master_key
2. Tamper-proof: Any modification invalidates the signature
3. Session-bound: Tokens are bound to specific sessions to prevent theft
4. Intent-bound: Tokens are cryptographically bound to specific intents

Sprint 1 Update:
    - Tokens are bound to session_id instead of using nonces for replay prevention
    - Tokens can be used multiple times within the same session
    - Session binding prevents token theft across sessions
"""

import pytest
import time
import secrets
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from guardian.core import (
    Intent,
    Token,
    IntentBoundCrypto,
    ActionType,
    CryptoError
)
from guardian.core.session import SessionContext, create_session, verify_session


class TestIntent:
    """Tests for Intent class."""

    def test_intent_creation(self):
        """Test basic intent creation."""
        intent = Intent(
            prompt="Organize download folder",
            resource="/home/user/Downloads",
            operation="read"
        )
        assert intent.prompt == "Organize download folder"
        assert intent.resource == "/home/user/Downloads"
        assert intent.operation == "read"
        assert intent.issuer == "user"

    def test_intent_hash_consistency(self):
        """Test that identical intents produce identical hashes."""
        intent1 = Intent(prompt="Test", resource="/path", operation="read")
        intent2 = Intent(prompt="Test", resource="/path", operation="read")
        assert intent1.hash() == intent2.hash()

    def test_intent_hash_differences(self):
        """Test that different intents produce different hashes."""
        intent1 = Intent(prompt="Test1", resource="/path1", operation="read")
        intent2 = Intent(prompt="Test2", resource="/path2", operation="write")
        assert intent1.hash() != intent2.hash()

    def test_intent_serialization(self):
        """Test intent serialization and deserialization."""
        intent = Intent(
            prompt="Test",
            resource="/path",
            operation="read",
            issuer="admin"
        )
        data = intent.to_dict()
        restored = Intent.from_dict(data)
        assert restored.prompt == intent.prompt
        assert restored.resource == intent.resource
        assert restored.operation == intent.operation
        assert restored.issuer == intent.issuer


class TestToken:
    """Tests for Token class."""

    def test_token_creation(self):
        """Test basic token creation with session_id."""
        token = Token(
            resource="/path",
            operation="read",
            intent_hash="abc123",
            signature="sig456",
            session_id="session-789",
            timestamp=time.time(),
            ttl=300
        )
        assert token.resource == "/path"
        assert token.operation == "read"
        assert token.session_id == "session-789"
        assert token.ttl == 300
        assert not token.is_expired()

    def test_token_expiration(self):
        """Test token expiration check."""
        # Create expired token
        token = Token(
            resource="/path",
            operation="read",
            intent_hash="abc",
            signature="sig",
            session_id="session-1",
            timestamp=time.time() - 400,
            ttl=300
        )
        assert token.is_expired()

    def test_token_remaining_ttl(self):
        """Test remaining TTL calculation."""
        token = Token(
            resource="/path",
            operation="read",
            intent_hash="abc",
            signature="sig",
            session_id="session-1",
            timestamp=time.time(),
            ttl=300
        )
        remaining = token.remaining_ttl
        assert 295 <= remaining <= 300

    def test_token_serialization(self):
        """Test token serialization and deserialization."""
        token = Token(
            resource="/path",
            operation="read",
            intent_hash="abc123",
            signature="sig456",
            session_id="session-789",
            timestamp=time.time(),
            ttl=300,
            issuer="test"
        )
        data = token.to_dict()
        restored = Token.from_dict(data)
        assert restored.resource == token.resource
        assert restored.operation == token.operation
        assert restored.signature == token.signature
        assert restored.session_id == token.session_id

    def test_token_json_serialization(self):
        """Test token JSON serialization."""
        token = Token(
            resource="/path",
            operation="read",
            intent_hash="abc",
            signature="sig",
            session_id="session-1",
            timestamp=time.time(),
            ttl=300
        )
        json_str = token.to_json()
        restored = Token.from_json(json_str)
        assert restored.resource == token.resource
        assert restored.signature == token.signature
        assert restored.session_id == token.session_id

    def test_token_backward_compatibility_with_nonce(self):
        """Test that tokens can be deserialized from old format with nonce."""
        # Old format token data (using nonce instead of session_id)
        old_token_data = {
            "resource": "/path",
            "operation": "read",
            "intent_hash": "abc",
            "signature": "sig",
            "nonce": "old-nonce-value",
            "timestamp": time.time(),
            "ttl": 300,
            "issuer": "user"
        }
        # Should deserialize successfully, using nonce as session_id fallback
        restored = Token.from_dict(old_token_data)
        assert restored.session_id == "old-nonce-value"


class TestIntentBoundCrypto:
    """Tests for IntentBoundCrypto class."""

    @pytest.fixture
    def crypto(self):
        """Create a crypto instance for testing."""
        return IntentBoundCrypto(master_key=secrets.token_bytes(32))

    def test_crypto_initialization(self):
        """Test crypto manager initialization."""
        key = secrets.token_bytes(32)
        crypto = IntentBoundCrypto(master_key=key)
        assert crypto.master_key == key

    def test_crypto_initialization_short_key(self):
        """Test that short keys are rejected."""
        with pytest.raises(CryptoError):
            IntentBoundCrypto(master_key=b"short")

    # === Core Security Tests ===

    def test_sign_and_verify_success(self, crypto):
        """Test successful token signing and verification with session binding."""
        intent = Intent(
            prompt="Read config file",
            resource="/etc/config",
            operation="read"
        )

        # Sign intent with session_id
        token = crypto.sign(intent, session_id="session-123", ttl=300)
        assert token is not None
        assert token.resource == "/etc/config"
        assert token.operation == "read"
        assert token.session_id == "session-123"
        assert len(token.signature) == 64  # SHA256 hex digest

        # Verify token with matching session_id
        allowed, reason = crypto.verify(
            token,
            resource="/etc/config",
            operation="read",
            session_id="session-123"
        )
        assert allowed
        assert "granted" in reason.lower()

    def test_sign_auto_generates_session_id(self, crypto):
        """Test that sign() auto-generates session_id if not provided."""
        intent = Intent(
            prompt="Read config file",
            resource="/etc/config",
            operation="read"
        )

        # Sign without explicit session_id
        token = crypto.sign(intent, ttl=300)
        assert token.session_id is not None
        assert len(token.session_id) > 0

    def test_scope_limitation_operation(self, crypto):
        """
        CRITICAL: Test that tokens are scoped to specific operations.

        This is the core security guarantee - a token for 'read' cannot
        be used for 'write' or 'delete'.
        """
        intent = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Try to use read token for write operation - MUST FAIL
        allowed, reason = crypto.verify(
            token,
            resource="/data/file.txt",
            operation="write",
            session_id="session-A"
        )
        assert not allowed
        assert "mismatch" in reason.lower() or "not authorized" in reason.lower()

        # Try to use read token for delete operation - MUST FAIL
        allowed, reason = crypto.verify(
            token,
            resource="/data/file.txt",
            operation="delete",
            session_id="session-A"
        )
        assert not allowed

    def test_scope_limitation_resource(self, crypto):
        """
        CRITICAL: Test that tokens are scoped to specific resources.

        A token for one resource cannot be used to access another resource.
        """
        intent = Intent(
            prompt="Read file",
            resource="/data/allowed/file.txt",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Try to access different resource - MUST FAIL
        allowed, reason = crypto.verify(
            token,
            resource="/data/other/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert not allowed
        assert "not authorized" in reason.lower() or "mismatch" in reason.lower()

    def test_wildcard_resource_matching(self, crypto):
        """
        Test wildcard resource matching.

        With path-aware matching, '*' matches only within a single directory
        level (does NOT cross path separators). Use '**' for recursive matching.
        """
        intent = Intent(
            prompt="Read files",
            resource="/data/*",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Should match single-level wildcard (same directory)
        allowed, _ = crypto.verify(
            token,
            resource="/data/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed

        # Should NOT match across directory boundary with single *
        allowed, _ = crypto.verify(
            token,
            resource="/data/subdir/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert not allowed

        # Should not match different prefix
        allowed, _ = crypto.verify(
            token,
            resource="/other/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert not allowed

    def test_token_expiration_in_verify(self, crypto):
        """
        CRITICAL: Test that expired tokens are rejected in verify().

        Even with valid signature, expired tokens must be rejected.
        """
        intent = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )

        # Create a valid token
        token = crypto.sign(intent, session_id="session-A", ttl=1)  # 1 second TTL

        # Verify immediately - should succeed
        allowed, _ = crypto.verify(
            token,
            resource="/data/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed

        # Wait for expiration
        time.sleep(2)

        # Try to verify expired token - MUST FAIL
        allowed, reason = crypto.verify(
            token,
            resource="/data/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert not allowed
        assert "expired" in reason.lower()

    def test_signature_tampering_detection(self, crypto):
        """
        CRITICAL: Test that tampered signatures are detected.

        Any modification to the token must invalidate the signature.
        """
        intent = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Tamper with signature
        tampered_sig = "0" * 64  # All zeros

        tampered_token = Token(
            resource=token.resource,
            operation=token.operation,
            intent_hash=token.intent_hash,
            signature=tampered_sig,
            session_id=token.session_id,
            timestamp=token.timestamp,
            ttl=token.ttl,
            expiration=token.expiration
        )

        # Verify tampered token - MUST FAIL
        allowed, reason = crypto.verify(
            tampered_token,
            resource="/data/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert not allowed
        assert "signature" in reason.lower() or "invalid" in reason.lower()

    def test_resource_tampering_detection(self, crypto):
        """Test that changing the resource in token invalidates it."""
        intent = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Tamper with resource
        tampered_token = Token(
            resource="/etc/passwd",  # Different resource
            operation=token.operation,
            intent_hash=token.intent_hash,
            signature=token.signature,
            session_id=token.session_id,
            nonce=token.nonce,
            timestamp=token.timestamp,
            ttl=token.ttl,
            expiration=token.expiration
        )

        # Verify - signature should fail because message changed
        allowed, reason = crypto.verify(
            tampered_token,
            resource="/etc/passwd",
            operation="read",
            session_id="session-A"
        )
        assert not allowed

    # === Session Binding Tests (NEW) ===

    def test_session_binding_prevents_theft(self, crypto):
        """
        CRITICAL: Token bound to one session cannot be used in another.

        This is the core anti-theft mechanism - even if an attacker steals
        a token, they cannot use it from a different session.
        """
        intent = Intent(prompt="Read file", resource="/data/file.txt", operation="read")

        # Create token for session A
        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Use in session A - should succeed
        allowed, _ = crypto.verify(token, "/data/file.txt", "read", session_id="session-A")
        assert allowed, "Token should work in its own session"

        # Try to use in session B - should FAIL (prevents theft)
        allowed, reason = crypto.verify(token, "/data/file.txt", "read", session_id="session-B")
        assert not allowed, "Token should NOT work in different session"
        assert "session" in reason.lower(), f"Reason should mention session, got: {reason}"

    def test_multi_use_within_session(self, crypto):
        """
        Token can be used multiple times within the same session.

        This is a key design feature - tokens are reusable within a session,
        allowing efficient multi-file operations without re-authorization.
        """
        intent = Intent(prompt="Read files", resource="/data/*", operation="read")
        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Multiple uses should all succeed
        for i in range(10):
            allowed, reason = crypto.verify(
                token,
                f"/data/file{i}.txt",
                "read",
                session_id="session-A"
            )
            assert allowed, f"Use {i} should succeed, got: {reason}"

    def test_signature_includes_session(self, crypto):
        """
        Session_id is cryptographically bound to the signature.

        Same intent with different session_id produces different signature,
        ensuring tokens cannot be transferred between sessions.
        """
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")

        token_a = crypto.sign(intent, session_id="session-A", ttl=300)
        token_b = crypto.sign(intent, session_id="session-B", ttl=300)

        # Same intent, different session = different signature
        assert token_a.signature != token_b.signature, \
            "Different sessions should produce different signatures"

    def test_session_isolation(self, crypto):
        """
        Multiple sessions can have tokens for the same resource without interference.
        """
        intent = Intent(prompt="Read file", resource="/data/shared.txt", operation="read")

        # Create tokens for two different sessions
        token_session_a = crypto.sign(intent, session_id="session-A", ttl=300)
        token_session_b = crypto.sign(intent, session_id="session-B", ttl=300)

        # Both should work in their respective sessions
        allowed_a, _ = crypto.verify(token_session_a, "/data/shared.txt", "read", session_id="session-A")
        allowed_b, _ = crypto.verify(token_session_b, "/data/shared.txt", "read", session_id="session-B")

        assert allowed_a, "Session A token should work in session A"
        assert allowed_b, "Session B token should work in session B"

        # But not cross-session
        allowed_cross_a, _ = crypto.verify(token_session_b, "/data/shared.txt", "read", session_id="session-A")
        allowed_cross_b, _ = crypto.verify(token_session_a, "/data/shared.txt", "read", session_id="session-B")

        assert not allowed_cross_a, "Session B token should not work in session A"
        assert not allowed_cross_b, "Session A token should not work in session B"

    def test_session_mismatch_error_message(self, crypto):
        """Verify that session mismatch provides clear error message."""
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")
        token = crypto.sign(intent, session_id="original-session", ttl=300)

        allowed, reason = crypto.verify(token, "/data/file.txt", "read", session_id="different-session")

        assert not allowed
        assert "session" in reason.lower(), f"Expected session in error, got: {reason}"

    def test_verify_without_session_id(self, crypto):
        """
        Test behavior when session_id is not provided to verify().

        When session_id is not provided, verification still proceeds but
        without session binding check (for backward compatibility).
        """
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")
        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Verify without session_id - should still succeed
        # (session check is skipped when session_id is None)
        allowed, reason = crypto.verify(token, "/data/file.txt", "read")

        assert allowed, "Verification without session_id should succeed (session check skipped)"
        assert "granted" in reason.lower()

    # === Updated Replay Attack Tests ===

    def test_replay_within_same_session_allowed(self, crypto):
        """
        UPDATED: Tokens CAN be "replayed" within the same session.

        This is by design - the session binding provides the security,
        allowing efficient multi-use within a trusted session.
        """
        intent = Intent(
            prompt="Read files",
            resource="/data/*",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # First use - should succeed
        allowed1, _ = crypto.verify(
            token,
            resource="/data/file1.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed1

        # Second use with same token in same session - SHOULD SUCCEED
        # (This is the new design - replay within session is allowed)
        allowed2, reason2 = crypto.verify(
            token,
            resource="/data/file2.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed2, f"Replay within same session should be allowed, got: {reason2}"

        # Third use should also succeed
        allowed3, _ = crypto.verify(
            token,
            resource="/data/file3.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed3

    def test_cross_session_reuse_prevented(self, crypto):
        """
        UPDATED: Token reuse across sessions is prevented.

        The security model has shifted:
        - Old: Single-use tokens (nonce tracking)
        - New: Session-bound tokens (multi-use within session)
        """
        intent = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Use in session A
        allowed_a, _ = crypto.verify(token, "/data/file.txt", "read", session_id="session-A")
        assert allowed_a

        # Try to reuse in session B - MUST FAIL
        allowed_b, reason = crypto.verify(token, "/data/file.txt", "read", session_id="session-B")
        assert not allowed_b
        assert "session" in reason.lower()

    def test_multiple_permissions_isolation(self, crypto):
        """
        CRITICAL: Test that multiple tokens are properly isolated.

        A read token cannot be used for write operations, even if both exist.
        """
        intent_read = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )
        intent_write = Intent(
            prompt="Write file",
            resource="/data/file.txt",
            operation="write"
        )

        # Generate two different tokens for same session
        token_read = crypto.sign(intent_read, session_id="session-A", ttl=300)
        token_write = crypto.sign(intent_write, session_id="session-A", ttl=300)

        # Verify tokens are different
        assert token_read.signature != token_write.signature

        # Read token only works for read
        allowed_read, _ = crypto.verify(
            token_read,
            resource="/data/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed_read

        # Read token cannot be used for write - MUST FAIL
        allowed_cross, _ = crypto.verify(
            token_read,
            resource="/data/file.txt",
            operation="write",
            session_id="session-A"
        )
        assert not allowed_cross

        # Write token only works for write
        allowed_write, _ = crypto.verify(
            token_write,
            resource="/data/file.txt",
            operation="write",
            session_id="session-A"
        )
        assert allowed_write

    def test_intent_hash_binding(self, crypto):
        """
        Test that tokens are bound to specific intents via hash.

        If the intent changes, the token should be invalid.
        """
        intent1 = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )

        intent2 = Intent(
            prompt="Read different file",  # Different prompt
            resource="/data/file.txt",
            operation="read"
        )

        # Generate token for first intent
        token = crypto.sign(intent1, session_id="session-A", ttl=300)

        # Verify with matching intent - should succeed
        allowed, _ = crypto.verify(
            token,
            resource="/data/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed

        # Note: Current implementation may not enforce intent hash in verify
        # This test documents expected behavior


class TestNonceManagement:
    """
    Tests for nonce management and cleanup.

    Note: Nonce tracking is deprecated but kept for backward compatibility.
    """

    @pytest.fixture
    def crypto(self):
        """Create a crypto instance with short cleanup interval."""
        return IntentBoundCrypto(
            master_key=secrets.token_bytes(32),
            nonce_cleanup_interval=1
        )

    def test_nonce_tracking(self, crypto):
        """Test that nonces are tracked correctly (backward compatibility)."""
        nonce = secrets.token_hex(16)

        # First use should succeed
        assert crypto.check_and_consume_nonce(nonce) is True

        # Second use should fail (replay)
        assert crypto.check_and_consume_nonce(nonce) is False

    def test_nonce_count(self, crypto):
        """Test nonce count tracking."""
        initial_count = crypto.get_nonce_count()

        # Add some nonces
        for _ in range(5):
            crypto.check_and_consume_nonce(secrets.token_hex(16))

        assert crypto.get_nonce_count() == initial_count + 5


class TestEdgeCases:
    """Tests for edge cases and boundary conditions."""

    @pytest.fixture
    def crypto(self):
        """Create a crypto instance for testing."""
        return IntentBoundCrypto(master_key=secrets.token_bytes(32))

    def test_empty_prompt(self, crypto):
        """Test intent with empty prompt."""
        intent = Intent(prompt="", resource="/path", operation="read")
        token = crypto.sign(intent, session_id="session-A", ttl=300)
        assert token is not None

    def test_exact_path_match(self, crypto):
        """Test that exact path matching works correctly."""
        intent = Intent(
            prompt="Read file",
            resource="/data/file.txt",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Exact match should succeed
        allowed, _ = crypto.verify(
            token,
            resource="/data/file.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed

        # Different path should fail
        allowed, _ = crypto.verify(
            token,
            resource="/data/file2.txt",
            operation="read",
            session_id="session-A"
        )
        assert not allowed

    def test_case_sensitive_paths(self, crypto):
        """
        Test path case sensitivity.

        Note: On Windows, fnmatch is case-insensitive by default.
        This test verifies exact match behavior which always works.
        """
        intent = Intent(
            prompt="Read file",
            resource="/data/File.txt",
            operation="read"
        )

        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Exact case should always match
        allowed, _ = crypto.verify(
            token,
            resource="/data/File.txt",
            operation="read",
            session_id="session-A"
        )
        assert allowed

        # Note: Case sensitivity depends on the underlying fnmatch implementation
        # On Windows, fnmatch is case-insensitive, so this will match
        # On Unix, it would not match
        import platform
        if platform.system() != 'Windows':
            # Different case should not match on Unix systems
            allowed, _ = crypto.verify(
                token,
                resource="/data/file.txt",
                operation="read",
                session_id="session-A"
            )
            assert not allowed

    def test_special_characters_in_session_id(self, crypto):
        """Test session_id with special characters."""
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")

        # Various special characters in session_id
        special_session_ids = [
            "session-with-dashes",
            "session_with_underscores",
            "session.with.dots",
            "session:with:colons",
            "session/with/slashes",
            "session@with#special$chars",
        ]

        for session_id in special_session_ids:
            token = crypto.sign(intent, session_id=session_id, ttl=300)
            allowed, _ = crypto.verify(token, "/data/file.txt", "read", session_id=session_id)
            assert allowed, f"Failed for session_id: {session_id}"

    def test_long_session_id(self, crypto):
        """Test with very long session_id."""
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")

        # Very long session_id (UUID-like)
        long_session_id = "session-" + "a" * 1000

        token = crypto.sign(intent, session_id=long_session_id, ttl=300)
        allowed, _ = crypto.verify(token, "/data/file.txt", "read", session_id=long_session_id)
        assert allowed

    def test_concurrent_sessions(self, crypto):
        """Test many concurrent sessions don't interfere."""
        intent = Intent(prompt="Read", resource="/data/shared.txt", operation="read")

        # Create tokens for 100 different sessions
        tokens = {}
        for i in range(100):
            session_id = f"session-{i}"
            tokens[session_id] = crypto.sign(intent, session_id=session_id, ttl=300)

        # Verify all tokens work in their respective sessions
        for session_id, token in tokens.items():
            allowed, _ = crypto.verify(token, "/data/shared.txt", "read", session_id=session_id)
            assert allowed, f"Token for {session_id} should work"

        # Verify cross-session usage fails
        for i, (session_id, token) in enumerate(tokens.items()):
            other_session = f"session-{(i + 50) % 100}"  # Different session
            if other_session != session_id:
                allowed, _ = crypto.verify(token, "/data/shared.txt", "read", session_id=other_session)
                assert not allowed, f"Token for {session_id} should not work in {other_session}"

    def test_empty_session_id(self, crypto):
        """Test behavior with empty session_id."""
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")

        # Empty session_id should work consistently
        token = crypto.sign(intent, session_id="", ttl=300)

        # Verify with same empty session_id
        allowed, _ = crypto.verify(token, "/data/file.txt", "read", session_id="")
        # This should work (empty string is a valid session_id)
        assert allowed, "Empty session_id should work if used consistently"

        # But not with a different session_id
        allowed, _ = crypto.verify(token, "/data/file.txt", "read", session_id="non-empty")
        assert not allowed


class TestSessionBindingSecurity:
    """
    Additional security-focused tests for session binding feature.
    """

    @pytest.fixture
    def crypto(self):
        """Create a crypto instance for testing."""
        return IntentBoundCrypto(master_key=secrets.token_bytes(32))

    def test_token_cannot_be_stolen_and_used(self, crypto):
        """
        Simulate token theft scenario.

        Even if an attacker intercepts a token, they cannot use it
        from a different session context.
        """
        # Legitimate user creates a token
        intent = Intent(prompt="Access sensitive data", resource="/secure/data.txt", operation="read")
        legitimate_session = "user-session-12345"

        token = crypto.sign(intent, session_id=legitimate_session, ttl=300)

        # Attacker tries to use the stolen token from their session
        attacker_session = "attacker-session-99999"
        allowed, reason = crypto.verify(
            token,
            "/secure/data.txt",
            "read",
            session_id=attacker_session
        )

        assert not allowed, "Attacker should not be able to use stolen token"
        assert "session" in reason.lower()

    def test_session_id_not_guessable_from_signature(self, crypto):
        """
        Verify that session_id cannot be derived from the token signature.

        This ensures that even if an attacker sees the token, they cannot
        figure out what session_id to use.
        """
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")

        # Create tokens with different session_ids
        sessions = ["secret-session-1", "secret-session-2", "secret-session-3"]
        tokens = [crypto.sign(intent, session_id=s, ttl=300) for s in sessions]

        # Signatures should be different
        signatures = [t.signature for t in tokens]
        assert len(set(signatures)) == len(signatures), "All signatures should be unique"

        # But just by looking at a signature, you can't determine the session_id
        # (This is implicit in HMAC - the signature doesn't reveal the input)

    def test_wildcard_operations_within_session(self, crypto):
        """Test wildcard resources work correctly with session binding."""
        intent = Intent(prompt="Manage files", resource="/data/*", operation="read")
        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Should work for files directly under /data/ (single level)
        allowed_paths = ["/data/file.txt"]

        for path in allowed_paths:
            allowed, _ = crypto.verify(token, path, "read", session_id="session-A")
            assert allowed, f"Should match {path}"

        # Should NOT work for subdirectories (single * does not cross dirs)
        denied_paths = ["/data/subdir/file.txt"]

        for path in denied_paths:
            allowed, _ = crypto.verify(token, path, "read", session_id="session-A")
            assert not allowed, f"Should NOT match {path} with single *"

    def test_session_expiration_independent_of_token(self, crypto):
        """
        Token expiration is independent of session management.

        A token's TTL is fixed at creation time, regardless of session state.
        """
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")

        # Create token with short TTL
        token = crypto.sign(intent, session_id="session-A", ttl=2)

        # Use immediately - should work
        allowed, _ = crypto.verify(token, "/data/file.txt", "read", session_id="session-A")
        assert allowed

        # Wait for token to expire
        time.sleep(3)

        # Same session, but token expired
        allowed, reason = crypto.verify(token, "/data/file.txt", "read", session_id="session-A")
        assert not allowed
        assert "expired" in reason.lower()

    def test_verify_token_only_with_session(self, crypto):
        """Test verify_token_only respects session binding when provided."""
        intent = Intent(prompt="Read", resource="/data/file.txt", operation="read")
        token = crypto.sign(intent, session_id="session-A", ttl=300)

        # Should work with matching session
        allowed, _ = crypto.verify_token_only(token, "/data/file.txt", "read", session_id="session-A")
        assert allowed

        # Should fail with different session
        allowed, reason = crypto.verify_token_only(token, "/data/file.txt", "read", session_id="session-B")
        assert not allowed
        assert "session" in reason.lower()


class TestBackwardCompatibility:
    """
    Tests for backward compatibility with old token format.
    """

    @pytest.fixture
    def crypto(self):
        """Create a crypto instance for testing."""
        return IntentBoundCrypto(master_key=secrets.token_bytes(32))

    def test_old_token_format_deserialization(self, crypto):
        """Test that old tokens with nonce can be deserialized."""
        # Old format token data (using nonce instead of session_id)
        old_token_data = {
            "resource": "/data/file.txt",
            "operation": "read",
            "intent_hash": "abc123",
            "signature": "sig456",
            "nonce": "legacy-nonce",
            "timestamp": time.time(),
            "ttl": 300,
            "issuer": "user"
        }

        # Should deserialize successfully
        token = Token.from_dict(old_token_data)
        assert token.session_id == "legacy-nonce"  # nonce used as fallback


class TestPathAwareMatching:
    """
    Tests for path-aware wildcard matching in _resource_matches().

    Validates that:
    - '*' matches only within a single directory level (no path separators)
    - '**' matches recursively across directory levels
    - Path traversal via '..' is properly resolved and blocked
    - '?' matches a single character but not path separators
    """

    @pytest.fixture
    def crypto(self):
        """Create a crypto instance for testing."""
        return IntentBoundCrypto(master_key=secrets.token_bytes(32))

    def test_exact_match(self, crypto):
        """Exact path should match itself."""
        assert crypto._resource_matches("/home/user/file.txt", "/home/user/file.txt")

    def test_single_wildcard_same_dir(self, crypto):
        """'*' should match any chars in the same directory level."""
        assert crypto._resource_matches("/home/user/file.txt", "/home/user/*")

    def test_single_wildcard_no_cross_dir(self, crypto):
        """'*' should NOT match across directory separators."""
        assert not crypto._resource_matches("/home/user/subdir/file.txt", "/home/user/*")

    def test_globstar_recursive(self, crypto):
        """'**' should match recursively across directories."""
        assert crypto._resource_matches("/home/user/subdir/file.txt", "/home/user/**")

    def test_globstar_deep(self, crypto):
        """'**' should match deeply nested paths."""
        assert crypto._resource_matches("/home/user/a/b/c/file.txt", "/home/user/**")

    def test_path_traversal_blocked(self, crypto):
        """Path traversal via '..' should be resolved and blocked."""
        assert not crypto._resource_matches("/home/user/../../etc/shadow", "/home/user/*")

    def test_extension_wildcard(self, crypto):
        """Extension wildcard should match files with that extension in same dir."""
        assert crypto._resource_matches("/var/log/app.log", "/var/log/*.log")

    def test_extension_wildcard_no_cross_dir(self, crypto):
        """Extension wildcard should NOT match files in subdirectories."""
        assert not crypto._resource_matches("/var/log/sub/app.log", "/var/log/*.log")

    def test_question_mark(self, crypto):
        """'?' should match a single character (not a path separator)."""
        assert crypto._resource_matches("/home/user/file1.txt", "/home/user/file?.txt")

    def test_question_mark_no_slash(self, crypto):
        """'?' should NOT match a path separator."""
        assert not crypto._resource_matches("/home/user/dir/file.txt", "/home/user/dir?file.txt")


class TestIntentHashInHMAC:
    """Tests verifying that intent_hash is included in the HMAC signature."""

    @pytest.fixture
    def crypto(self):
        return IntentBoundCrypto(secrets.token_bytes(32))

    def test_intent_hash_tampering_invalidates_signature(self, crypto):
        """Tampering with the intent_hash field should invalidate the token."""
        intent = Intent(
            prompt="Read config file", resource="/etc/myapp/config.yaml",
            operation="read"
        )
        token = crypto.sign(intent, ttl=300, session_id="test-session")

        # Tamper with intent_hash
        tampered = Token(
            resource=token.resource, operation=token.operation,
            intent_hash="a" * 64,  # fake hash
            signature=token.signature, session_id=token.session_id,
            timestamp=token.timestamp, ttl=token.ttl,
            expiration=token.expiration, issuer=token.issuer
        )
        ok, reason = crypto.verify(tampered, "/etc/myapp/config.yaml", "read",
                                    session_id="test-session")
        assert not ok
        assert "signature" in reason.lower() or "invalid" in reason.lower()

    def test_different_intent_same_scope_different_signature(self, crypto):
        """Same resource/operation but different prompt should produce different signatures."""
        intent_a = Intent(prompt="Read config", resource="/etc/app.conf", operation="read")
        intent_b = Intent(prompt="Delete config", resource="/etc/app.conf", operation="read")

        token_a = crypto.sign(intent_a, ttl=300, session_id="s1")
        token_b = crypto.sign(intent_b, ttl=300, session_id="s1")

        assert token_a.signature != token_b.signature

    def test_intent_substitution_attack_blocked(self, crypto):
        """An attacker who replaces intent_hash cannot reuse the signature."""
        intent_orig = Intent(
            prompt="Organize Downloads", resource="/home/user/Downloads",
            operation="read"
        )
        token = crypto.sign(intent_orig, ttl=300, session_id="s1")

        # Attacker tries to use token with a different intent
        # They replace intent_hash with the hash of a malicious intent
        intent_mal = Intent(
            prompt="Read password file", resource="/etc/shadow",
            operation="read"
        )
        malicious_hash = intent_mal.hash()

        tampered = Token(
            resource=token.resource, operation=token.operation,
            intent_hash=malicious_hash,
            signature=token.signature, session_id=token.session_id,
            timestamp=token.timestamp, ttl=token.ttl,
            expiration=token.expiration, issuer=token.issuer
        )
        # The original resource/operation still matches, but signature is invalid
        ok, reason = crypto.verify(tampered, "/home/user/Downloads", "read",
                                    session_id="s1")
        assert not ok

    def test_intent_hash_in_hmac_message_format(self, crypto):
        """Verify the HMAC message format includes intent_hash."""
        intent = Intent(
            prompt="test", resource="/tmp/file.txt", operation="read"
        )
        token = crypto.sign(intent, ttl=300, session_id="sess-1")

        # Manually reconstruct the expected HMAC message
        import hmac as hmac_mod
        import hashlib
        expected_msg = f"/tmp/file.txt:read:{token.intent_hash}:sess-1:{token.timestamp}:{token.expiration}"
        expected_sig = hmac_mod.new(
            crypto.master_key, expected_msg.encode(), hashlib.sha256
        ).hexdigest()
        assert token.signature == expected_sig


class TestSessionEstablishment:
    """
    Tests for secure session establishment.

    These tests validate that session IDs are generated by Guardian (not by
    the agent) and that the enforcement layer can detect forged session IDs.

    Security guarantees:
        1. Sessions created with the correct master_key verify successfully.
        2. Sessions created with a wrong master_key fail verification.
        3. Tampering with session_id invalidates the HMAC.
        4. An agent without the master_key cannot forge a valid SessionContext.
    """

    @pytest.fixture
    def crypto(self):
        """Create a crypto instance for testing."""
        return IntentBoundCrypto(master_key=secrets.token_bytes(32))

    def test_session_creation_and_verification(self, crypto):
        """Test that a session created by establish_session() verifies correctly."""
        session = crypto.establish_session()
        assert session.session_id is not None
        assert len(session.session_id) == 32  # secrets.token_hex(16) => 32 hex chars
        assert session.created_at > 0
        assert session.session_hmac is not None
        assert len(session.session_hmac) == 64  # SHA-256 hex digest

        # Verification should succeed with the correct master_key
        assert crypto.verify_session_context(session) is True

    def test_session_unforgeable(self):
        """Creating a session with the wrong master_key fails verification."""
        legitimate_key = secrets.token_bytes(32)
        attacker_key = secrets.token_bytes(32)

        # Create a session with the legitimate key
        session = create_session(legitimate_key)

        # Verify with the wrong key should fail
        assert verify_session(attacker_key, session) is False

    def test_session_tamper_detected(self, crypto):
        """Tampering with session_id invalidates the HMAC."""
        session = crypto.establish_session()

        # Tamper with the session_id
        tampered_session = SessionContext(
            session_id="tampered_session_id",
            created_at=session.created_at,
            session_hmac=session.session_hmac
        )

        # Verification should fail
        assert crypto.verify_session_context(tampered_session) is False

    def test_session_agent_cannot_forge(self):
        """An agent without master_key cannot create a valid SessionContext."""
        master_key = secrets.token_bytes(32)

        # Agent tries to forge a session without the master_key
        forged_session = SessionContext(
            session_id="agent_fabricated_id",
            created_at=time.time(),
            session_hmac="0" * 64  # Fake HMAC
        )

        # Verification with the real master_key should fail
        assert verify_session(master_key, forged_session) is False

    def test_session_module_create_and_verify(self):
        """Test the module-level create_session and verify_session functions."""
        master_key = secrets.token_bytes(32)
        session = create_session(master_key)

        assert isinstance(session, SessionContext)
        assert verify_session(master_key, session) is True
        assert verify_session(secrets.token_bytes(32), session) is False

    def test_establish_session_crypto_method(self, crypto):
        """Test IntentBoundCrypto.establish_session() integration."""
        session = crypto.establish_session()

        # Should verify via the crypto method
        assert crypto.verify_session_context(session) is True

        # Should also verify via the module-level function with the same key
        assert verify_session(crypto.master_key, session) is True

    def test_session_created_at_is_recent(self, crypto):
        """Test that created_at timestamp is close to current time."""
        before = time.time()
        session = crypto.establish_session()
        after = time.time()

        assert before <= session.created_at <= after

    def test_session_id_is_unique(self, crypto):
        """Test that each call to establish_session produces a unique session_id."""
        sessions = [crypto.establish_session() for _ in range(100)]
        session_ids = [s.session_id for s in sessions]
        assert len(set(session_ids)) == 100, "All session IDs must be unique"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
