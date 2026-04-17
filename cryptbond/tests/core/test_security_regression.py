"""
Security Regression Tests for CryptBond

These tests verify that known attack vectors remain blocked after code changes.
They serve as regression tests to prevent security improvements from being
accidentally reverted.
"""

import os
import sys
import time
import secrets
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

from cryptbond.core import Intent, IntentBoundCrypto, Token
from cryptbond.core.session import create_session, verify_session, DEFAULT_SESSION_TTL


class TestSessionBindingSecurity:
    """Verify session binding prevents token theft across sessions."""

    def setup_method(self):
        self.master_key = secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)

    def test_token_rejected_in_different_session(self):
        """Token issued in session-A must not work in session-B."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="session-A")

        allowed, reason = self.crypto.verify(
            token, "/data/file.txt", "read",
            session_id="session-B"
        )
        assert not allowed
        assert "mismatch" in reason.lower()

    def test_verify_requires_session_id(self):
        """verify() must require session_id parameter."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="session-A")

        with pytest.raises(TypeError):
            self.crypto.verify(token, "/data/file.txt", "read")

    def test_verify_token_only_requires_session_id(self):
        """verify_token_only() must require session_id parameter."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="session-A")

        with pytest.raises(TypeError):
            self.crypto.verify_token_only(token, "/data/file.txt", "read")


class TestTokenForgeryResistance:
    """Verify tokens cannot be forged without the master key."""

    def setup_method(self):
        self.master_key = secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)

    def test_wrong_key_token_rejected(self):
        """Token signed with wrong key must be rejected."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        # Verify with a different key
        other_crypto = IntentBoundCrypto(secrets.token_bytes(32))
        allowed, reason = other_crypto.verify(
            token, "/data/file.txt", "read",
            session_id="s1"
        )
        assert not allowed

    def test_tampered_resource_rejected(self):
        """Token with tampered resource must be rejected."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        # Tamper with resource
        tampered = Token(
            resource="/etc/shadow",
            operation=token.operation,
            intent_hash=token.intent_hash,
            signature=token.signature,
            session_id=token.session_id,
            timestamp=token.timestamp,
            ttl=token.ttl,
            expiration=token.expiration,
            issuer=token.issuer,
        )

        allowed, reason = self.crypto.verify(
            tampered, "/etc/shadow", "read",
            session_id="s1"
        )
        assert not allowed

    def test_tampered_operation_rejected(self):
        """Token with tampered operation must be rejected."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/data/file.txt", "write",
            session_id="s1"
        )
        assert not allowed

    def test_forged_signature_rejected(self):
        """Token with random signature must be rejected."""
        forged = Token(
            resource="/data/file.txt",
            operation="read",
            intent_hash="a" * 64,
            signature="f" * 64,
            session_id="s1",
            timestamp=time.time(),
            ttl=300,
            expiration=time.time() + 300,
            issuer="attacker",
        )

        allowed, reason = self.crypto.verify(
            forged, "/data/file.txt", "read",
            session_id="s1"
        )
        assert not allowed


class TestTemporalSecurity:
    """Verify time-based security properties."""

    def setup_method(self):
        self.master_key = secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)

    def test_expired_token_rejected(self):
        """Expired tokens must be rejected."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=-1, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/data/file.txt", "read",
            session_id="s1"
        )
        assert not allowed
        assert "expired" in reason.lower()

    def test_session_expiration(self):
        """Sessions must expire after DEFAULT_SESSION_TTL."""
        session = create_session(self.master_key)

        # Verify immediately - should work
        assert verify_session(self.master_key, session)

        # Verify with max_age=0 - should fail
        assert not verify_session(self.master_key, session, max_age=0)


class TestScopeLimitation:
    """Verify resource and operation scope is enforced."""

    def setup_method(self):
        self.master_key = secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)

    def test_out_of_scope_resource_rejected(self):
        """Access to resource outside token scope must be rejected."""
        intent = Intent(prompt="read", resource="/data/safe/*", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/etc/shadow", "read",
            session_id="s1"
        )
        assert not allowed

    def test_out_of_scope_operation_rejected(self):
        """Operations outside token scope must be rejected."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/data/file.txt", "delete",
            session_id="s1"
        )
        assert not allowed

    def test_wildcard_allows_subdirectory(self):
        """Wildcard pattern should allow access to subdirectory."""
        intent = Intent(prompt="read", resource="/data/**", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/data/subdir/file.txt", "read",
            session_id="s1"
        )
        assert allowed

    def test_wildcard_does_not_escape_root(self):
        """Wildcard pattern should NOT allow escaping the root."""
        intent = Intent(prompt="read", resource="/data/**", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/etc/passwd", "read",
            session_id="s1"
        )
        assert not allowed


class TestErrorInformationLeakage:
    """Verify error messages don't leak sensitive information."""

    def setup_method(self):
        self.master_key = secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)

    def test_operation_denied_no_token_details(self):
        """Operation denial must not include token contents."""
        intent = Intent(prompt="read", resource="/data/file.txt", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/data/file.txt", "write",
            session_id="s1"
        )
        assert not allowed
        # Error should not contain the actual operation from token
        assert token.operation not in reason or "Operation not authorized" == reason

    def test_resource_denied_no_token_details(self):
        """Resource denial must not include token resource path."""
        intent = Intent(prompt="read", resource="/data/safe/*", operation="read")
        token = self.crypto.sign(intent, ttl=300, session_id="s1")

        allowed, reason = self.crypto.verify(
            token, "/etc/shadow", "read",
            session_id="s1"
        )
        assert not allowed
        # Error should not contain the token's resource pattern
        assert token.resource not in reason or "Resource not authorized" == reason
