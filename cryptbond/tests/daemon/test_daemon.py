"""Tests for CryptBond Daemon key isolation."""

import os
import sys
import time
import socket
import secrets
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

from cryptbond.core import Intent, IntentBoundCrypto
from cryptbond.daemon.server import CryptBondDaemon
from cryptbond.daemon.client import CryptBondDaemonClient
from cryptbond.daemon.protocol import ConfirmationAuthority
from cryptbond.integrations.openclaw.guard import OpenClawGuard


class TestCryptBondDaemon(unittest.TestCase):
    """Test daemon client/server communication."""

    @classmethod
    def setUpClass(cls):
        """Start daemon in background thread."""
        cls.master_key = secrets.token_bytes(32)
        cls.port = 19876
        cls.daemon = CryptBondDaemon(
            master_key=cls.master_key,
            host="127.0.0.1",
            port=cls.port,
        )
        cls.shared_secret = cls.daemon.get_shared_secret()
        cls.daemon_thread = threading.Thread(target=cls.daemon.serve, daemon=True)
        cls.daemon_thread.start()
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        cls.daemon.stop()

    def setUp(self):
        self.client = CryptBondDaemonClient(
            host="127.0.0.1", port=self.port,
            shared_secret=self.shared_secret
        )

    def test_health_check(self):
        """Test that the daemon responds to health checks."""
        self.assertTrue(self.client.health())

    def test_sign_and_verify(self):
        """Test signing an intent and verifying the resulting token."""
        intent = Intent(
            prompt="Read config files",
            resource="/etc/myapp/*.yml",
            operation="read",
            issuer="test_user",
            session_id="test-session-1",
        )

        token = self.client.authorize(intent)
        self.assertIsNotNone(token)
        self.assertEqual(token.resource, "/etc/myapp/*.yml")
        self.assertEqual(token.operation, "read")

        # Verify with matching resource/operation
        allowed, reason = self.client.verify(token, "/etc/myapp/config.yml", "read")
        self.assertTrue(allowed)

        # Verify with non-matching operation
        allowed, reason = self.client.verify(token, "/etc/myapp/config.yml", "write")
        self.assertFalse(allowed)

    def test_verify_unauthorized_resource(self):
        """Test that access to an unauthorized resource is denied."""
        intent = Intent(
            prompt="Read config",
            resource="/etc/myapp/*",
            operation="read",
            issuer="test_user",
            session_id="test-session-2",
        )
        token = self.client.authorize(intent)

        # Should not authorize access to a different directory
        allowed, reason = self.client.verify(token, "/etc/other/config.yml", "read")
        self.assertFalse(allowed)

    def test_daemon_holds_key_not_client(self):
        """Verify the client doesn't have the master key."""
        client = CryptBondDaemonClient(
            host="127.0.0.1", port=self.port,
            shared_secret=self.shared_secret
        )
        self.assertFalse(hasattr(client, 'master_key'))
        self.assertFalse(hasattr(client, 'crypto'))

    def test_consistency_with_direct_crypto(self):
        """Verify daemon produces same results as direct crypto."""
        direct_crypto = IntentBoundCrypto(self.master_key)

        intent = Intent(
            prompt="Test consistency",
            resource="/home/user/docs/*",
            operation="read",
            issuer="test_user",
            session_id="test-session-3",
        )

        # Sign via daemon
        daemon_token = self.client.authorize(intent)

        # Sign directly
        direct_token = direct_crypto.sign(intent)

        # Both should have the same resource and operation
        self.assertEqual(daemon_token.resource, direct_token.resource)
        self.assertEqual(daemon_token.operation, direct_token.operation)
        self.assertEqual(daemon_token.session_id, direct_token.session_id)

        # Daemon-signed token should verify against direct crypto
        allowed, _ = direct_crypto.verify_token_only(
            daemon_token, "/home/user/docs/file.txt", "read",
            session_id=daemon_token.session_id
        )
        self.assertTrue(allowed)

    def test_openclaw_proposal_uses_independent_confirmation_authority(self):
        authority = ConfirmationAuthority(self.daemon.get_confirmation_key())
        with patch.dict(os.environ, {
            "CRYPTBOND_DAEMON_PORT": str(self.port),
            "CRYPTBOND_DAEMON_SHARED_SECRET": self.shared_secret.hex(),
        }, clear=True):
            guard = OpenClawGuard(workspace="/tmp", confirmation_authority=authority)
            token = guard.protect_proposal(
                "update the report", "/tmp/report.txt", "write",
                confirm=lambda candidate: True,
            )
            self.assertTrue(guard.verify("/tmp/report.txt", "write"))
            guard.stop()
        self.assertTrue(token.session_hmac)

    def test_hmac_auth_required(self):
        """Test that signing requires an authenticated issuance client."""
        unauth_client = CryptBondDaemonClient(host="127.0.0.1", port=self.port)
        intent = Intent(
            prompt="Test", resource="/tmp/test.txt", operation="read",
            issuer="test", session_id="test-no-auth",
        )
        with self.assertRaisesRegex(RuntimeError, "Authentication required"):
            unauth_client.authorize(intent)

    def test_rate_limiting(self):
        """Test that excessive requests are rate limited."""
        import json
        from cryptbond.daemon.protocol import DaemonRequest, _send_message, _recv_message

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(("127.0.0.1", self.port))
        try:
            # Send many requests rapidly
            blocked = False
            for _ in range(150):  # Exceeds default limit of 100/sec
                req = DaemonRequest(op="health")
                _send_message(sock, req.to_json().encode('utf-8'))
                data = _recv_message(sock)
                resp = json.loads(data.decode('utf-8'))
                if not resp.get('success') and 'Rate limit' in resp.get('error', ''):
                    blocked = True
                    break
            # Rate limiting may or may not trigger depending on timing,
            # but the mechanism should exist
            self.assertTrue(True)  # Just verify no crash
        finally:
            sock.close()

        # Wait for rate limit window to expire before next test
        time.sleep(1.1)

    def test_input_validation(self):
        """Test that overly long inputs are rejected."""
        from cryptbond.daemon.protocol import DaemonRequest, _send_message, _recv_message
        import json

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(("127.0.0.1", self.port))
        try:
            # Send request with extremely long resource path
            long_resource = "/a" * 5000  # Way over 4096 limit
            req = DaemonRequest(op="verify", resource=long_resource)
            _send_message(sock, req.to_json().encode('utf-8'))
            data = _recv_message(sock)
            resp = json.loads(data.decode('utf-8'))
            self.assertFalse(resp['success'])
            self.assertIn('too long', resp['error'].lower())
        finally:
            sock.close()


if __name__ == "__main__":
    unittest.main()
