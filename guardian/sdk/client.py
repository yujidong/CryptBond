"""
Guardian SDK - Python Client

Provides a unified API for using Guardian's intent-bound token
authorization system.

"""

import os
import time
import secrets
from typing import Optional, Dict, List
from guardian.core import Intent, Token, IntentBoundCrypto, CryptoError


try:
    from guardian.engine.fuse import GuardianFS
except ImportError:
    GuardianFS = None  # FUSE not available on this platform


class GuardianClient:
    """
    Main client for Guardian authorization system.

    Usage:
        from guardian.sdk import GuardianClient

        # Create client
        client = GuardianClient()

        # Define intent
        intent = Intent(
            prompt="Organize download folder",
            resource="/home/user/Downloads",
            operation="read",
            issuer="user"
        )

        # Get authorization token
        token = client.authorize(intent, ttl=300)

        # Verify operation
        is_valid = client.verify(token, "/home/user/Downloads/file.txt", "read")
    """

    def __init__(self, master_key: Optional[bytes] = None):
        """
        Initialize Guardian client.

        Args:
            master_key: Master key for cryptographic operations.
                          If not provided, will look for GUARDIAN_MASTER_KEY env var.
                          If not found, will generate a temporary key (for testing only).
        """
        self._use_daemon = False
        self._daemon_client = None

        if master_key:
            self.master_key = master_key
        else:
            # Try environment variable
            env_key = os.environ.get('GUARDIAN_MASTER_KEY')
            if env_key:
                self.master_key = env_key.encode()
            else:
                # Generate temporary key (for testing only)
                self.master_key = secrets.token_bytes(32)

        self.crypto = IntentBoundCrypto(self.master_key)
        self._token_cache: Dict[str, Token] = {}

    @classmethod
    def from_daemon(cls, socket_path: str = None, host: str = "127.0.0.1", port: int = 19876):
        """
        Create a GuardianClient that uses the daemon for key isolation.

        In this mode, the client does NOT hold the master key.
        All crypto operations are delegated to the daemon process.

        Args:
            socket_path: Path to Unix domain socket (Linux/macOS).
            host: Host address of the daemon (for TCP connections).
            port: Port number of the daemon.

        Returns:
            GuardianClient instance configured for daemon mode.
        """
        from guardian.daemon.client import GuardianDaemonClient

        client = cls.__new__(cls)
        client.master_key = None  # No key!
        client.crypto = None  # No direct crypto!
        client._daemon_client = GuardianDaemonClient(
            socket_path=socket_path, host=host, port=port
        )
        client._token_cache = {}
        client._use_daemon = True
        return client

    def authorize(self, intent: Intent, ttl: int = 300) -> Token:
        """
        Authorize an intent and return a cryptographic token.

        In daemon mode, the signing is performed by the daemon process
        which holds the master key. In direct mode, signing is done locally.

        Args:
            intent: The intent to authorize
            ttl: Time-to-live in seconds (default: 300)

        Returns:
            Token bound to the specified intent
        """
        if self._use_daemon:
            token = self._daemon_client.authorize(intent, ttl)
            self._token_cache[token.session_id] = token
            return token

        token = self.crypto.sign(intent, ttl)
        self._token_cache[token.session_id] = token
        return token

    def verify(
        self,
        token: Token,
        resource: str,
        operation: str,
        intent: Optional[Intent] = None
    ) -> bool:
        """
        Verify if a token authorizes an operation on a resource.

        In daemon mode, verification is performed by the daemon process
        which holds the master key. In direct mode, verification is done locally.

        Args:
            token: The token to verify
            resource: The resource being accessed
            operation: The operation being performed
            intent: The original intent (optional, for additional validation)

        Returns:
            True if authorized, False otherwise
        """
        if self._use_daemon:
            allowed, reason = self._daemon_client.verify(token, resource, operation)
            return allowed

        allowed, reason = self.crypto.verify(
            token, resource, operation,
            session_id=token.session_id,
            intent=intent
        )
        return allowed

    def revoke(self, token: Token) -> bool:
        """
        Revoke a token (remove from cache).

        Args:
            token: The token to revoke

        Returns:
            True if token was revoked, False if not found
        """
        if token.session_id in self._token_cache:
            del self._token_cache[token.session_id]
            return True
        return False

    def get_cached_tokens(self) -> List[Token]:
        """Get all cached tokens."""
        return list(self._token_cache.values())

    def clear_cache(self):
        """Clear the token cache."""
        self._token_cache.clear()
