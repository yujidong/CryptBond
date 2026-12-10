"""
CryptBond SDK - Python Client

Provides a unified API for using CryptBond's intent-bound token
authorization system.

"""

import os
import time
from typing import Optional, Dict, List
from cryptbond.core import Intent, Token, IntentBoundCrypto, CryptoError


try:
    from cryptbond.engine.fuse import CryptBondFS
except ImportError:
    CryptBondFS = None  # FUSE not available on this platform


class CryptBondClient:
    """
    Main client for CryptBond authorization system.

    Usage:
        from cryptbond.sdk import CryptBondClient

        # Create client
        client = CryptBondClient()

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

    def __init__(self, master_key: Optional[bytes] = None, require_ceiling: bool = False):
        """
        Initialize CryptBond client.

        Args:
            master_key: Master key for cryptographic operations (at least 32 bytes).
                          If not provided, reads from CRYPTBOND_MASTER_KEY env var
                          (hex-encoded). Raises CryptoError if neither is available.
        """
        self._use_daemon = False
        self._daemon_client = None

        if master_key:
            self.master_key = master_key
        else:
            # Try environment variable
            env_key = os.environ.get('CRYPTBOND_MASTER_KEY')
            if env_key:
                try:
                    self.master_key = bytes.fromhex(env_key)
                except ValueError:
                    raise CryptoError(
                        "CRYPTBOND_MASTER_KEY must be hex-encoded. "
                        f"Got invalid hex string (length {len(env_key)})."
                    )
                if len(self.master_key) < 32:
                    raise CryptoError(
                        f"Master key must be at least 32 bytes (decoded {len(self.master_key)} bytes from env var)."
                    )
            else:
                raise CryptoError(
                    "Master key required. Provide master_key parameter or set CRYPTBOND_MASTER_KEY env var."
                )

        self.crypto = IntentBoundCrypto(self.master_key, require_ceiling=require_ceiling)
        self._token_cache: Dict[str, Token] = {}

    @classmethod
    def from_daemon(cls, socket_path: str = None, host: str = "127.0.0.1", port: int = 19876,
                    shared_secret: Optional[bytes] = None):
        """
        Create a CryptBondClient that uses the daemon for key isolation.

        In this mode, the client does NOT hold the master key.
        All crypto operations are delegated to the daemon process.

        Args:
            socket_path: Path to Unix domain socket (Linux/macOS).
            host: Host address of the daemon (for TCP connections).
            port: Port number of the daemon.

        Returns:
            CryptBondClient instance configured for daemon mode.
        """
        from cryptbond.daemon.client import CryptBondDaemonClient

        client = cls.__new__(cls)
        client.master_key = None  # No key!
        client.crypto = None  # No direct crypto!
        if shared_secret is None:
            encoded_secret = os.environ.get("CRYPTBOND_DAEMON_SHARED_SECRET")
            if encoded_secret:
                try:
                    shared_secret = bytes.fromhex(encoded_secret)
                except ValueError as exc:
                    raise CryptoError("CRYPTBOND_DAEMON_SHARED_SECRET must be hex-encoded") from exc
        client._daemon_client = CryptBondDaemonClient(
            socket_path=socket_path, host=host, port=port,
            shared_secret=shared_secret
        )
        client._token_cache = {}
        client._use_daemon = True
        return client

    def authorize(self, intent: Intent, ttl: int = 300,
                  confirmation: Optional[dict] = None) -> Token:
        """
        Authorize an intent and return a cryptographic token.

        In daemon mode, the signing is performed by the daemon process
        which holds the master key. In direct mode, signing is done locally.

        Args:
            intent: The intent to authorize
            ttl: Time-to-live in seconds (default: 300)
            confirmation: Optional proof that the user confirmed an agent proposal

        Returns:
            Token bound to the specified intent
        """
        if self._use_daemon:
            token = self._daemon_client.authorize(intent, ttl, confirmation=confirmation)
            self._token_cache[token.session_id] = token
            return token

        token = self.crypto.sign(intent, ttl)
        self._token_cache[token.session_id] = token
        return token

    def create_confirmation_challenge(self, intent: Intent) -> dict:
        if not self._use_daemon:
            raise RuntimeError("Confirmation challenges require daemon mode")
        return self._daemon_client.create_confirmation_challenge(intent)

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
        Remove a token from the local cache.

        Note: This only removes the token from this client's cache.
        The token remains cryptographically valid until it expires (TTL).
        CryptBond tokens cannot be revoked after issuance — scope confinement
        is enforced by TTL expiration, not revocation.

        In daemon mode the revocation is recorded by the daemon, so enforcement
        points that consult it refuse the token before its expiry; the local
        cache entry is removed as well.

        Args:
            token: The token to revoke

        Returns:
            True when the token was revoked or removed from cache
        """
        revoked = False
        if self._use_daemon and self._daemon_client is not None:
            revoked = self._daemon_client.revoke(token)
        if token.session_id in self._token_cache:
            del self._token_cache[token.session_id]
            revoked = True
        return revoked

    def get_cached_tokens(self) -> List[Token]:
        """Get all cached tokens."""
        return list(self._token_cache.values())

    def clear_cache(self):
        """Clear the token cache."""
        self._token_cache.clear()
