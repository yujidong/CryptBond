"""CryptBond Daemon Client - Communicates with daemon without holding master key."""

import os
import json
import hmac
import hashlib
import socket
from typing import Optional, Tuple

from cryptbond.core import Intent, Token
from cryptbond.daemon.protocol import DaemonRequest, DaemonResponse, _recv_exact, _send_message, _recv_message


class CryptBondDaemonClient:
    """
    Client that communicates with the CryptBond daemon via IPC.

    This client holds NO master key. All cryptographic operations
    are delegated to the daemon process.
    """

    def __init__(self, socket_path: Optional[str] = None,
                 host: str = "127.0.0.1", port: int = 19876,
                 shared_secret: Optional[bytes] = None):
        """
        Initialize the daemon client.

        Args:
            socket_path: Path to Unix domain socket (Linux/macOS).
            host: Host address of the daemon (used for TCP connections).
            port: Port number of the daemon.
            shared_secret: Shared secret for HMAC request authentication.
                          Obtain from daemon.get_shared_secret().
        """
        self.socket_path = socket_path
        self.host = host
        self.port = port
        self._token_cache: dict = {}
        self._session_handles: dict = {}
        self._shared_secret = shared_secret

    def _connect(self) -> socket.socket:
        """Connect to the daemon."""
        if self.socket_path and os.name != 'nt':
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(self.socket_path)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((self.host, self.port))
        return sock

    def _request(self, request: DaemonRequest) -> DaemonResponse:
        """Send a signed request and receive a response."""
        # Sign request with HMAC if shared_secret is available
        if self._shared_secret:
            from cryptbond.daemon.protocol import compute_request_hmac, build_hmac_payload
            payload = build_hmac_payload(request)
            request.request_hmac = compute_request_hmac(payload, self._shared_secret)

        sock = self._connect()
        try:
            _send_message(sock, request.to_json().encode('utf-8'))
            data = _recv_message(sock)
            return DaemonResponse.from_json(data.decode('utf-8'))
        finally:
            sock.close()

    def authorize(self, intent: Intent, ttl: int = 300,
                  confirmation: Optional[dict] = None) -> Token:
        """
        Authorize an intent via the daemon.

        Sends the intent to the daemon for signing. The daemon holds the
        master key and returns a signed token. The key never leaves the daemon.

        Args:
            intent: The intent to authorize.
            ttl: Time-to-live in seconds (default: 300).
            confirmation: Optional proof that the user confirmed an agent proposal.

        Returns:
            A signed Token bound to the intent.

        Raises:
            RuntimeError: If the daemon returns an error.
        """
        request = DaemonRequest(
            op="sign",
            intent=intent.to_dict(),
            ttl=ttl,
            confirmation=confirmation,
        )
        response = self._request(request)
        if not response.success:
            raise RuntimeError(f"Daemon sign failed: {response.error}")

        token = Token.from_dict(response.token)
        self._token_cache[token.session_id] = token
        if response.session_handle:
            self._session_handles[token.session_id] = response.session_handle
        return token

    def create_confirmation_challenge(self, intent: Intent) -> dict:
        """Request a one-time challenge for trusted user confirmation."""
        response = self._request(DaemonRequest(
            op="challenge", intent=intent.to_dict(),
        ))
        if not response.success:
            raise RuntimeError(f"Daemon challenge failed: {response.error}")
        return response.confirmation_challenge

    def _provision_session_handle(self, token: Token) -> None:
        response = self._request(DaemonRequest(
            op="session-handle", session_id=token.session_id,
        ))
        if not response.success:
            raise RuntimeError(f"Daemon session provisioning failed: {response.error}")
        self._session_handles[token.session_id] = response.session_handle

    def verify(self, token: Token, resource: str, operation: str) -> Tuple[bool, str]:
        """
        Verify a token against a resource/operation via the daemon.

        Delegates verification to the daemon process, which holds the
        master key needed for signature verification.

        Args:
            token: The token to verify.
            resource: The resource being accessed.
            operation: The operation being performed.

        Returns:
            Tuple of (allowed: bool, reason: str).

        Raises:
            RuntimeError: If the daemon returns an error.
        """
        if (token.session_hmac and not self._session_handles.get(token.session_id)
                and self._shared_secret):
            self._provision_session_handle(token)
        request = DaemonRequest(
            op="verify",
            token=token.to_dict(),
            resource=resource,
            operation=operation,
            session_id=None if token.session_hmac else token.session_id,
            session_handle=self._session_handles.get(token.session_id),
        )
        response = self._request(request)
        if not response.success:
            raise RuntimeError(f"Daemon verify failed: {response.error}")

        return response.allowed, response.reason or ""

    def revoke(self, token: Token) -> bool:
        """Revoke a token at the daemon before its expiry.

        Args:
            token: The token to revoke.

        Returns:
            True when the daemon records the revocation.

        Raises:
            RuntimeError: If the daemon returns an error.
        """
        request = DaemonRequest(op="revoke", token=token.to_dict(),
                                session_id=token.session_id)
        response = self._request(request)
        if not response.success:
            raise RuntimeError(f"Daemon revoke failed: {response.error}")
        return True

    def health(self) -> bool:
        """
        Check if the daemon is running.

        Returns:
            True if the daemon is healthy, False otherwise.
        """
        try:
            request = DaemonRequest(op="health")
            response = self._request(request)
            return response.success
        except Exception:
            return False
