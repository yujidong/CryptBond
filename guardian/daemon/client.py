"""Guardian Daemon Client - Communicates with daemon without holding master key."""

import os
import sys
import json
import socket
import struct
from typing import Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

from guardian.core import Intent, Token
from guardian.daemon.protocol import DaemonRequest, DaemonResponse


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Receive exactly n bytes from socket."""
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data


def _send_message(sock: socket.socket, data: bytes):
    """Send length-prefixed message."""
    sock.sendall(struct.pack('!I', len(data)) + data)


def _recv_message(sock: socket.socket) -> bytes:
    """Receive length-prefixed message."""
    length_bytes = _recv_exact(sock, 4)
    length = struct.unpack('!I', length_bytes)[0]
    return _recv_exact(sock, length)


class GuardianDaemonClient:
    """
    Client that communicates with the Guardian daemon via IPC.

    This client holds NO master key. All cryptographic operations
    are delegated to the daemon process.
    """

    def __init__(self, socket_path: Optional[str] = None,
                 host: str = "127.0.0.1", port: int = 19876):
        """
        Initialize the daemon client.

        Args:
            socket_path: Path to Unix domain socket (Linux/macOS).
            host: Host address of the daemon (used for TCP connections).
            port: Port number of the daemon.
        """
        self.socket_path = socket_path
        self.host = host
        self.port = port
        self._token_cache: dict = {}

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
        """Send a request and receive a response."""
        sock = self._connect()
        try:
            _send_message(sock, request.to_json().encode('utf-8'))
            data = _recv_message(sock)
            return DaemonResponse.from_json(data.decode('utf-8'))
        finally:
            sock.close()

    def authorize(self, intent: Intent, ttl: int = 300) -> Token:
        """
        Authorize an intent via the daemon.

        Sends the intent to the daemon for signing. The daemon holds the
        master key and returns a signed token. The key never leaves the daemon.

        Args:
            intent: The intent to authorize.
            ttl: Time-to-live in seconds (default: 300).

        Returns:
            A signed Token bound to the intent.

        Raises:
            RuntimeError: If the daemon returns an error.
        """
        request = DaemonRequest(
            op="sign",
            intent=intent.to_dict(),
            ttl=ttl,
        )
        response = self._request(request)
        if not response.success:
            raise RuntimeError(f"Daemon sign failed: {response.error}")

        token = Token.from_dict(response.token)
        self._token_cache[token.session_id] = token
        return token

    def verify(self, token: Token, resource: str, operation: str) -> tuple:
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
        request = DaemonRequest(
            op="verify",
            token=token.to_dict(),
            resource=resource,
            operation=operation,
        )
        response = self._request(request)
        if not response.success:
            raise RuntimeError(f"Daemon verify failed: {response.error}")

        return response.allowed, response.reason or ""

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
