"""Guardian Daemon Server - Holds master key, serves crypto operations."""

import os
import sys
import json
import logging
import secrets
import socket
import struct
import threading
from typing import Optional

# Path setup
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

from guardian.core import Intent, IntentBoundCrypto, Token
from guardian.daemon.protocol import DaemonRequest, DaemonResponse

logger = logging.getLogger(__name__)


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


class GuardianDaemon:
    """
    Server that holds the master key and performs crypto operations.

    The daemon listens on a Unix domain socket (Linux/macOS) or named pipe
    simulation via localhost TCP (Windows). The master key NEVER leaves
    this process.

    Usage:
        daemon = GuardianDaemon(master_key, socket_path="/run/guardian.sock")
        daemon.serve()  # blocks
    """

    def __init__(self, master_key: bytes, socket_path: Optional[str] = None,
                 host: str = "127.0.0.1", port: int = 0):
        """
        Initialize the Guardian daemon server.

        Args:
            master_key: The master cryptographic key (at least 32 bytes).
                        This key NEVER leaves this process.
            socket_path: Path for Unix domain socket (Linux/macOS only).
            host: Host address for TCP listener (used on Windows or as fallback).
            port: Port for TCP listener. Use 0 to auto-assign.
        """
        self.crypto = IntentBoundCrypto(master_key)
        self.socket_path = socket_path
        self.host = host
        self.port = port
        self._running = False
        self._server_socket = None

    def _handle_request(self, request: DaemonRequest) -> DaemonResponse:
        """Process a single daemon request."""
        try:
            if request.op == "sign":
                intent = Intent.from_dict(request.intent)
                token = self.crypto.sign(intent, request.ttl)
                return DaemonResponse(success=True, token=token.to_dict())

            elif request.op == "verify":
                token = Token.from_dict(request.token)
                allowed, reason = self.crypto.verify_token_only(
                    token, request.resource, request.operation
                )
                return DaemonResponse(success=True, allowed=allowed, reason=reason)

            elif request.op == "revoke":
                # Daemon-side revocation tracking
                return DaemonResponse(success=True, reason="Revocation noted")

            elif request.op == "health":
                return DaemonResponse(success=True, reason="ok")

            else:
                return DaemonResponse(success=False, error=f"Unknown op: {request.op}")

        except Exception as e:
            logger.error(f"Error handling request: {e}")
            return DaemonResponse(success=False, error=str(e))

    def _handle_client(self, client_socket: socket.socket):
        """Handle a single client connection."""
        try:
            while self._running:
                try:
                    data = _recv_message(client_socket)
                    request = DaemonRequest.from_json(data.decode('utf-8'))
                    response = self._handle_request(request)
                    _send_message(client_socket, response.to_json().encode('utf-8'))
                except ConnectionError:
                    break
                except Exception as e:
                    try:
                        error_resp = DaemonResponse(success=False, error=str(e))
                        _send_message(client_socket, error_resp.to_json().encode('utf-8'))
                    except Exception:
                        break
        finally:
            client_socket.close()

    def serve(self):
        """Start the daemon server (blocking)."""
        if self.socket_path and os.name != 'nt':
            # Unix domain socket
            if os.path.exists(self.socket_path):
                os.unlink(self.socket_path)
            self._server_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._server_socket.bind(self.socket_path)
            os.chmod(self.socket_path, 0o600)  # Only owner can read/write
            logger.info(f"Guardian daemon listening on {self.socket_path}")
        else:
            # TCP socket (Windows fallback or when no socket_path)
            self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._server_socket.bind((self.host, self.port))
            actual_port = self._server_socket.getsockname()[1]
            logger.info(f"Guardian daemon listening on {self.host}:{actual_port}")
            if self.port == 0:
                print(f"DAEMON_PORT={actual_port}")  # For parent process

        self._server_socket.listen(5)
        self._running = True

        try:
            while self._running:
                self._server_socket.settimeout(1.0)
                try:
                    client_socket, _ = self._server_socket.accept()
                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket,),
                        daemon=True
                    )
                    thread.start()
                except socket.timeout:
                    continue
        except KeyboardInterrupt:
            pass
        finally:
            self._running = False
            self._server_socket.close()
            if self.socket_path and os.path.exists(self.socket_path):
                os.unlink(self.socket_path)
            logger.info("Guardian daemon stopped")

    def stop(self):
        """Stop the daemon server."""
        self._running = False


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    key = os.environ.get("GUARDIAN_MASTER_KEY")
    if not key:
        key = secrets.token_hex(32)
        print(f"Generated master key (save this!): {key}")
    else:
        key = key.encode() if isinstance(key, str) else key

    socket_path = sys.argv[1] if len(sys.argv) > 1 else None

    daemon = GuardianDaemon(
        master_key=key if isinstance(key, bytes) else key.encode(),
        socket_path=socket_path,
    )
    daemon.serve()
