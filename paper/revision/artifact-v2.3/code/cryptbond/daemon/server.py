"""CryptBond Daemon Server - Holds master key, serves crypto operations."""

import os
import sys
import json
import hmac
import hashlib
import time
import logging
import secrets
import socket
import threading
from typing import Optional

from cryptbond.core import Intent, IntentBoundCrypto, Token
from cryptbond.daemon.protocol import DaemonRequest, DaemonResponse, _recv_exact, _send_message, _recv_message, verify_confirmation_proof

logger = logging.getLogger(__name__)


def _revocation_key(token: Token) -> str:
    """Stable identifier for revocation: session plus tag."""
    return f"{token.session_id}:{token.signature}"


def load_ceiling_policy(path: str):
    """Load and validate a JSON list of resource/operation ceiling rules."""
    with open(path, "r", encoding="utf-8") as policy_file:
        policy = json.load(policy_file)
    if not isinstance(policy, list):
        raise ValueError("Ceiling policy must be a JSON list")
    rules = []
    for rule in policy:
        if isinstance(rule, dict):
            resource, operation = rule.get("resource"), rule.get("operation")
        elif isinstance(rule, (list, tuple)) and len(rule) == 2:
            resource, operation = rule
        else:
            raise ValueError("Each ceiling rule needs resource and operation")
        if not resource or not operation:
            raise ValueError("Ceiling resource and operation must be nonempty")
        rules.append((str(resource), str(operation)))
    return rules


class CryptBondDaemon:
    """
    Server that holds the master key and performs crypto operations.

    The daemon listens on a Unix domain socket (Linux/macOS) or named pipe
    simulation via localhost TCP (Windows). The master key NEVER leaves
    this process.

    Usage:
        daemon = CryptBondDaemon(master_key, socket_path="/run/cryptbond.sock")
        daemon.serve()  # blocks
    """

    def __init__(self, master_key: bytes, socket_path: Optional[str] = None,
                 host: str = "127.0.0.1", port: int = 0,
                 require_ceiling: bool = False,
                 confirmation_key: Optional[bytes] = None):
        """
        Initialize the CryptBond daemon server.

        Args:
            master_key: The master cryptographic key (at least 32 bytes).
                        This key NEVER leaves this process.
            socket_path: Path for Unix domain socket (Linux/macOS only).
            host: Host address for TCP listener (used on Windows or as fallback).
            port: Port for TCP listener. Use 0 to auto-assign.
        """
        self.crypto = IntentBoundCrypto(master_key, require_ceiling=require_ceiling)
        confirmation_key = confirmation_key or secrets.token_bytes(32)
        if len(confirmation_key) < 32:
            raise ValueError("Confirmation key must be at least 32 bytes")
        if hmac.compare_digest(confirmation_key, master_key):
            raise ValueError("Confirmation key must be independent of the master key")
        self._confirmation_key = confirmation_key
        self._confirmation_challenges = {}
        self._confirmation_lock = threading.Lock()
        self._session_handles = {}
        self._session_ids_by_handle = {}
        self._session_lock = threading.Lock()
        self._revoked = set()
        self._revoked_lock = threading.Lock()
        self.socket_path = socket_path
        self.host = host
        self.port = port
        self._running = False
        self._server_socket = None

        # Ephemeral shared secret for HMAC request authentication
        self._shared_secret = secrets.token_bytes(32)

        # Rate limiting: track per-connection request timestamps
        self._rate_limit_lock = threading.Lock()
        self._connection_timestamps: dict = {}  # client_id -> list of timestamps
        self._max_requests_per_second = 100

    def get_shared_secret(self) -> bytes:
        """Return the shared secret for request authentication.

        This must be communicated to authorized clients through a secure
        channel (e.g., file with restricted permissions, environment variable).
        """
        return self._shared_secret

    def get_confirmation_key(self) -> bytes:
        """Provision the trusted confirmation authority through a separate channel."""
        return self._confirmation_key

    def _new_confirmation_challenge(self, intent: Intent) -> dict:
        now = time.time()
        challenge = {
            "nonce": secrets.token_hex(32),
            "intent_hash": intent.hash(),
            "session_id": intent.session_id,
            "issued_at": now,
            "expires_at": now + 300,
        }
        with self._confirmation_lock:
            self._confirmation_challenges = {
                nonce: record for nonce, record in self._confirmation_challenges.items()
                if record["challenge"]["expires_at"] >= now
            }
            self._confirmation_challenges[challenge["nonce"]] = {
                "challenge": challenge, "used": False,
            }
        return challenge

    def _consume_confirmation(self, intent: Intent, proof: Optional[dict]) -> bool:
        if not proof:
            return False
        nonce = proof.get("nonce")
        with self._confirmation_lock:
            record = self._confirmation_challenges.get(nonce)
            if not record or record["used"]:
                return False
            challenge = record["challenge"]
            if challenge["expires_at"] < time.time():
                return False
            if challenge["intent_hash"] != intent.hash() or challenge["session_id"] != intent.session_id:
                return False
            if not verify_confirmation_proof(self._confirmation_key, intent, proof):
                return False
            record["used"] = True
            return True

    def _session_handle_for(self, session_id: str) -> str:
        with self._session_lock:
            handle = self._session_handles.get(session_id)
            if handle is None:
                handle = secrets.token_hex(32)
                self._session_handles[session_id] = handle
                self._session_ids_by_handle[handle] = session_id
            return handle

    def _session_id_for_handle(self, handle: Optional[str]) -> Optional[str]:
        if not handle:
            return None
        with self._session_lock:
            return self._session_ids_by_handle.get(handle)

    def _validate_request(self, request: DaemonRequest) -> Optional[str]:
        """Validate request fields. Returns error message if invalid, None if valid."""
        from cryptbond.daemon.protocol import (
            MAX_RESOURCE_LEN, MAX_OPERATION_LEN, MAX_SESSION_ID_LEN,
            MAX_DICT_FIELD_SIZE, MAX_TTL, MIN_TTL,
        )
        import json as _json

        if request.resource and len(request.resource) > MAX_RESOURCE_LEN:
            return f"Resource path too long (max {MAX_RESOURCE_LEN})"
        if request.operation and len(request.operation) > MAX_OPERATION_LEN:
            return f"Operation too long (max {MAX_OPERATION_LEN})"
        if request.session_id and len(request.session_id) > MAX_SESSION_ID_LEN:
            return f"Session ID too long (max {MAX_SESSION_ID_LEN})"
        if request.session_handle and len(request.session_handle) > 128:
            return "Session handle too long (max 128)"
        if request.op not in ("sign", "verify", "revoke", "health", "challenge", "session-handle"):
            return f"Invalid operation: {request.op}"
        if request.ttl < MIN_TTL or request.ttl > MAX_TTL:
            return f"TTL out of range ({MIN_TTL}-{MAX_TTL})"
        if request.intent and len(_json.dumps(request.intent, default=str)) > MAX_DICT_FIELD_SIZE:
            return f"Intent payload too large (max {MAX_DICT_FIELD_SIZE} chars)"
        if request.token and len(_json.dumps(request.token, default=str)) > MAX_DICT_FIELD_SIZE:
            return f"Token payload too large (max {MAX_DICT_FIELD_SIZE} chars)"
        if request.confirmation and len(_json.dumps(request.confirmation, default=str)) > MAX_DICT_FIELD_SIZE:
            return f"Confirmation payload too large (max {MAX_DICT_FIELD_SIZE} chars)"
        return None

    def _check_rate_limit(self, client_id: str) -> bool:
        """Check if client is within rate limit. Returns True if allowed."""
        now = time.time()
        with self._rate_limit_lock:
            if client_id not in self._connection_timestamps:
                self._connection_timestamps[client_id] = []

            # Remove timestamps older than 1 second
            self._connection_timestamps[client_id] = [
                ts for ts in self._connection_timestamps[client_id]
                if now - ts < 1.0
            ]

            if len(self._connection_timestamps[client_id]) >= self._max_requests_per_second:
                return False

            self._connection_timestamps[client_id].append(now)
            return True

    def _handle_request(self, request: DaemonRequest, client_id: str = "default") -> DaemonResponse:
        """Process a single daemon request."""
        try:
            # Rate limiting
            if not self._check_rate_limit(client_id):
                return DaemonResponse(success=False, error="Rate limit exceeded")

            # Input validation
            validation_error = self._validate_request(request)
            if validation_error:
                return DaemonResponse(success=False, error=validation_error)

            # Signing and revocation change authorization state and always require
            # authentication. Verification and health checks may remain available
            # to agents that only need to present a token for a decision.
            if request.op in ("sign", "revoke", "challenge", "session-handle"):
                if not request.request_hmac:
                    return DaemonResponse(success=False, error="Authentication required")
                from cryptbond.daemon.protocol import verify_request_hmac, build_hmac_payload
                payload = build_hmac_payload(request)
                if not verify_request_hmac(payload, request.request_hmac, self._shared_secret):
                    return DaemonResponse(success=False, error="Authentication failed")

            if request.op == "sign":
                intent = Intent.from_dict(request.intent)
                if intent.constraints.get("proposal_origin") == "agent" and not self._consume_confirmation(
                    intent, request.confirmation
                ):
                    return DaemonResponse(success=False, error="Confirmation required")
                token = self.crypto.sign(intent, request.ttl)
                return DaemonResponse(
                    success=True, token=token.to_dict(),
                    session_handle=self._session_handle_for(token.session_id),
                )

            elif request.op == "challenge":
                intent = Intent.from_dict(request.intent)
                if intent.constraints.get("proposal_origin") != "agent":
                    return DaemonResponse(success=False, error="Challenge is only for agent proposals")
                return DaemonResponse(
                    success=True,
                    confirmation_challenge=self._new_confirmation_challenge(intent),
                )

            elif request.op == "session-handle":
                if not request.session_id:
                    return DaemonResponse(success=False, error="session_id required")
                return DaemonResponse(
                    success=True,
                    session_handle=self._session_handle_for(request.session_id),
                )

            elif request.op == "verify":
                token = Token.from_dict(request.token)
                if token.session_hmac:
                    session_id = self._session_id_for_handle(request.session_handle)
                    if session_id is None:
                        return DaemonResponse(
                            success=True, allowed=False,
                            reason="Valid session handle required",
                        )
                else:
                    session_id = request.session_id
                    if not session_id:
                        return DaemonResponse(success=False, error="session_id required for legacy verification")
                allowed, reason = self.crypto.verify_token_only(
                    token, request.resource, request.operation,
                    session_id=session_id
                )
                if allowed and _revocation_key(token) in self._revoked:
                    allowed, reason = False, "Token revoked"
                return DaemonResponse(success=True, allowed=allowed, reason=reason)

            elif request.op == "revoke":
                if not request.token:
                    return DaemonResponse(success=False, error="token required for revocation")
                token = Token.from_dict(request.token)
                with self._revoked_lock:
                    self._revoked.add(_revocation_key(token))
                return DaemonResponse(success=True, reason="Token revoked")

            elif request.op == "health":
                return DaemonResponse(success=True, reason="ok")

            else:
                return DaemonResponse(success=False, error=f"Unknown op: {request.op}")

        except Exception as e:
            logger.error(f"Error handling request: {e}")
            return DaemonResponse(success=False, error="Internal error")

    def _handle_client(self, client_socket: socket.socket, client_id: str = "default"):
        """Handle a single client connection."""
        try:
            while self._running:
                try:
                    data = _recv_message(client_socket)
                    request = DaemonRequest.from_json(data.decode('utf-8'))
                    response = self._handle_request(request, client_id)
                    _send_message(client_socket, response.to_json().encode('utf-8'))
                except ConnectionError:
                    break
                except Exception as e:
                    try:
                        error_resp = DaemonResponse(success=False, error="Internal error")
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
            logger.info(f"CryptBond daemon listening on {self.socket_path}")
        else:
            # TCP socket (Windows fallback or when no socket_path)
            self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._server_socket.bind((self.host, self.port))
            actual_port = self._server_socket.getsockname()[1]
            logger.info(f"CryptBond daemon listening on {self.host}:{actual_port}")
            if self.port == 0:
                logger.info(f"DAEMON_PORT={actual_port}")

        self._server_socket.listen(5)
        self._running = True

        try:
            while self._running:
                self._server_socket.settimeout(1.0)
                try:
                    client_socket, addr = self._server_socket.accept()
                    # Rate limit by IP address only (not port), prevents bypass via multiple connections
                    client_id = addr[0] if isinstance(addr, tuple) else str(addr)
                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_id),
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
            logger.info("CryptBond daemon stopped")

    def stop(self):
        """Stop the daemon server."""
        self._running = False


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    key_str = os.environ.get("CRYPTBOND_MASTER_KEY")
    if not key_str:
        logger.error("CRYPTBOND_MASTER_KEY environment variable is required")
        sys.exit(1)

    try:
        key = bytes.fromhex(key_str) if isinstance(key_str, str) else key_str
    except ValueError:
        logger.error("CRYPTBOND_MASTER_KEY must be hex-encoded string")
        sys.exit(1)

    if len(key) < 32:
        logger.error(f"CRYPTBOND_MASTER_KEY must decode to at least 32 bytes (got {len(key)})")
        sys.exit(1)

    socket_path = sys.argv[1] if len(sys.argv) > 1 else None

    require_ceiling = os.environ.get("CRYPTBOND_REQUIRE_CEILING", "0") == "1"
    policy_path = os.environ.get("CRYPTBOND_CEILING_FILE")
    if require_ceiling and not policy_path:
        logger.error("Production mode requires CRYPTBOND_CEILING_FILE")
        sys.exit(1)

    daemon = CryptBondDaemon(
        master_key=key,
        socket_path=socket_path,
        require_ceiling=require_ceiling,
    )
    if policy_path:
        daemon.crypto.set_ceiling(load_ceiling_policy(policy_path))
    daemon.serve()
