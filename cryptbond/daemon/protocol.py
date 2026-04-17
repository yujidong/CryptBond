"""CryptBond Daemon Protocol - JSON message format for IPC."""

import hmac
import hashlib
import json
import socket
import struct
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any

# Input length limits to prevent DoS
MAX_RESOURCE_LEN = 4096
MAX_OPERATION_LEN = 64
MAX_SESSION_ID_LEN = 256
MAX_INTENT_PROMPT_LEN = 10000
MAX_DICT_FIELD_SIZE = 50000  # Max serialized size of intent/token dicts
MAX_TTL = 86400  # 24 hours max TTL
MIN_TTL = 1      # Minimum 1 second
MAX_MESSAGE_SIZE = 1_048_576  # 1 MB max message size


@dataclass
class DaemonRequest:
    """Request sent from client to daemon."""
    op: str  # "sign", "verify", "revoke", "health"
    intent: Optional[Dict[str, Any]] = None
    token: Optional[Dict[str, Any]] = None
    resource: Optional[str] = None
    operation: Optional[str] = None
    session_id: Optional[str] = None
    ttl: int = 300
    request_hmac: Optional[str] = None

    def to_json(self) -> str:
        """Serialize the request to a JSON string."""
        return json.dumps(asdict(self), default=str)

    @classmethod
    def from_json(cls, data: str) -> 'DaemonRequest':
        """Deserialize a request from a JSON string."""
        d = json.loads(data)
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


@dataclass
class DaemonResponse:
    """Response sent from daemon to client."""
    success: bool
    token: Optional[Dict[str, Any]] = None
    allowed: Optional[bool] = None
    reason: Optional[str] = None
    error: Optional[str] = None

    def to_json(self) -> str:
        """Serialize the response to a JSON string."""
        return json.dumps(asdict(self), default=str)

    @classmethod
    def from_json(cls, data: str) -> 'DaemonResponse':
        """Deserialize a response from a JSON string."""
        d = json.loads(data)
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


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
    if length > MAX_MESSAGE_SIZE:
        raise ValueError(f"Message too large: {length} bytes (max {MAX_MESSAGE_SIZE})")
    return _recv_exact(sock, length)


def compute_request_hmac(request_json: str, shared_secret: bytes) -> str:
    """Compute HMAC-SHA256 of a request JSON string using the shared secret."""
    return hmac.new(shared_secret, request_json.encode('utf-8'), hashlib.sha256).hexdigest()


def verify_request_hmac(request_json: str, request_hmac: str, shared_secret: bytes) -> bool:
    """Verify the HMAC of a request."""
    expected = compute_request_hmac(request_json, shared_secret)
    return hmac.compare_digest(request_hmac, expected)


def build_hmac_payload(request: 'DaemonRequest') -> str:
    """Build a deterministic JSON payload for HMAC computation.

    Excludes the request_hmac field itself to avoid circular dependency.
    Uses sort_keys=True for deterministic ordering.
    """
    return json.dumps({
        "op": request.op,
        "intent": request.intent,
        "token": request.token,
        "resource": request.resource,
        "operation": request.operation,
        "session_id": request.session_id,
        "ttl": request.ttl,
    }, sort_keys=True, default=str)
