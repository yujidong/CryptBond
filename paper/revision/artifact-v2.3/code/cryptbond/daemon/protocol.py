"""CryptBond Daemon Protocol - JSON message format for IPC."""

import hashlib
import hmac
import json
import socket
import struct
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional

MAX_RESOURCE_LEN = 4096
MAX_OPERATION_LEN = 64
MAX_SESSION_ID_LEN = 256
MAX_INTENT_PROMPT_LEN = 10000
MAX_DICT_FIELD_SIZE = 50000
MAX_TTL = 86400
MIN_TTL = 1
MAX_MESSAGE_SIZE = 1_048_576
CONFIRMATION_MAX_AGE = 300


@dataclass
class DaemonRequest:
    """Request sent from client to daemon."""

    op: str
    intent: Optional[Dict[str, Any]] = None
    token: Optional[Dict[str, Any]] = None
    resource: Optional[str] = None
    operation: Optional[str] = None
    session_id: Optional[str] = None
    ttl: int = 300
    request_hmac: Optional[str] = None
    confirmation: Optional[Dict[str, Any]] = None
    session_handle: Optional[str] = None

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str)

    @classmethod
    def from_json(cls, data: str) -> "DaemonRequest":
        values = json.loads(data)
        return cls(**{k: v for k, v in values.items() if k in cls.__dataclass_fields__})


@dataclass
class DaemonResponse:
    """Response sent from daemon to client."""

    success: bool
    token: Optional[Dict[str, Any]] = None
    allowed: Optional[bool] = None
    reason: Optional[str] = None
    error: Optional[str] = None
    session_handle: Optional[str] = None
    confirmation_challenge: Optional[Dict[str, Any]] = None

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str)

    @classmethod
    def from_json(cls, data: str) -> "DaemonResponse":
        values = json.loads(data)
        return cls(**{k: v for k, v in values.items() if k in cls.__dataclass_fields__})


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data


def _send_message(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_message(sock: socket.socket) -> bytes:
    length_bytes = _recv_exact(sock, 4)
    length = struct.unpack("!I", length_bytes)[0]
    if length > MAX_MESSAGE_SIZE:
        raise ValueError(f"Message too large: {length} bytes (max {MAX_MESSAGE_SIZE})")
    return _recv_exact(sock, length)


def compute_request_hmac(request_json: str, shared_secret: bytes) -> str:
    return hmac.new(shared_secret, request_json.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_request_hmac(request_json: str, request_hmac: str, shared_secret: bytes) -> bool:
    expected = compute_request_hmac(request_json, shared_secret)
    return hmac.compare_digest(request_hmac, expected)


def build_hmac_payload(request: DaemonRequest) -> str:
    return json.dumps({
        "op": request.op,
        "intent": request.intent,
        "token": request.token,
        "resource": request.resource,
        "operation": request.operation,
        "session_id": request.session_id,
        "ttl": request.ttl,
        "confirmation": request.confirmation,
        "session_handle": request.session_handle,
    }, sort_keys=True, default=str)


def compute_confirmation_hmac(nonce: str, intent_hash: str, session_id: str,
                              confirmed_at: float, approved: bool,
                              confirmation_key: bytes) -> str:
    payload = json.dumps({
        "approved": approved,
        "confirmed_at": confirmed_at,
        "intent_hash": intent_hash,
        "nonce": nonce,
        "session_id": session_id,
    }, sort_keys=True)
    return hmac.new(confirmation_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def build_confirmation_proof(confirmation_key: bytes, intent,
                             challenge: Dict[str, Any],
                             confirmed_at: Optional[float] = None) -> Dict[str, Any]:
    if len(confirmation_key) < 32:
        raise ValueError("Confirmation key must be at least 32 bytes")
    if not intent.constraints.get("user_confirmed"):
        raise ValueError("Agent-proposed scope must be confirmed before signing")
    if not challenge or challenge.get("intent_hash") != intent.hash():
        raise ValueError("Confirmation challenge does not match the intent")
    if challenge.get("session_id") != intent.session_id:
        raise ValueError("Confirmation challenge does not match the session")
    now = time.time()
    if challenge.get("expires_at", 0) < now:
        raise ValueError("Confirmation challenge has expired")
    nonce = challenge.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        raise ValueError("Confirmation challenge has no nonce")
    confirmed_at = confirmed_at if confirmed_at is not None else now
    return {
        "approved": True,
        "confirmed_at": confirmed_at,
        "intent_hash": intent.hash(),
        "nonce": nonce,
        "session_id": intent.session_id,
        "confirmation_hmac": compute_confirmation_hmac(
            nonce, intent.hash(), intent.session_id, confirmed_at, True,
            confirmation_key,
        ),
    }


def verify_confirmation_proof(confirmation_key: bytes, intent,
                              proof: Optional[Dict[str, Any]]) -> bool:
    if not proof or proof.get("approved") is not True:
        return False
    confirmed_at = proof.get("confirmed_at")
    nonce = proof.get("nonce")
    if not isinstance(confirmed_at, (int, float)) or not isinstance(nonce, str):
        return False
    now = time.time()
    if confirmed_at > now + 1 or now - confirmed_at > CONFIRMATION_MAX_AGE:
        return False
    if proof.get("intent_hash") != intent.hash() or proof.get("session_id") != intent.session_id:
        return False
    expected = compute_confirmation_hmac(
        nonce, intent.hash(), intent.session_id, confirmed_at, True,
        confirmation_key,
    )
    supplied = proof.get("confirmation_hmac", "")
    return isinstance(supplied, str) and hmac.compare_digest(supplied, expected)


class ConfirmationAuthority:
    """Trusted user-confirmation component holding no daemon client credential."""

    def __init__(self, confirmation_key: bytes):
        if len(confirmation_key) < 32:
            raise ValueError("Confirmation key must be at least 32 bytes")
        self._confirmation_key = confirmation_key

    def approve(self, intent, challenge: Dict[str, Any], approved: bool) -> Dict[str, Any]:
        if approved is not True:
            raise ValueError("User confirmation was not granted")
        return build_confirmation_proof(self._confirmation_key, intent, challenge)
