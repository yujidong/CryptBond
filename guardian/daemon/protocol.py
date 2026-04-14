"""Guardian Daemon Protocol - JSON message format for IPC."""

import json
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any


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
