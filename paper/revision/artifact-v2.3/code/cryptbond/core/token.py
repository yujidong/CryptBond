"""
Token Data Structure and Management

Defines the token data structure with serialization and deserialization support.

Security Model:
    - Tokens are bound to a session_id, preventing theft across sessions
    - Tokens can be used multiple times within the same session
"""

from dataclasses import dataclass, field
from typing import Dict, Optional
import json
import time


@dataclass
class Token:
    """
    Intent-bound cryptographic credential.

    Attributes:
        resource: The target resource for this token
        operation: The allowed operation
        intent_hash: SHA256 hash of the intent
        signature: HMAC-SHA256 signature
        session_id: Session identifier for theft prevention (binds token to session)
        timestamp: Issuance timestamp
        ttl: Time-to-live in seconds
        expiration: Expiration timestamp (alternative to ttl)
        issuer: Issuer identifier
        nonce: (Deprecated) Kept for backward compatibility during migration
    """

    resource: str
    operation: str
    intent_hash: str
    signature: str
    session_id: str
    timestamp: float
    ttl: int = 300
    expiration: Optional[float] = None
    issuer: str = "user"
    nonce: str = ""  # Deprecated: kept for backward compatibility
    constraints: Dict = field(default_factory=dict)
    session_created_at: float = 0.0
    session_hmac: str = ""

    def __post_init__(self):
        """Calculate expiration if not provided."""
        if self.expiration is None:
            self.expiration = self.timestamp + self.ttl

    def to_dict(self) -> dict:
        """
        Serialize token to a dictionary.

        Returns:
            Dictionary representation of the token.
        """
        return {
            "resource": self.resource,
            "operation": self.operation,
            "intent_hash": self.intent_hash,
            "signature": self.signature,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "ttl": self.ttl,
            "expiration": self.expiration,
            "issuer": self.issuer,
            "nonce": self.nonce,  # Include for backward compatibility
            "constraints": self.constraints,
            "session_created_at": self.session_created_at,
            "session_hmac": self.session_hmac,
        }

    def to_json(self) -> str:
        """
        Serialize token to a JSON string.

        Returns:
            JSON string representation of the token.
        """
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict) -> 'Token':
        """
        Deserialize token from a dictionary.

        Args:
            data: Dictionary containing token data.

        Returns:
            Token object.
        """
        return cls(
            resource=data.get("resource", ""),
            operation=data.get("operation", ""),
            intent_hash=data.get("intent_hash", ""),
            signature=data.get("signature", ""),
            session_id=data.get("session_id", data.get("nonce", "")),  # Fallback to nonce for old tokens
            timestamp=data.get("timestamp", 0.0),
            ttl=data.get("ttl", 300),
            expiration=data.get("expiration"),
            issuer=data.get("issuer", "user"),
            nonce=data.get("nonce", ""),
            constraints=data.get("constraints", {}),
            session_created_at=data.get("session_created_at", 0.0),
            session_hmac=data.get("session_hmac", ""),
        )

    @classmethod
    def from_json(cls, json_str: str) -> 'Token':
        """
        Deserialize token from a JSON string.

        Args:
            json_str: JSON string containing token data.

        Returns:
            Token object.
        """
        return cls.from_dict(json.loads(json_str))

    def is_expired(self) -> bool:
        """
        Check if the token has expired.

        Returns:
            True if expired, False otherwise.
        """
        expiration = self.expiration if self.expiration is not None else self.timestamp + self.ttl
        return time.time() >= expiration

    @property
    def remaining_ttl(self) -> int:
        """
        Get remaining time-to-live in seconds.

        Returns:
            Remaining TTL in seconds, or 0 if expired.
        """
        expiration = (
            self.expiration
            if self.expiration is not None
            else self.timestamp + self.ttl
        )
        remaining = expiration - time.time()
        return max(0, int(remaining))
