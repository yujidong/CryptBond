"""
Intent Definition Module

Defines the structured representation of user intent for cryptographic binding.

Core Concept:
    Intent is not a simple list of permissions, but a description of the task
    the user expects the AI to complete. Tokens are cryptographically bound
    to intents and cannot be separated.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
import json
import hashlib


@dataclass
class Intent:
    """
    Structured representation of user intent.

    The core idea:
    - Intent is not a simple permission list
    - It describes the task the user wants the AI to complete
    - Tokens are cryptographically bound to intent, inseparable

    Attributes:
        prompt: The original user instruction
        resource: The target resource (e.g., file path, API endpoint)
        operation: The specific operation (e.g., read, write, delete)
        actions: List of allowed action types (for backward compatibility)
        paths: List of allowed path patterns (for backward compatibility)
        constraints: Additional constraints
        issuer: The issuer identifier
        session_id: Unique session identifier
    """

    prompt: str
    resource: str = ""
    operation: str = ""
    actions: List[str] = field(default_factory=list)
    paths: List[str] = field(default_factory=list)
    constraints: Dict = field(default_factory=dict)
    issuer: str = "user"
    session_id: str = ""

    def __post_init__(self):
        """Initialize default values for backward compatibility."""
        # If resource/operation are set, sync with actions/paths for compatibility
        if self.resource and not self.paths:
            self.paths = [self.resource]
        if self.operation and self.operation not in self.actions:
            self.actions = [self.operation] + self.actions

    def hash(self) -> str:
        """
        Compute the cryptographic hash of the intent.

        Returns:
            SHA256 hash of the intent as a hex string.
        """
        intent_dict = {
            "prompt": self.prompt,
            "resource": self.resource,
            "operation": self.operation,
            "actions": sorted(self.actions),
            "paths": sorted(self.paths),
            "constraints": self.constraints,
            "issuer": self.issuer,
            "session_id": self.session_id
        }
        intent_str = json.dumps(intent_dict, sort_keys=True)
        return hashlib.sha256(intent_str.encode()).hexdigest()

    def to_dict(self) -> dict:
        """
        Serialize intent to a dictionary.

        Returns:
            Dictionary representation of the intent.
        """
        return {
            "prompt": self.prompt,
            "resource": self.resource,
            "operation": self.operation,
            "actions": self.actions,
            "paths": self.paths,
            "constraints": self.constraints,
            "issuer": self.issuer,
            "session_id": self.session_id
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'Intent':
        """
        Deserialize intent from a dictionary.

        Args:
            data: Dictionary containing intent data.

        Returns:
            Intent object.
        """
        return cls(
            prompt=data.get("prompt", ""),
            resource=data.get("resource", ""),
            operation=data.get("operation", ""),
            actions=data.get("actions", []),
            paths=data.get("paths", []),
            constraints=data.get("constraints", {}),
            issuer=data.get("issuer", "user"),
            session_id=data.get("session_id", "")
        )


class ActionType:
    """Constants for common operation types."""

    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    RENAME = "rename"
    EXECUTE = "execute"
    LIST = "list"
    CREATE = "create"
    MODIFY = "modify"
