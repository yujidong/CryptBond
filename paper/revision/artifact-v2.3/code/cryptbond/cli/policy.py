"""
CryptBond CLI - Policy Configuration

Loads and validates JSON policy files that define what an agent is allowed to do.

Example policy file::

    {
        "description": "Agent can read files in Downloads",
        "resource": "/home/user/Downloads/**",
        "operations": ["read"],
        "ttl": 300
    }
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from cryptbond.core import Intent
from cryptbond.core.exceptions import CryptBondError


class PolicyError(CryptBondError):
    """Raised when a policy file is invalid."""
    pass


@dataclass
class Policy:
    """
    A CryptBond access control policy.

    Attributes:
        resource: File path pattern the agent may access (supports * and ** wildcards).
        operations: List of allowed operations (read, write, delete, move, list).
        ttl: Token time-to-live in seconds.
        description: Human-readable description of what this policy allows.
    """
    resource: str
    operations: List[str] = field(default_factory=lambda: ["read"])
    ttl: int = 300
    description: str = ""

    VALID_OPERATIONS = {"read", "write", "delete", "move", "list", "rename", "create"}

    def __post_init__(self):
        if not self.resource:
            raise PolicyError("Policy 'resource' must not be empty.")
        if not self.operations:
            raise PolicyError("Policy 'operations' must not be empty.")
        for op in self.operations:
            if op not in self.VALID_OPERATIONS:
                raise PolicyError(
                    f"Invalid operation '{op}'. Must be one of: {sorted(self.VALID_OPERATIONS)}"
                )
        if self.ttl <= 0:
            raise PolicyError(f"Policy 'ttl' must be positive, got {self.ttl}.")


def load_policy(path: str) -> Policy:
    """
    Load a policy from a JSON file.

    Args:
        path: Path to the JSON policy file.

    Returns:
        A validated Policy object.

    Raises:
        PolicyError: If the file is missing, not valid JSON, or fails validation.
    """
    policy_path = Path(path)

    if not policy_path.exists():
        raise PolicyError(f"Policy file not found: {path}")

    try:
        with open(policy_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise PolicyError(f"Invalid JSON in policy file: {e}")

    if not isinstance(data, dict):
        raise PolicyError("Policy file must contain a JSON object.")

    resource = data.get("resource")
    if not resource:
        raise PolicyError("Policy must have a 'resource' field (e.g., \"/home/user/Downloads/**\").")

    operations = data.get("operations", ["read"])
    if isinstance(operations, str):
        operations = [operations]

    ttl = data.get("ttl", 300)
    description = data.get("description", "")

    return Policy(
        resource=resource,
        operations=operations,
        ttl=ttl,
        description=description,
    )


def policy_to_intents(policy: Policy, session_id: str) -> List[Intent]:
    """
    Convert a policy to a list of Intent objects (one per operation).

    Args:
        policy: The policy to convert.
        session_id: The session ID to bind to each intent.

    Returns:
        List of Intent objects.
    """
    prompt = policy.description or f"Policy: {policy.resource}"
    intents = []
    for op in policy.operations:
        intents.append(Intent(
            prompt=prompt,
            resource=policy.resource,
            operation=op,
            issuer="user",
            session_id=session_id,
        ))
    return intents
