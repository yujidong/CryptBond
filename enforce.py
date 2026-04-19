"""
CryptBond Enforcement Module

Reads CRYPTBOND_TOKEN from the environment and provides verified
file operations. This is the agent-side component that makes
``cryptbond protect`` actually enforce access control.

Usage in agent code::

    import cryptbond.enforce

    # Check if enforcement is active
    if cryptbond.enforce.is_active():
        print("Running under CryptBond protection")

    # Verify an operation before performing it
    allowed, reason = cryptbond.enforce.check("/data/file.txt", "read")
    if allowed:
        data = open("/data/file.txt").read()
    else:
        raise PermissionError(f"Blocked: {reason}")

    # Or use the blocking variant (raises AccessDeniedError)
    cryptbond.enforce.block_unauthorized("/data/file.txt", "write")

Environment Variables
---------------------
CRYPTBOND_TOKEN
    JSON-serialized token, set by ``cryptbond protect``.
CRYPTBOND_SESSION_ID
    Session identifier, set by ``cryptbond protect``.
CRYPTBOND_MASTER_KEY
    Hex-encoded master key. Required for token verification.
    Set this if not using ``cryptbond protect`` (e.g., manual integration).
"""

import json
import os
import logging
from typing import Optional, Tuple

from cryptbond.core import IntentBoundCrypto, Token
from cryptbond.core.exceptions import AccessDeniedError, CryptoError

logger = logging.getLogger(__name__)

# Module-level state
_crypto: Optional[IntentBoundCrypto] = None
_token: Optional[Token] = None
_session_id: Optional[str] = None
_initialized = False


def _init():
    """Initialize enforcement from environment variables."""
    global _crypto, _token, _session_id, _initialized

    if _initialized:
        return

    _initialized = True

    token_json = os.environ.get("CRYPTBOND_TOKEN")
    session_id = os.environ.get("CRYPTBOND_SESSION_ID")

    if not token_json:
        logger.debug("CRYPTBOND_TOKEN not set — enforcement inactive")
        return

    # Get master key
    master_key_hex = os.environ.get("CRYPTBOND_MASTER_KEY")
    if not master_key_hex:
        logger.warning(
            "CRYPTBOND_TOKEN is set but CRYPTBOND_MASTER_KEY is not. "
            "Cannot verify token. Enforcement inactive."
        )
        return

    try:
        master_key = bytes.fromhex(master_key_hex)
    except ValueError:
        logger.warning("CRYPTBOND_MASTER_KEY is not valid hex. Enforcement inactive.")
        return

    if len(master_key) < 32:
        logger.warning("CRYPTBOND_MASTER_KEY is too short (<32 bytes). Enforcement inactive.")
        return

    # Deserialize token
    try:
        token_data = json.loads(token_json)
        if isinstance(token_data, list):
            # Multiple tokens — use the first one
            token_data = token_data[0]
        token = Token.from_dict(token_data)
    except Exception as e:
        logger.warning(f"Failed to deserialize CRYPTBOND_TOKEN: {e}")
        return

    # Initialize crypto
    _crypto = IntentBoundCrypto(master_key)
    _token = token
    _session_id = session_id or token.session_id

    logger.info(
        f"CryptBond enforcement active: resource={token.resource}, "
        f"operation={token.operation}, session={token.session_id[:16]}..."
    )


def is_active() -> bool:
    """Check if CryptBond enforcement is active.

    Returns True if CRYPTBOND_TOKEN and CRYPTBOND_MASTER_KEY are
    properly configured in the environment.
    """
    _init()
    return _token is not None and _crypto is not None


def check(resource: str, operation: str) -> Tuple[bool, str]:
    """Check if an operation on a resource is authorized.

    Args:
        resource: File path to access.
        operation: Operation type (read, write, delete).

    Returns:
        Tuple of (is_allowed, reason).
    """
    _init()

    if _token is None or _crypto is None:
        # No enforcement — allow everything
        return True, "No CryptBond enforcement active"

    allowed, reason = _crypto.verify(
        _token,
        resource=resource,
        operation=operation,
        session_id=_session_id,
    )
    return allowed, reason


def block_unauthorized(resource: str, operation: str) -> None:
    """Verify an operation and raise AccessDeniedError if unauthorized.

    Args:
        resource: File path to access.
        operation: Operation type (read, write, delete).

    Raises:
        AccessDeniedError: If the operation is not authorized.
    """
    allowed, reason = check(resource, operation)
    if not allowed:
        raise AccessDeniedError(
            resource=resource,
            operation=operation,
            reason=reason,
        )


def get_token() -> Optional[Token]:
    """Get the current enforcement token, or None if inactive."""
    _init()
    return _token


def get_scope() -> Optional[str]:
    """Get the resource scope of the current token, or None if inactive."""
    _init()
    return _token.resource if _token else None


def get_operations() -> Optional[str]:
    """Get the operation scope of the current token, or None if inactive."""
    _init()
    return _token.operation if _token else None
