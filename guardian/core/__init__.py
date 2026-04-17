"""
CryptBond Core Layer

This module provides the core cryptographic components for the CryptBond
Intent-Bound Token access control system.

The core layer is designed to be:
    - Concise: ~300 lines total
    - Pure logic: Zero external dependencies (Python standard library only)
    - Cross-platform: Works on any Python 3.9+ environment
    - Reference-ready: Suitable for academic paper citations

Security Guarantees (Sprint 1):
    1. Unforgeable: Cannot generate valid tokens without master_key
    2. Tamper-proof: Any modification invalidates the signature
    3. Session-bound: Tokens are bound to session_id, preventing theft across sessions
    4. Intent-bound: Tokens are cryptographically bound to specific intents
    5. Multi-use within session: Tokens can be used multiple times in the same session

Sprint 1 Changes:
    - Added session_id field to Token (replaces nonce for replay prevention)
    - sign() now accepts session_id parameter
    - verify() now validates session_id match
    - Removed nonce-based replay prevention (replaced by session binding)

Usage:
    from guardian.core import Intent, IntentBoundCrypto, Token

    # Create crypto manager
    crypto = IntentBoundCrypto(master_key=b"your-32-byte-secret-key-here")

    # Define intent with session_id
    intent = Intent(
        prompt="Organize download folder",
        resource="/home/user/Downloads",
        operation="read",
        issuer="user",
        session_id="user-session-123"
    )

    # Generate token (session_id from intent or explicit parameter)
    token = crypto.sign(intent, ttl=300, session_id="user-session-123")

    # Verify operation (must provide session_id for session-bound verification)
    allowed, reason = crypto.verify(
        token,
        resource="/home/user/Downloads/file.txt",
        operation="read",
        session_id="user-session-123",
        intent=intent
    )

    # Token can be verified multiple times within the same session
    allowed2, reason2 = crypto.verify(
        token,
        resource="/home/user/Downloads/other.txt",
        operation="read",
        session_id="user-session-123"
    )
"""

from .intent import Intent, ActionType
from .token import Token
from .crypto import IntentBoundCrypto
from .session import SessionContext, create_session, verify_session
from .exceptions import (
    CryptBondError,
    IntentValidationError,
    TokenExpiredError,
    TokenInvalidError,
    AccessDeniedError,
    ConfigurationError,
    CryptoError,
    ReplayAttackError,
    SignatureVerificationError
)

__all__ = [
    # Core classes
    "Intent",
    "Token",
    "IntentBoundCrypto",
    "ActionType",

    # Secure session establishment
    "SessionContext",
    "create_session",
    "verify_session",

    # Exceptions
    "CryptBondError",
    "IntentValidationError",
    "TokenExpiredError",
    "TokenInvalidError",
    "AccessDeniedError",
    "ConfigurationError",
    "CryptoError",
    "ReplayAttackError",
    "SignatureVerificationError",
]

__version__ = "0.1.0"
