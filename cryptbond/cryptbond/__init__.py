"""
CryptBond: Intent-Bound Token Authorization System

A cryptographic authorization system that enables regular users to delegate
scoped permissions to AI agents without administrator involvement.

Core Innovation:
    - Intent-bound tokens: Cryptographically bound to user-declared intents
    - User-controlled delegation: No administrator required
    - Fine-grained scoping: Resource + operation level control
"""

__version__ = "0.1.0"
__author__ = "Yuji Dong <yuji.dong@outlook.com>"

from cryptbond.core import (
    Intent,
    Token,
    IntentBoundCrypto,
    ActionType,
    CryptoError,
    TokenExpiredError,
    TokenInvalidError,
    AccessDeniedError,
    ReplayAttackError,
    SignatureVerificationError
)

__all__ = [
    # Core classes
    "Intent",
    "Token",
    "IntentBoundCrypto",
    "ActionType",
    # Exceptions
    "CryptoError",
    "TokenExpiredError",
    "TokenInvalidError",
    "AccessDeniedError",
    "ReplayAttackError",
    "SignatureVerificationError",
]
