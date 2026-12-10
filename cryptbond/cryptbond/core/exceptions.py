"""
CryptBond Core Exceptions

Custom exception classes for the CryptBond access control system.
"""


class CryptBondError(Exception):
    """Base exception for all CryptBond errors."""
    pass


class IntentValidationError(CryptBondError):
    """Raised when intent validation fails."""
    pass


class TokenExpiredError(CryptBondError):
    """Raised when a token has expired."""
    pass


class TokenInvalidError(CryptBondError):
    """Raised when a token is invalid."""
    pass


class AccessDeniedError(CryptBondError):
    """Raised when access is denied."""

    def __init__(self, resource: str, operation: str, reason: str):
        """
        Initialize AccessDeniedError.

        Args:
            resource: The resource that was accessed
            operation: The operation that was attempted
            reason: The reason for denial
        """
        self.resource = resource
        self.operation = operation
        self.reason = reason
        super().__init__(
            f"Access denied for {operation} on {resource}: {reason}"
        )


class ConfigurationError(CryptBondError):
    """Raised when configuration is invalid."""
    pass


class CryptoError(CryptBondError):
    """Raised when cryptographic operations fail."""
    pass


class ScopeCeilingError(CryptBondError):
    """Raised when a requested scope falls outside the organizational ceiling."""
    pass


class ClarificationRequired(CryptBondError):
    """Raised before issuance when a parsed scope needs user confirmation."""

    def __init__(self, question: str, resource: str = "", operation: str = "",
                 confidence: float = 0.0):
        self.question = question
        self.resource = resource
        self.operation = operation
        self.confidence = confidence
        super().__init__(question)


class ReplayAttackError(CryptBondError):
    """Raised when a replay attack is detected."""
    pass


class SignatureVerificationError(CryptBondError):
    """Raised when signature verification fails."""
    pass
