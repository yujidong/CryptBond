"""
Guardian Core Exceptions

Custom exception classes for the Guardian access control system.
"""


class GuardianError(Exception):
    """Base exception for all Guardian errors."""
    pass


class IntentValidationError(GuardianError):
    """Raised when intent validation fails."""
    pass


class TokenExpiredError(GuardianError):
    """Raised when a token has expired."""
    pass


class TokenInvalidError(GuardianError):
    """Raised when a token is invalid."""
    pass


class AccessDeniedError(GuardianError):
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


class ConfigurationError(GuardianError):
    """Raised when configuration is invalid."""
    pass


class CryptoError(GuardianError):
    """Raised when cryptographic operations fail."""
    pass


class ReplayAttackError(GuardianError):
    """Raised when a replay attack is detected."""
    pass


class SignatureVerificationError(GuardianError):
    """Raised when signature verification fails."""
    pass
