"""
CryptBond CLI - Operation Interceptor

Intercepts and verifies agent operations against CryptBond tokens.

This module provides the Interceptor class responsible for:
    - Verifying operations against token scope
    - Logging all operations for audit purposes
    - Blocking unauthorized operations
    - Supporting common operations: read, write, delete, list

Usage:
    from cryptbond.cli.interceptor import Interceptor
    from cryptbond.core import Token, IntentBoundCrypto

    interceptor = Interceptor(crypto, token)
    allowed, reason = interceptor.check("/data/file.txt", "read")
    # Returns: (True, "Access granted") or (False, "Resource not authorized")
"""

import logging
import time
import threading
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional, List, Dict, Tuple, Any, Callable
from pathlib import Path

from cryptbond.core.crypto import IntentBoundCrypto
from cryptbond.core.token import Token
from cryptbond.core.intent import Intent, ActionType
from cryptbond.core.exceptions import (
    TokenExpiredError,
    TokenInvalidError,
    AccessDeniedError,
    CryptBondError
)


# Configure module logger
logger = logging.getLogger(__name__)


class OperationType(Enum):
    """Enumeration of supported operation types."""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    LIST = "list"
    RENAME = "rename"
    EXECUTE = "execute"
    CREATE = "create"
    MODIFY = "modify"


class OperationResult(Enum):
    """Enumeration of possible operation results."""
    ALLOWED = "allowed"
    DENIED = "denied"
    ERROR = "error"
    BLOCKED = "blocked"


@dataclass
class AuditLogEntry:
    """
    Represents a single audit log entry.

    Attributes:
        timestamp: ISO format timestamp of the operation
        resource: The resource being accessed
        operation: The operation type
        result: Whether the operation was allowed or denied
        reason: Detailed reason for the result
        token_resource: Resource scope from the token
        token_operation: Operation scope from the token
        session_id: Session identifier
        agent_name: Optional agent name if applicable
        duration_ms: Time taken to verify in milliseconds
        metadata: Additional metadata
    """
    timestamp: str
    resource: str
    operation: str
    result: str
    reason: str
    token_resource: str
    token_operation: str
    session_id: str
    agent_name: str = ""
    duration_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return asdict(self)

    def to_json(self) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict())


@dataclass
class InterceptorConfig:
    """
    Configuration for the Interceptor.

    Attributes:
        log_all_operations: Whether to log all operations (allowed and denied)
        log_allowed: Whether to log allowed operations
        log_denied: Whether to log denied operations
        max_audit_entries: Maximum number of audit entries to keep in memory
        strict_mode: If True, deny operations on any verification error
        default_deny: If True, deny by default when no token is present
        enable_metrics: Whether to collect operation metrics
    """
    log_all_operations: bool = True
    log_allowed: bool = True
    log_denied: bool = True
    max_audit_entries: int = 10000
    strict_mode: bool = True
    default_deny: bool = True
    enable_metrics: bool = True


class InterceptorError(Exception):
    """Base exception for Interceptor errors."""
    pass


class Interceptor:
    """
    Operation interceptor that checks agent operations against CryptBond tokens.

    This class provides a centralized point for verifying that operations
    performed by AI agents are authorized by the CryptBond token system.

    Key Features:
        - Token scope verification
        - Comprehensive audit logging
        - Operation blocking for unauthorized access
        - Support for common operations: read, write, delete, list
        - Thread-safe operation logging
        - Metrics collection

    Example:
        >>> from cryptbond.cli.interceptor import Interceptor
        >>> from cryptbond.core import Token, IntentBoundCrypto, Intent
        >>>
        >>> crypto = IntentBoundCrypto(master_key=b"your-32-byte-master-key-here!")
        >>> intent = Intent(
        ...     prompt="Read configuration files",
        ...     resource="/data/config/*",
        ...     operation="read"
        ... )
        >>> token = crypto.sign(intent, ttl=300)
        >>>
        >>> interceptor = Interceptor(crypto, token)
        >>>
        >>> # Check if operation is allowed
        >>> allowed, reason = interceptor.check("/data/config/app.yaml", "read")
        >>> print(f"Allowed: {allowed}, Reason: {reason}")
        >>>
        >>> # Block unauthorized operation
        >>> try:
        ...     interceptor.block_unauthorized("/data/secrets.txt", "read")
        ... except AccessDeniedError as e:
        ...     print(f"Access denied: {e}")
    """

    # Mapping of operation aliases
    OPERATION_ALIASES = {
        "r": OperationType.READ,
        "w": OperationType.WRITE,
        "d": OperationType.DELETE,
        "l": OperationType.LIST,
        "ls": OperationType.LIST,
        "dir": OperationType.LIST,
        "rm": OperationType.DELETE,
        "del": OperationType.DELETE,
        "mv": OperationType.RENAME,
        "mkdir": OperationType.CREATE,
        "touch": OperationType.CREATE,
    }

    def __init__(
        self,
        crypto: IntentBoundCrypto,
        token: Token,
        config: Optional[InterceptorConfig] = None,
        agent_name: Optional[str] = None
    ):
        """
        Initialize the Interceptor.

        Args:
            crypto: IntentBoundCrypto instance for token verification
            token: CryptBond Token to verify operations against
            config: Optional configuration for the interceptor
            agent_name: Optional agent name for audit logging

        Raises:
            InterceptorError: If crypto or token is None
        """
        if crypto is None:
            raise InterceptorError("IntentBoundCrypto instance is required")
        if token is None:
            raise InterceptorError("Token is required")

        self._crypto = crypto
        self._token = token
        self._config = config or InterceptorConfig()
        self._agent_name = agent_name or "unknown"

        # Thread-safe audit log storage
        self._audit_log: List[AuditLogEntry] = []
        self._audit_lock = threading.Lock()

        # Metrics
        self._metrics = {
            "total_checks": 0,
            "allowed": 0,
            "denied": 0,
            "errors": 0,
            "by_operation": {op.value: 0 for op in OperationType}
        }
        self._metrics_lock = threading.Lock()

        logger.info(
            f"Interceptor initialized for agent '{self._agent_name}' "
            f"(resource: {token.resource}, operation: {token.operation})"
        )

    @property
    def token(self) -> Token:
        """Get the current token."""
        return self._token

    @property
    def config(self) -> InterceptorConfig:
        """Get the current configuration."""
        return self._config

    @property
    def agent_name(self) -> str:
        """Get the agent name."""
        return self._agent_name

    @agent_name.setter
    def agent_name(self, value: str):
        """Set the agent name."""
        self._agent_name = value

    def normalize_operation(self, operation: str) -> str:
        """
        Normalize an operation string to a standard form.

        Args:
            operation: Operation string (e.g., "read", "r", "READ")

        Returns:
            Normalized operation string (e.g., "read")
        """
        # Convert to lowercase
        op_lower = operation.lower().strip()

        # Check if it's an alias
        if op_lower in self.OPERATION_ALIASES:
            return self.OPERATION_ALIASES[op_lower].value

        # Check if it's a valid operation type
        try:
            return OperationType(op_lower).value
        except ValueError:
            # Return as-is if not recognized
            return op_lower

    def check(
        self,
        resource: str,
        operation: str,
        session_id: Optional[str] = None,
        intent: Optional[Intent] = None
    ) -> Tuple[bool, str]:
        """
        Check if an operation is authorized by the token.

        This method verifies the operation against the token scope,
        logs the operation for audit, and returns the result.

        Args:
            resource: The resource path to access
            operation: The operation to perform (e.g., "read", "write")
            session_id: Optional session identifier for session-bound verification
            intent: Optional original intent for intent binding verification

        Returns:
            Tuple of (is_allowed, reason)

        Example:
            >>> allowed, reason = interceptor.check("/data/file.txt", "read")
            >>> if allowed:
            ...     print("Access granted")
            ... else:
            ...     print(f"Access denied: {reason}")
        """
        start_time = time.time()
        normalized_op = self.normalize_operation(operation)

        # Use token's session_id if not provided
        if session_id is None:
            session_id = self._token.session_id

        # Update metrics
        with self._metrics_lock:
            self._metrics["total_checks"] += 1
            if normalized_op in self._metrics["by_operation"]:
                self._metrics["by_operation"][normalized_op] += 1

        try:
            # Verify the operation against the token
            is_allowed, reason = self._crypto.verify(
                token=self._token,
                resource=resource,
                operation=normalized_op,
                session_id=session_id,
                intent=intent
            )

            # Calculate duration
            duration_ms = (time.time() - start_time) * 1000

            # Log the operation
            self._log_operation(
                resource=resource,
                operation=normalized_op,
                is_allowed=is_allowed,
                reason=reason,
                duration_ms=duration_ms
            )

            # Update metrics
            with self._metrics_lock:
                if is_allowed:
                    self._metrics["allowed"] += 1
                else:
                    self._metrics["denied"] += 1

            return is_allowed, reason

        except Exception as e:
            # Handle verification errors
            error_reason = f"Verification error: {str(e)}"
            duration_ms = (time.time() - start_time) * 1000

            logger.error(
                f"Operation check failed: resource={resource}, "
                f"operation={normalized_op}, error={e}"
            )

            # Log the error
            self._log_operation(
                resource=resource,
                operation=normalized_op,
                is_allowed=False,
                reason=error_reason,
                duration_ms=duration_ms
            )

            # Update metrics
            with self._metrics_lock:
                self._metrics["errors"] += 1
                self._metrics["denied"] += 1

            # In strict mode, deny on errors
            if self._config.strict_mode:
                return False, error_reason

            # Re-raise if not in strict mode
            raise

    def block_unauthorized(
        self,
        resource: str,
        operation: str,
        session_id: Optional[str] = None,
        intent: Optional[Intent] = None
    ) -> None:
        """
        Check an operation and raise AccessDeniedError if unauthorized.

        This is a convenience method that combines check() with exception
        raising for easier use in guard clauses.

        Args:
            resource: The resource path to access
            operation: The operation to perform
            session_id: Optional session identifier
            intent: Optional original intent

        Raises:
            AccessDeniedError: If the operation is not authorized

        Example:
            >>> try:
            ...     interceptor.block_unauthorized("/data/file.txt", "write")
            ...     # Proceed with operation
            ... except AccessDeniedError:
            ...     print("Cannot write to file")
        """
        is_allowed, reason = self.check(resource, operation, session_id, intent)

        if not is_allowed:
            raise AccessDeniedError(
                resource=resource,
                operation=operation,
                reason=reason
            )

    def check_read(self, resource: str) -> Tuple[bool, str]:
        """
        Check if read operation is allowed on a resource.

        Args:
            resource: The resource path to read

        Returns:
            Tuple of (is_allowed, reason)
        """
        return self.check(resource, OperationType.READ.value)

    def check_write(self, resource: str) -> Tuple[bool, str]:
        """
        Check if write operation is allowed on a resource.

        Args:
            resource: The resource path to write

        Returns:
            Tuple of (is_allowed, reason)
        """
        return self.check(resource, OperationType.WRITE.value)

    def check_delete(self, resource: str) -> Tuple[bool, str]:
        """
        Check if delete operation is allowed on a resource.

        Args:
            resource: The resource path to delete

        Returns:
            Tuple of (is_allowed, reason)
        """
        return self.check(resource, OperationType.DELETE.value)

    def check_list(self, resource: str) -> Tuple[bool, str]:
        """
        Check if list operation is allowed on a resource.

        Args:
            resource: The resource path to list

        Returns:
            Tuple of (is_allowed, reason)
        """
        return self.check(resource, OperationType.LIST.value)

    def _log_operation(
        self,
        resource: str,
        operation: str,
        is_allowed: bool,
        reason: str,
        duration_ms: float = 0.0,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Log an operation for audit purposes.

        Args:
            resource: The resource accessed
            operation: The operation performed
            is_allowed: Whether the operation was allowed
            reason: The reason for the result
            duration_ms: Time taken for verification
            metadata: Additional metadata
        """
        # Check if we should log this operation
        # If log_all_operations is True, log everything (ignoring individual flags)
        # If log_all_operations is False, check individual flags
        if not self._config.log_all_operations:
            if is_allowed and not self._config.log_allowed:
                return
            if not is_allowed and not self._config.log_denied:
                return
        else:
            # When log_all_operations is True, still respect individual flags
            if is_allowed and not self._config.log_allowed:
                return
            if not is_allowed and not self._config.log_denied:
                return

        # Create audit log entry
        entry = AuditLogEntry(
            timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            resource=resource,
            operation=operation,
            result=OperationResult.ALLOWED.value if is_allowed else OperationResult.DENIED.value,
            reason=reason,
            token_resource=self._token.resource,
            token_operation=self._token.operation,
            session_id=self._token.session_id,
            agent_name=self._agent_name,
            duration_ms=round(duration_ms, 3),
            metadata=metadata or {}
        )

        # Add to audit log (thread-safe)
        with self._audit_lock:
            self._audit_log.append(entry)

            # Trim if exceeds max size
            if len(self._audit_log) > self._config.max_audit_entries:
                self._audit_log = self._audit_log[-self._config.max_audit_entries:]

        # Log to logger
        log_level = logging.INFO if is_allowed else logging.WARNING
        logger.log(
            log_level,
            f"[AUDIT] {entry.result.upper()}: {operation} on {resource} - {reason} "
            f"(session: {self._token.session_id[:8]}..., agent: {self._agent_name})"
        )

    def get_audit_log(
        self,
        limit: Optional[int] = None,
        operation: Optional[str] = None,
        result: Optional[str] = None
    ) -> List[AuditLogEntry]:
        """
        Get audit log entries.

        Args:
            limit: Maximum number of entries to return
            operation: Filter by operation type
            result: Filter by result (allowed/denied)

        Returns:
            List of AuditLogEntry objects
        """
        with self._audit_lock:
            entries = list(self._audit_log)

        # Apply filters
        if operation:
            entries = [e for e in entries if e.operation == operation]
        if result:
            entries = [e for e in entries if e.result == result]

        # Apply limit
        if limit:
            entries = entries[-limit:]

        return entries

    def get_audit_log_as_dicts(
        self,
        limit: Optional[int] = None,
        operation: Optional[str] = None,
        result: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Get audit log entries as dictionaries.

        Args:
            limit: Maximum number of entries to return
            operation: Filter by operation type
            result: Filter by result (allowed/denied)

        Returns:
            List of audit log entries as dictionaries
        """
        entries = self.get_audit_log(limit, operation, result)
        return [e.to_dict() for e in entries]

    def get_audit_log_as_json(
        self,
        limit: Optional[int] = None,
        operation: Optional[str] = None,
        result: Optional[str] = None
    ) -> str:
        """
        Get audit log entries as JSON string.

        Args:
            limit: Maximum number of entries to return
            operation: Filter by operation type
            result: Filter by result (allowed/denied)

        Returns:
            JSON string of audit log entries
        """
        entries = self.get_audit_log_as_dicts(limit, operation, result)
        return json.dumps(entries, indent=2)

    def clear_audit_log(self) -> int:
        """
        Clear the audit log.

        Returns:
            Number of entries cleared
        """
        with self._audit_lock:
            count = len(self._audit_log)
            self._audit_log.clear()
            logger.info(f"Cleared {count} audit log entries")
            return count

    def get_metrics(self) -> Dict[str, Any]:
        """
        Get operation metrics.

        Returns:
            Dictionary containing metrics data
        """
        with self._metrics_lock:
            metrics = dict(self._metrics)

        # Calculate derived metrics
        if metrics["total_checks"] > 0:
            metrics["allow_rate"] = metrics["allowed"] / metrics["total_checks"]
            metrics["deny_rate"] = metrics["denied"] / metrics["total_checks"]
        else:
            metrics["allow_rate"] = 0.0
            metrics["deny_rate"] = 0.0

        return metrics

    def reset_metrics(self) -> None:
        """Reset all metrics to zero."""
        with self._metrics_lock:
            self._metrics = {
                "total_checks": 0,
                "allowed": 0,
                "denied": 0,
                "errors": 0,
                "by_operation": {op.value: 0 for op in OperationType}
            }
        logger.info("Metrics reset")

    def is_token_valid(self) -> Tuple[bool, str]:
        """
        Check if the current token is still valid (not expired).

        Returns:
            Tuple of (is_valid, reason)
        """
        if self._token.is_expired():
            return False, "Token has expired"

        if self._token.remaining_ttl <= 0:
            return False, "Token TTL has expired"

        return True, f"Token valid (remaining TTL: {self._token.remaining_ttl}s)"

    def update_token(self, new_token: Token) -> None:
        """
        Update the token used for verification.

        Args:
            new_token: New Token object to use

        Raises:
            InterceptorError: If new_token is None
        """
        if new_token is None:
            raise InterceptorError("New token cannot be None")

        old_resource = self._token.resource
        old_operation = self._token.operation

        self._token = new_token

        logger.info(
            f"Token updated: resource {old_resource}->{new_token.resource}, "
            f"operation {old_operation}->{new_token.operation}"
        )

    def __repr__(self) -> str:
        """String representation of the interceptor state."""
        return (
            f"Interceptor("
            f"agent={self._agent_name}, "
            f"resource={self._token.resource}, "
            f"operation={self._token.operation}, "
            f"checks={self._metrics['total_checks']}, "
            f"audit_entries={len(self._audit_log)})"
        )


class InterceptorContext:
    """
    Context manager for using an interceptor in a with statement.

    Automatically logs entry and exit, and provides easy access to
    the interceptor for operation checks.

    Example:
        >>> with InterceptorContext(crypto, token, agent_name="my-agent") as interceptor:
        ...     allowed, reason = interceptor.check("/data/file.txt", "read")
        ...     if allowed:
        ...         # Perform operation
        ...         pass
    """

    def __init__(
        self,
        crypto: IntentBoundCrypto,
        token: Token,
        config: Optional[InterceptorConfig] = None,
        agent_name: Optional[str] = None
    ):
        """
        Initialize the context manager.

        Args:
            crypto: IntentBoundCrypto instance
            token: CryptBond Token
            config: Optional configuration
            agent_name: Optional agent name
        """
        self._crypto = crypto
        self._token = token
        self._config = config
        self._agent_name = agent_name
        self._interceptor: Optional[Interceptor] = None

    def __enter__(self) -> Interceptor:
        """Enter the context and create the interceptor."""
        self._interceptor = Interceptor(
            crypto=self._crypto,
            token=self._token,
            config=self._config,
            agent_name=self._agent_name
        )
        logger.info(f"InterceptorContext entered for agent '{self._agent_name}'")
        return self._interceptor

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Exit the context and log summary."""
        if self._interceptor:
            metrics = self._interceptor.get_metrics()
            logger.info(
                f"InterceptorContext exited for agent '{self._agent_name}': "
                f"{metrics['total_checks']} checks, "
                f"{metrics['allowed']} allowed, "
                f"{metrics['denied']} denied"
            )
        return False


# Decorator for protecting functions with interceptor
def with_interceptor(
    resource_arg: str = "path",
    operation: str = "read"
):
    """
    Decorator to protect a function with interceptor verification.

    Args:
        resource_arg: Name of the argument containing the resource path
        operation: The operation type to check

    Example:
        >>> @with_interceptor(resource_arg="filepath", operation="read")
        ... def read_file(filepath: str, interceptor: Interceptor = None):
        ...     with open(filepath, 'r') as f:
        ...         return f.read()
    """
    def decorator(func: Callable) -> Callable:
        def wrapper(*args, **kwargs):
            # Get interceptor from kwargs
            interceptor = kwargs.get('interceptor')

            if interceptor is None:
                raise InterceptorError(
                    f"Function {func.__name__} requires an 'interceptor' keyword argument"
                )

            # Get resource path
            resource = kwargs.get(resource_arg)
            if resource is None:
                raise InterceptorError(
                    f"Resource argument '{resource_arg}' not found in kwargs"
                )

            # Check authorization
            interceptor.block_unauthorized(resource, operation)

            # Call the original function
            return func(*args, **kwargs)

        wrapper.__name__ = func.__name__
        wrapper.__doc__ = func.__doc__
        return wrapper

    return decorator


# Exported API
__all__ = [
    'Interceptor',
    'InterceptorConfig',
    'InterceptorContext',
    'InterceptorError',
    'OperationType',
    'OperationResult',
    'AuditLogEntry',
    'with_interceptor',
]
