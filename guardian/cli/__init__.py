"""
CryptBond CLI - Command Line Interface

Provides command-line tools for running AI agents with CryptBond protection.

Commands:
    run       Run an AI agent with CryptBond protection
    approve   Approve a pending permission request
    status    Show current session status
    audit     View audit log of agent actions
"""

from .main import cli, main
from .intent_parser import IntentParser, parse_intent
from .agent_manager import (
    AgentManager,
    AgentConfig,
    AgentStatus,
    AgentType,
    ProcessInfo,
    AgentNotFoundError,
    AgentAlreadyRunningError,
    AgentTimeoutError,
    AgentProcessError,
)
from .interceptor import (
    Interceptor,
    InterceptorConfig,
    InterceptorContext,
    InterceptorError,
    OperationType,
    OperationResult,
    AuditLogEntry,
    with_interceptor,
)

__all__ = [
    # Main CLI
    "cli",
    "main",
    # Intent parsing
    "IntentParser",
    "parse_intent",
    # Agent management
    "AgentManager",
    "AgentConfig",
    "AgentStatus",
    "AgentType",
    "ProcessInfo",
    "AgentNotFoundError",
    "AgentAlreadyRunningError",
    "AgentTimeoutError",
    "AgentProcessError",
    # Operation interception
    "Interceptor",
    "InterceptorConfig",
    "InterceptorContext",
    "InterceptorError",
    "OperationType",
    "OperationResult",
    "AuditLogEntry",
    "with_interceptor",
]
