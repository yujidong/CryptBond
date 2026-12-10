#!/usr/bin/env python3
"""
CryptBond OpenClaw Integration

Provides seamless integration with OpenClaw AI agents.
"""

import os
import json
import time
import secrets
from typing import Optional, Dict, Callable
from cryptbond.core import (
    Intent, Token, IntentBoundCrypto, intent_from_proposal, confirm_proposed_intent
)
from cryptbond.sdk.client import CryptBondClient


class OpenClawGuard:
    """
    CryptBond protection for OpenClaw agents.

    Usage:
        from cryptbond.integrations.openclaw import OpenClawGuard
        from cryptbond import Intent

        # Define intent
        intent = Intent(
            prompt="Organize files in Downloads folder",
            resource="/home/user/Downloads",
            operation="read",
            issuer="user"
        )

        # Create guard
        guard = OpenClawGuard(
            workspace="/home/user/workspace",
            master_key=os.environ.get("CRYPTBOND_MASTER_KEY").encode()
        )

        # Protect and run
        guard.protect(intent)
        # ... run OpenClaw agent ...
        guard.stop()
    """

    def __init__(
        self,
        workspace: str,
        master_key: Optional[bytes] = None,
        audit_log: Optional[str] = None,
        require_ceiling: bool = False,
        confirmation_authority=None,
    ):
        """
        Initialize OpenClaw guard.

        Supports two modes:
        1. Daemon mode (preferred): Set CRYPTBOND_DAEMON_SOCKET or
           CRYPTBOND_DAEMON_PORT environment variables. The client does
           NOT hold the master key.
        2. Direct key mode (testing only): Pass master_key directly.

        Args:
            workspace: The workspace directory to protect
            master_key: Master key for cryptographic operations (optional,
                        uses daemon if not provided)
            audit_log: Optional path for audit log file
        """
        self.workspace = os.path.abspath(workspace)
        self.audit_log = audit_log
        self.confirmation_authority = confirmation_authority

        # Prefer daemon mode for key isolation
        daemon_socket = os.environ.get("CRYPTBOND_DAEMON_SOCKET")
        daemon_port = os.environ.get("CRYPTBOND_DAEMON_PORT")

        if daemon_socket:
            self.client = CryptBondClient.from_daemon(socket_path=daemon_socket)
            self.master_key = None  # No key in daemon mode
        elif daemon_port:
            self.client = CryptBondClient.from_daemon(
                port=int(daemon_port)
            )
            self.master_key = None  # No key in daemon mode
        elif master_key:
            # Fallback to direct key (testing only)
            self.master_key = master_key
            self.client = CryptBondClient(master_key=master_key, require_ceiling=require_ceiling)
        else:
            # Last resort: try env var or generate temporary key
            env_key = os.environ.get("CRYPTBOND_MASTER_KEY")
            if env_key:
                self.master_key = env_key.encode()
            else:
                self.master_key = secrets.token_bytes(32)
            self.client = CryptBondClient(master_key=self.master_key, require_ceiling=require_ceiling)

        self.current_token: Optional[Token] = None
        self.current_intent: Optional[Intent] = None

    def protect(self, intent: Intent, ttl: int = 300,
                confirmation: Optional[dict] = None) -> Token:
        """
        Protect the workspace with the given intent.

        Args:
            intent: The intent defining allowed operations
            ttl: Token validity in seconds

        Returns:
            Authorization token
        """
        self.current_intent = intent
        self.current_token = self.client.authorize(intent, ttl, confirmation=confirmation)

        # Log protection start
        self._log_event("protection_started", {
            "workspace": self.workspace,
            "intent": intent.to_dict(),
            "token_expires": self.current_token.expiration
        })

        return self.current_token

    def protect_proposal(self, prompt: str, resource: str, operation: str,
                         confirm: Callable[[Intent], bool], ttl: int = 300) -> Token:
        """Issue a token for an agent proposal only after user confirmation.

        The callback receives the complete candidate scope and must return True
        explicitly. A false return raises ClarificationRequired before signing.
        """
        candidate = intent_from_proposal(
            prompt=prompt, resource=resource, operation=operation,
            session_id=f"proposal-{secrets.token_hex(8)}",
        )
        if self.master_key is None and self.confirmation_authority is None:
            from cryptbond.core.exceptions import ClarificationRequired
            raise ClarificationRequired(
                "Daemon-mode proposals require an independent confirmation authority.",
                resource=resource, operation=operation,
            )
        if not confirm(candidate):
            # Reuse the issuance-boundary exception so callers can render a question.
            from cryptbond.core.exceptions import ClarificationRequired
            raise ClarificationRequired(
                "Confirm or revise the agent-proposed scope before issuance.",
                resource=resource, operation=operation,
            )
        confirmed = confirm_proposed_intent(candidate, True)
        self._log_event("proposal_confirmed", {
            "resource": resource,
            "operation": operation,
            "proposal_origin": "agent",
        })
        if self.master_key is None:
            challenge = self.client.create_confirmation_challenge(confirmed)
            proof = self.confirmation_authority.approve(confirmed, challenge, True)
            return self.protect(confirmed, ttl=ttl, confirmation=proof)
        return self.protect(confirmed, ttl=ttl)

    def verify(self, resource: str, operation: str) -> bool:
        """
        Verify if an operation is authorized.

        Args:
            resource: The resource being accessed
            operation: The operation being performed

        Returns:
            True if authorized, False otherwise
        """
        if not self.current_token:
            return False

        return self.client.verify(
            self.current_token,
            resource,
            operation,
            self.current_intent
        )

    def block_unauthorized(self, resource: str, operation: str) -> None:
        """
        Verify an operation and raise AccessDeniedError if unauthorized.

        This is the primary integration method — wrap agent tool calls
        with this to enforce access control.

        Args:
            resource: The resource being accessed
            operation: The operation being performed

        Raises:
            AccessDeniedError: If the operation is not authorized
        """
        from cryptbond.core.exceptions import AccessDeniedError

        if not self.verify(resource, operation):
            raise AccessDeniedError(
                resource=resource,
                operation=operation,
                reason=f"Operation '{operation}' on '{resource}' not authorized by current token"
            )

    def stop(self):
        """Stop protection and revoke tokens."""
        if self.current_token:
            self.client.revoke(self.current_token)
            self._log_event("protection_stopped", {
                "workspace": self.workspace
            })

        self.current_token = None
        self.current_intent = None

    def status(self) -> Dict:
        """
        Get current protection status.

        Returns:
            Status dictionary
        """
        return {
            "workspace": self.workspace,
            "protected": self.current_token is not None,
            "token_valid": self.current_token is not None and not self.current_token.is_expired(),
            "remaining_ttl": self.current_token.remaining_ttl if self.current_token else 0
        }

    def _log_event(self, event_type: str, details: Dict):
        """Log an event to audit log."""
        event = {
            "timestamp": time.time(),
            "event_type": event_type,
            "details": details
        }

        if self.audit_log:
            try:
                with open(self.audit_log, "a") as f:
                    f.write(json.dumps(event) + "\n")
            except Exception as e:
                print(f"Warning: Failed to write audit log: {e}")
