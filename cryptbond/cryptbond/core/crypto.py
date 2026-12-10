"""
Core Cryptographic Module

Implements the Intent-Bound Token cryptographic scheme.

Security Guarantees:
    1. Unforgeable: Cannot generate valid signatures without master_key
    2. Tamper-proof: Any modification invalidates the signature
    3. Session-bound: Tokens are bound to session_id, preventing theft across sessions
    4. Intent-bound: Tokens are cryptographically bound to specific intents
    5. Multi-use within session: Tokens can be used multiple times in the same session
"""

import hmac
import hashlib
import json
import fnmatch
import os
import re
import time
import secrets
from typing import Tuple, Optional
from .intent import Intent
from .token import Token
from .session import SessionContext, create_session, verify_session
from .exceptions import (
    TokenExpiredError,
    TokenInvalidError,
    AccessDeniedError,
    SignatureVerificationError,
    CryptoError,
    ScopeCeilingError,
    ConfigurationError,
    ClarificationRequired,
)


def _operation_allowed(token_operation: str, requested: str) -> bool:
    """Prerequisite-read closure.

    A credential that authorizes writing, deleting, organizing, or moving a
    resource also admits reading that same resource: the read is a prerequisite
    of the authorized operation, not a separate grant. The resource check still
    applies, so the closure never widens the resource scope.
    """
    if token_operation == requested:
        return True
    if token_operation == "*":
        return True
    return requested == "read" and token_operation in ("write", "delete", "organize", "move")


class IntentBoundCrypto:
    """
    Intent-bound cryptographic credential scheme.

    Core Innovation:
        - Credentials are cryptographically bound to intents, not simple permission lists
        - Users can self-issue credentials without administrator intervention
        - Tamper-proof, session-bound, and prevents privilege escalation
        - An optional organizational ceiling bounds what any user may be issued
    """

    def __init__(self, master_key: bytes, require_ceiling: bool = False):
        """
        Initialize the cryptographic manager.

        Args:
            master_key: Master key (at least 32 bytes)

        Raises:
            CryptoError: If master_key is too short
        """
        if len(master_key) < 32:
            raise CryptoError("Master key must be at least 32 bytes")
        self.master_key = master_key
        self._ceiling = None  # None: no organizational ceiling configured
        self._require_ceiling = bool(require_ceiling)

    def set_ceiling(self, rules):
        """Install an organizational ceiling as a list of (pattern, operation) rules.

        Issuance is refused when the requested scope falls outside every rule, so the
        effective authority of any user is the intersection of the stated intent and
        the administrator's policy.  Pass None to remove the ceiling.
        """
        if rules is None and self._require_ceiling:
            raise ConfigurationError("Production mode requires an organizational ceiling")
        if rules is not None:
            rules = [(str(pattern), str(op)) for pattern, op in rules]
        self._ceiling = rules

    def clear_ceiling(self):
        if self._require_ceiling:
            raise ConfigurationError("Production mode does not permit clearing the ceiling")
        self._ceiling = None

    def ceiling_allows(self, intent) -> bool:
        """True when the intent is inside the configured ceiling (or none is set)."""
        if self._ceiling is None:
            return True
        for pattern, operation in self._ceiling:
            if operation not in ("*", intent.operation):
                continue
            if self._resource_matches(intent.resource, pattern):
                return True
        return False

    @staticmethod
    def _build_message(resource: str, operation: str, intent_hash: str,
                       session_id: str, timestamp: int, expiration: int,
                       constraints: Optional[dict] = None,
                       session_created_at: float = 0.0,
                       session_hmac: str = "") -> str:
        """
        Build the HMAC message using length-prefixed encoding.

        Each variable-length field is prefixed with its character length,
        eliminating ambiguity for field values that contain the delimiter
        character (e.g., Windows drive letters with colons).
        """
        message = (
            f"{len(resource)}:{resource}:"
            f"{len(operation)}:{operation}:"
            f"{len(intent_hash)}:{intent_hash}:"
            f"{len(session_id)}:{session_id}:"
            f"{timestamp}:{expiration}"
        )
        if session_hmac:
            message += f":{session_created_at}:{len(session_hmac)}:{session_hmac}"
        if constraints:
            encoded = json.dumps(constraints, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            message += f":{len(encoded)}:{encoded}"
        return message

    def _session_context_for(self, session_id: str) -> SessionContext:
        created_at = time.time()
        session_hmac = hmac.new(
            self.master_key,
            f"{session_id}:{created_at}".encode(),
            hashlib.sha256,
        ).hexdigest()
        return SessionContext(session_id, created_at, session_hmac)

    def establish_session(self) -> SessionContext:
        """
        Securely establish a new session.

        The session_id is generated cryptographically (secrets.token_hex(16))
        and bound to the master_key via HMAC. This prevents agents from
        fabricating arbitrary session IDs, because the enforcement layer can
        verify the HMAC using verify_session().

        Returns:
            SessionContext with session_id, created_at, and session_hmac.
        """
        return create_session(self.master_key)

    def verify_session_context(self, session: SessionContext) -> bool:
        """
        Verify that a session was legitimately established by CryptBond.

        This should be called by the enforcement layer before trusting a
        session_id. It confirms the session_hmac was computed with the
        master_key, proving the session was created by a legitimate CryptBond
        instance and not fabricated by the agent.

        Args:
            session: The SessionContext to verify.

        Returns:
            True if the session is legitimate, False otherwise.
        """
        return verify_session(self.master_key, session)

    def sign(self, intent: Intent, ttl: int = 300, session_id: Optional[str] = None) -> Token:
        """
        Issue an intent-bound credential.

        Args:
            intent: User intent
            ttl: Credential validity period in seconds
            session_id: Session identifier (uses intent.session_id or generates one if not provided)

        Returns:
            Token object

        Core Algorithm:
            Token = {
                intent_hash: SHA256(Intent),
                signature: HMAC(MasterKey, len(resource):resource:len(operation):operation:...),
                session_id: session identifier,
                timestamp: current_time,
                ttl: validity_period
            }
        """
        if self._require_ceiling and self._ceiling is None:
            raise ConfigurationError("Production mode requires an organizational ceiling before signing")
        if intent.constraints.get("proposal_origin") == "agent" and not intent.constraints.get("user_confirmed"):
            raise ClarificationRequired(
                "Agent-proposed scope must be confirmed before signing",
                resource=intent.resource,
                operation=intent.operation,
            )
        if not self.ceiling_allows(intent):
            raise ScopeCeilingError(
                f"Scope {intent.operation} on {intent.resource} is outside the organizational ceiling"
            )

        # Use provided session_id, fall back to intent.session_id, or generate new one
        if session_id is None:
            session_id = intent.session_id if intent.session_id else secrets.token_hex(16)
        session = self._session_context_for(session_id)

        # Current timestamp (integer for precision)
        timestamp = int(time.time())
        expiration = timestamp + ttl

        # Calculate intent hash (ensures credential-intent binding)
        intent_hash = intent.hash()

        # Build signature message using length-prefixed encoding
        message = self._build_message(
            intent.resource, intent.operation, intent_hash, session_id,
            timestamp, expiration, constraints=intent.constraints,
            session_created_at=session.created_at,
            session_hmac=session.session_hmac,
        )

        # HMAC-SHA256 signature
        signature = hmac.new(
            self.master_key,
            message.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()

        return Token(
            resource=intent.resource,
            operation=intent.operation,
            intent_hash=intent_hash,
            signature=signature,
            session_id=session_id,
            timestamp=timestamp,
            ttl=ttl,
            expiration=expiration,
            issuer=intent.issuer,
            constraints=dict(intent.constraints),
            session_created_at=session.created_at,
            session_hmac=session.session_hmac,
        )

    def verify(
        self,
        token: Token,
        resource: str,
        operation: str,
        session_id: str,
        intent: Optional[Intent] = None
    ) -> Tuple[bool, str]:
        """
        Verify if an operation is authorized by the token.

        Args:
            token: Token object
            resource: Requested resource
            operation: Requested operation
            session_id: Current session identifier (mandatory, prevents token theft across sessions)
            intent: Original intent (optional, for intent binding verification)

        Returns:
            Tuple of (is_allowed, reason)

        Verification Steps:
            1. Check expiration time
            2. Check session match (prevents token theft)
            3. Verify intent hash (ensure token-intent binding)
            4. Verify signature (prevent tampering)
            5. Check operation scope
            6. Check resource scope

        Note: Tokens can be verified multiple times within the same session.
        """
        # 1. Check expiration
        if token.is_expired():
            return False, "Token expired"

        # 2. Check session match (mandatory - prevents token theft across sessions)
        if not hmac.compare_digest(token.session_id.encode('utf-8'), session_id.encode('utf-8')):
            return False, "Session mismatch"
        if token.session_hmac:
            session = SessionContext(
                session_id=token.session_id,
                created_at=token.session_created_at,
                session_hmac=token.session_hmac,
            )
            if not verify_session(self.master_key, session):
                return False, "Invalid session"

        # 3. Verify intent hash (if intent provided)
        if intent is not None:
            current_intent_hash = intent.hash()
            if not hmac.compare_digest(token.intent_hash, current_intent_hash):
                return False, "Intent hash mismatch"

        # 4. Verify signature (prevent tampering)
        message = self._build_message(
            token.resource, token.operation, token.intent_hash,
            token.session_id, token.timestamp, token.expiration,
            constraints=token.constraints,
            session_created_at=token.session_created_at,
            session_hmac=token.session_hmac,
        )
        expected_signature = hmac.new(
            self.master_key,
            message.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(token.signature, expected_signature):
            return False, "Invalid signature"

        # 5. Check operation scope, with prerequisite-read closure
        if not _operation_allowed(token.operation, operation):
            return False, "Operation not authorized"

        # 6. Check resource scope
        if not self._resource_matches(resource, token.resource):
            return False, "Resource not authorized"

        # No nonce tracking - tokens can be used multiple times within the session
        return True, "Access granted"

    def verify_token_only(
        self,
        token: Token,
        resource: str,
        operation: str,
        session_id: str
    ) -> Tuple[bool, str]:
        """
        Verify token validity with mandatory session binding.

        Session_id is required. This ensures tokens cannot be replayed across sessions.

        Args:
            token: Token object
            resource: Requested resource
            operation: Requested operation
            session_id: Session identifier (mandatory)

        Returns:
            Tuple of (is_valid, reason)
        """
        # Check expiration
        if token.is_expired():
            return False, "Token expired"

        # Check session match (mandatory)
        if not hmac.compare_digest(token.session_id.encode('utf-8'), session_id.encode('utf-8')):
            return False, "Session mismatch"
        if token.session_hmac:
            session = SessionContext(
                session_id=token.session_id,
                created_at=token.session_created_at,
                session_hmac=token.session_hmac,
            )
            if not verify_session(self.master_key, session):
                return False, "Invalid session"

        # Verify signature
        message = self._build_message(
            token.resource, token.operation, token.intent_hash,
            token.session_id, token.timestamp, token.expiration,
            constraints=token.constraints,
            session_created_at=token.session_created_at,
            session_hmac=token.session_hmac,
        )
        expected_signature = hmac.new(
            self.master_key,
            message.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(token.signature, expected_signature):
            return False, "Invalid signature"

        # Check operation scope
        if token.operation != operation:
            return False, "Operation mismatch"

        # Check resource scope
        if not self._resource_matches(resource, token.resource):
            return False, "Resource mismatch"

        return True, "Token valid"

    def _resource_matches(self, resource: str, pattern: str) -> bool:
        """
        Check if a resource matches a pattern using path-aware matching.

        - '*' matches any characters EXCEPT path separators (single directory level)
        - '**' matches any characters including path separators (recursive)
        - '/path/**' matches both /path and /path/subtree (parent + descendants)
        - Path traversal (..) is resolved via normpath before matching
        - Hidden entries are part of the subtree: '/dir/**' covers '/dir/.git/config'
          and '/dir/.gitignore'.  The scope names a directory tree, and everything
          inside that tree is authorised; this keeps git and other tools usable
          inside an authorised workspace.

        Args:
            resource: Actual resource path
            pattern: Pattern (supports *, ?, ** wildcards)

        Returns:
            True if matches, False otherwise
        """
        # Normalize both paths to resolve .. components
        norm_resource = os.path.normpath(resource)
        norm_pattern = os.path.normpath(pattern)

        # Exact match
        if norm_resource == norm_pattern:
            return True

        # Prefix match: /path/** also matches /path itself
        # This is standard glob behavior - listing a directory requires access to the dir
        if norm_pattern.endswith('**'):
            prefix = os.path.normpath(norm_pattern[:-2])  # strip **
            if norm_resource == prefix:
                return True

        # Build regex from pattern
        # Split pattern on ** first, then handle * and ? within each segment
        parts = norm_pattern.split('**')
        regex_parts = []
        for i, part in enumerate(parts):
            escaped = ''
            for ch in part:
                if ch == '*':
                    escaped += '[^/\\\\]*'  # match anything except path sep
                elif ch == '?':
                    escaped += '[^/\\\\]'   # single char except path sep
                else:
                    escaped += re.escape(ch)
            regex_parts.append(escaped)

        # Join with .* for ** (matches across path separators)
        if len(regex_parts) > 1:
            regex = '.*'.join(regex_parts)
        else:
            regex = regex_parts[0]

        return bool(re.fullmatch(regex, norm_resource))
