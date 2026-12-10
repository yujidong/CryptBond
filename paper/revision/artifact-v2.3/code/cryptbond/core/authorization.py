"""Scope proposal and confirmation before token issuance.

An agent may propose a concrete resource and operation because it knows the tool
surface. The proposal is not authority: a user must confirm it, and any configured
organizational ceiling is still checked when the confirmed intent is signed.
"""

from __future__ import annotations

from dataclasses import replace

from .exceptions import ClarificationRequired, IntentValidationError
from .intent import Intent


def intent_from_proposal(prompt: str, resource: str, operation: str,
                         session_id: str = "", issuer: str = "user") -> Intent:
    """Build an unconfirmed intent from an agent-supplied scope proposal."""
    if not prompt or not resource or not operation:
        raise IntentValidationError("A proposal needs prompt, resource, and operation")
    return Intent(
        prompt=prompt,
        resource=resource,
        operation=operation,
        issuer=issuer,
        session_id=session_id,
        constraints={"proposal_origin": "agent", "user_confirmed": False},
    )


def confirm_proposed_intent(candidate: Intent, confirmed: bool) -> Intent:
    """Return a confirmed intent, or refuse to proceed to token issuance."""
    if not confirmed:
        raise ClarificationRequired(
            "The proposed scope was not confirmed; no token will be issued.",
            resource=candidate.resource,
            operation=candidate.operation,
        )
    constraints = dict(candidate.constraints)
    constraints["user_confirmed"] = True
    return replace(candidate, constraints=constraints)
