"""Agent-proposed scope remains subordinate to user confirmation and policy."""

import pytest

from cryptbond.core import (
    ClarificationRequired,
    IntentBoundCrypto,
    ScopeCeilingError,
    confirm_proposed_intent,
    intent_from_proposal,
)
from cryptbond.integrations.openclaw.guard import OpenClawGuard


KEY = b"p" * 32


def test_proposal_requires_explicit_confirmation(tmp_path):
    guard = OpenClawGuard(str(tmp_path), master_key=KEY)
    with pytest.raises(ClarificationRequired, match="before issuance"):
        guard.protect_proposal("update the report", "/tmp/report.txt", "write",
                               confirm=lambda candidate: False)
    assert guard.current_token is None


def test_confirmed_proposal_is_signed_with_origin(tmp_path):
    guard = OpenClawGuard(str(tmp_path), master_key=KEY)
    token = guard.protect_proposal(
        "update the report", "/tmp/report.txt", "write",
        confirm=lambda candidate: candidate.resource == "/tmp/report.txt",
    )
    assert token.constraints["proposal_origin"] == "agent"
    assert token.constraints["user_confirmed"] is True
    assert guard.verify("/tmp/report.txt", "write")
    assert not guard.verify("/tmp/other.txt", "write")


def test_organizational_ceiling_still_rejects_confirmed_proposal():
    crypto = IntentBoundCrypto(KEY)
    crypto.set_ceiling([("/srv/allowed/**", "write")])
    candidate = intent_from_proposal("update", "/srv/forbidden/a", "write", session_id="s1")
    confirmed = confirm_proposed_intent(candidate, True)
    with pytest.raises(ScopeCeilingError):
        crypto.sign(confirmed, session_id="s1")


def test_proposal_cannot_be_empty():
    with pytest.raises(Exception):
        intent_from_proposal("update", "", "write")


def test_confirmation_returns_new_intent_without_mutating_candidate():
    candidate = intent_from_proposal("read", "/tmp/a", "read")
    confirmed = confirm_proposed_intent(candidate, True)
    assert candidate.constraints["user_confirmed"] is False
    assert confirmed.constraints["user_confirmed"] is True
