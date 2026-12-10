import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from cryptbond.core import (
    ClarificationRequired,
    Intent,
    IntentBoundCrypto,
    SessionContext,
    Token,
    confirm_proposed_intent,
    create_session,
    intent_from_proposal,
    verify_session,
)
from cryptbond.daemon.protocol import (
    DaemonRequest,
    build_confirmation_proof,
    build_hmac_payload,
    compute_request_hmac,
    verify_confirmation_proof,
)
from cryptbond.daemon.server import CryptBondDaemon


KEY = b"s" * 32


def make_intent(session_id="session-a", confirmed=True):
    return Intent(
        prompt="read the report",
        resource="/tmp/report.txt",
        operation="read",
        issuer="user",
        session_id=session_id,
        constraints={"user_confirmed": confirmed},
    )


def make_token(crypto, intent, created_at, session_hmac):
    timestamp = int(time.time())
    expiration = timestamp + 300
    message = crypto._build_message(
        intent.resource,
        intent.operation,
        intent.hash(),
        intent.session_id,
        timestamp,
        expiration,
        constraints=intent.constraints,
        session_created_at=created_at,
        session_hmac=session_hmac,
    )
    import hmac
    import hashlib
    return Token(
        resource=intent.resource,
        operation=intent.operation,
        intent_hash=intent.hash(),
        signature=hmac.new(crypto.master_key, message.encode(), hashlib.sha256).hexdigest(),
        session_id=intent.session_id,
        timestamp=timestamp,
        expiration=expiration,
        issuer=intent.issuer,
        constraints=dict(intent.constraints),
        session_created_at=created_at,
        session_hmac=session_hmac,
    )


def authenticated(daemon, request):
    request.request_hmac = compute_request_hmac(
        build_hmac_payload(request), daemon.get_shared_secret()
    )
    return request


def test_new_token_has_authenticated_session_and_roundtrip():
    crypto = IntentBoundCrypto(KEY)
    token = crypto.sign(make_intent())
    assert token.session_hmac
    assert token.session_created_at > 0
    restored = Token.from_dict(token.to_dict())
    assert restored.session_hmac == token.session_hmac
    allowed, _ = crypto.verify_token_only(restored, restored.resource, "read", restored.session_id)
    assert allowed


def test_clearing_session_proof_is_detected():
    crypto = IntentBoundCrypto(KEY)
    token = crypto.sign(make_intent())
    token.session_created_at = 0.0
    token.session_hmac = ""
    allowed, reason = crypto.verify_token_only(token, token.resource, "read", token.session_id)
    assert not allowed
    assert reason == "Invalid signature"


def test_forged_session_hmac_is_rejected():
    crypto = IntentBoundCrypto(KEY)
    token = crypto.sign(make_intent())
    token.session_hmac = "0" * 64
    allowed, reason = crypto.verify_token_only(token, token.resource, "read", token.session_id)
    assert not allowed
    assert reason == "Invalid session"


def test_legacy_token_without_session_proof_remains_compatible():
    crypto = IntentBoundCrypto(KEY)
    intent = make_intent()
    token = make_token(crypto, intent, created_at=0.0, session_hmac="")
    allowed, _ = crypto.verify_token_only(token, token.resource, "read", token.session_id)
    assert allowed


def test_expired_session_is_rejected():
    crypto = IntentBoundCrypto(KEY)
    intent = make_intent()
    created_at = time.time() - 86401
    session_hmac = crypto._session_context_for(intent.session_id).session_hmac
    token = make_token(crypto, intent, created_at, session_hmac)
    allowed, reason = crypto.verify_token_only(token, token.resource, "read", token.session_id)
    assert not allowed
    assert reason == "Invalid session"


def test_session_hmac_is_required_to_establish_session():
    context = create_session(KEY)
    assert verify_session(KEY, context)
    forged = SessionContext(context.session_id, context.created_at, "0" * 64)
    assert not verify_session(KEY, forged)


def test_direct_proposal_signing_requires_confirmation():
    crypto = IntentBoundCrypto(KEY)
    candidate = intent_from_proposal("write", "/tmp/report.txt", "write", session_id="s1")
    with pytest.raises(ClarificationRequired):
        crypto.sign(candidate)
    confirmed = confirm_proposed_intent(candidate, True)
    assert crypto.sign(confirmed)


def test_daemon_rejects_unconfirmed_agent_proposal():
    daemon = CryptBondDaemon(KEY)
    candidate = intent_from_proposal("write", "/tmp/report.txt", "write", session_id="s1")
    response = daemon._handle_request(authenticated(
        daemon,
        DaemonRequest(op="sign", intent=candidate.to_dict(), ttl=300),
    ))
    assert not response.success
    assert response.error == "Confirmation required"


def test_daemon_accepts_valid_confirmation_proof_once():
    daemon = CryptBondDaemon(KEY)
    candidate = intent_from_proposal("write", "/tmp/report.txt", "write", session_id="s1")
    confirmed = confirm_proposed_intent(candidate, True)
    challenge = daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="challenge", intent=confirmed.to_dict()),
    )).confirmation_challenge
    proof = build_confirmation_proof(daemon.get_confirmation_key(), confirmed, challenge)
    request = DaemonRequest(op="sign", intent=confirmed.to_dict(), ttl=300, confirmation=proof)
    response = daemon._handle_request(authenticated(daemon, request))
    assert response.success, response.error
    token = Token.from_dict(response.token)
    assert token.constraints["user_confirmed"] is True
    assert token.session_hmac
    replay = daemon._handle_request(authenticated(
        daemon,
        DaemonRequest(op="sign", intent=confirmed.to_dict(), ttl=300, confirmation=proof),
    ))
    assert not replay.success
    assert replay.error == "Confirmation required"


def test_confirmation_proof_is_bound_and_expires():
    daemon = CryptBondDaemon(KEY)
    candidate = intent_from_proposal("write", "/tmp/report.txt", "write", session_id="s1")
    confirmed = confirm_proposed_intent(candidate, True)
    challenge = daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="challenge", intent=confirmed.to_dict()),
    )).confirmation_challenge
    proof = build_confirmation_proof(daemon.get_confirmation_key(), confirmed, challenge)
    assert verify_confirmation_proof(daemon.get_confirmation_key(), confirmed, proof)
    wrong = dict(proof, intent_hash="0" * 64)
    assert not verify_confirmation_proof(daemon.get_confirmation_key(), confirmed, wrong)
    expired = build_confirmation_proof(
        daemon.get_confirmation_key(), confirmed, challenge,
        confirmed_at=time.time() - 301,
    )
    assert not verify_confirmation_proof(daemon.get_confirmation_key(), confirmed, expired)


def test_daemon_shared_secret_cannot_forge_user_confirmation():
    daemon = CryptBondDaemon(KEY)
    candidate = intent_from_proposal("write", "/tmp/report.txt", "write", session_id="s1")
    confirmed = confirm_proposed_intent(candidate, True)
    challenge = daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="challenge", intent=confirmed.to_dict()),
    )).confirmation_challenge
    forged = build_confirmation_proof(daemon.get_shared_secret(), confirmed, challenge)
    response = daemon._handle_request(authenticated(
        daemon,
        DaemonRequest(op="sign", intent=confirmed.to_dict(), ttl=300, confirmation=forged),
    ))
    assert not response.success
    assert response.error == "Confirmation required"


def test_new_daemon_token_requires_session_handle_for_verification():
    daemon = CryptBondDaemon(KEY)
    unauthenticated_provisioning = daemon._handle_request(DaemonRequest(
        op="session-handle", session_id="session-a",
    ))
    assert not unauthenticated_provisioning.success
    assert unauthenticated_provisioning.error == "Authentication required"
    signed = daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="sign", intent=make_intent().to_dict(), ttl=300),
    ))
    token = Token.from_dict(signed.token)
    without_handle = daemon._handle_request(DaemonRequest(
        op="verify", token=token.to_dict(), resource=token.resource,
        operation=token.operation, session_id=token.session_id,
    ))
    assert without_handle.allowed is False
    with_handle = daemon._handle_request(DaemonRequest(
        op="verify", token=token.to_dict(), resource=token.resource,
        operation=token.operation, session_handle=signed.session_handle,
    ))
    assert with_handle.allowed is True
    wrong_handle = daemon._handle_request(DaemonRequest(
        op="verify", token=token.to_dict(), resource=token.resource,
        operation=token.operation, session_handle="0" * 64,
    ))
    assert wrong_handle.allowed is False


def test_legacy_daemon_token_keeps_legacy_session_verification():
    daemon = CryptBondDaemon(KEY)
    intent = make_intent()
    token = make_token(daemon.crypto, intent, created_at=0.0, session_hmac="")
    response = daemon._handle_request(DaemonRequest(
        op="verify", token=token.to_dict(), resource=token.resource,
        operation=token.operation, session_id=token.session_id,
    ))
    assert response.allowed is True


def test_non_agent_scope_does_not_require_confirmation_proof():
    daemon = CryptBondDaemon(KEY)
    response = daemon._handle_request(authenticated(
        daemon,
        DaemonRequest(op="sign", intent=make_intent().to_dict(), ttl=300),
    ))
    assert response.success, response.error


def test_confirmation_challenge_is_consumed_atomically():
    daemon = CryptBondDaemon(KEY)
    candidate = intent_from_proposal("write", "/tmp/report.txt", "write", session_id="s1")
    confirmed = confirm_proposed_intent(candidate, True)
    challenge = daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="challenge", intent=confirmed.to_dict()),
    )).confirmation_challenge
    proof = build_confirmation_proof(daemon.get_confirmation_key(), confirmed, challenge)

    def sign(_):
        return daemon._handle_request(authenticated(
            daemon,
            DaemonRequest(op="sign", intent=confirmed.to_dict(), ttl=300, confirmation=proof),
        ))

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(sign, range(2)))
    assert sum(response.success for response in responses) == 1
    assert sum(response.error == "Confirmation required" for response in responses) == 1


def test_confirmation_key_must_be_independent_of_master_key():
    with pytest.raises(ValueError, match="independent"):
        CryptBondDaemon(KEY, confirmation_key=KEY)
