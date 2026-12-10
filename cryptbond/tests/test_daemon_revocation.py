"""Daemon-level revocation tests."""

from cryptbond.core import Intent, Token
from cryptbond.daemon.protocol import (
    DaemonRequest, build_hmac_payload, compute_request_hmac,
)
from cryptbond.daemon.server import CryptBondDaemon

KEY = b"k" * 32


def authenticated(daemon, request):
    request.request_hmac = compute_request_hmac(
        build_hmac_payload(request), daemon.get_shared_secret()
    )
    return request


def sign(daemon, resource="/home/user/project/a.txt", operation="write"):
    intent = Intent(prompt="write the file", resource=resource, operation=operation,
                    issuer="user", session_id="s1")
    response = daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="sign", intent=intent.to_dict(), ttl=300)
    ))
    assert response.success, response.error
    token = Token.from_dict(response.token)
    token._session_handle = response.session_handle
    return token


def verify(daemon, token, resource, operation):
    response = daemon._handle_request(DaemonRequest(
        op="verify", token=token.to_dict(), resource=resource,
        operation=operation, session_handle=token._session_handle))
    assert response.success, response.error
    return response.allowed, response.reason


def test_valid_token_verifies_before_revocation():
    daemon = CryptBondDaemon(KEY)
    token = sign(daemon)
    allowed, _ = verify(daemon, token, "/home/user/project/a.txt", "write")
    assert allowed


def test_revoked_token_is_refused():
    daemon = CryptBondDaemon(KEY)
    token = sign(daemon)
    revoke = daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="revoke", token=token.to_dict(),
                              session_id=token.session_id)
    ))
    assert revoke.success
    allowed, reason = verify(daemon, token, "/home/user/project/a.txt", "write")
    assert not allowed
    assert "revoked" in reason.lower()


def test_revocation_is_scoped_to_the_token():
    daemon = CryptBondDaemon(KEY)
    first = sign(daemon, resource="/home/user/project/a.txt")
    second = sign(daemon, resource="/home/user/project/b.txt")
    daemon._handle_request(authenticated(
        daemon, DaemonRequest(op="revoke", token=first.to_dict(),
                              session_id=first.session_id)
    ))
    allowed, _ = verify(daemon, second, "/home/user/project/b.txt", "write")
    assert allowed


def test_revocation_requires_a_token():
    daemon = CryptBondDaemon(KEY)
    response = daemon._handle_request(authenticated(daemon, DaemonRequest(op="revoke")))
    assert not response.success


def test_unauthenticated_signing_and_revocation_are_refused():
    daemon = CryptBondDaemon(KEY)
    token = sign(daemon)
    unsigned_sign = daemon._handle_request(DaemonRequest(
        op="sign", intent=Intent(
            prompt="read", resource="/tmp/a", operation="read",
            issuer="user", session_id="unsigned"
        ).to_dict(), ttl=300
    ))
    unsigned_revoke = daemon._handle_request(DaemonRequest(
        op="revoke", token=token.to_dict(), session_id=token.session_id
    ))
    assert not unsigned_sign.success
    assert not unsigned_revoke.success
    assert unsigned_sign.error == "Authentication required"
    assert unsigned_revoke.error == "Authentication required"
