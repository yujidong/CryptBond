"""Expiration boundary regression tests."""

import time

from cryptbond.core.token import Token


def _token(expiration):
    return Token(
        resource="/tmp/x",
        operation="read",
        intent_hash="h",
        signature="s",
        session_id="sid",
        timestamp=1000.0,
        ttl=300,
        expiration=expiration,
    )


def test_expiration_is_exclusive_at_boundary(monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 1000.0)
    assert _token(1000.0).is_expired()


def test_zero_expiration_is_not_treated_as_absent(monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 1.0)
    token = _token(0.0)
    assert token.is_expired()
    assert token.remaining_ttl == 0


def test_future_expiration_is_not_expired(monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 999.0)
    assert not _token(1000.0).is_expired()
