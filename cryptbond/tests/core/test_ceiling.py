"""Tests for the organizational scope ceiling."""

import pytest

from cryptbond.core import Intent, IntentBoundCrypto, ScopeCeilingError


KEY = b"k" * 32


def make(resource, operation="read", session_id="s1"):
    return Intent(prompt="test", resource=resource, operation=operation,
                  issuer="user", session_id=session_id)


def test_no_ceiling_allows_everything():
    crypto = IntentBoundCrypto(KEY)
    token = crypto.sign(make("/etc/passwd"))
    assert token.resource == "/etc/passwd"


def test_ceiling_blocks_outside_scope():
    crypto = IntentBoundCrypto(KEY)
    crypto.set_ceiling([("/home/user/project/**", "read")])
    token = crypto.sign(make("/home/user/project/a.txt"))
    assert token.resource == "/home/user/project/a.txt"
    with pytest.raises(ScopeCeilingError):
        crypto.sign(make("/etc/shadow"))


def test_ceiling_is_operation_specific():
    crypto = IntentBoundCrypto(KEY)
    crypto.set_ceiling([("/home/user/project/**", "read")])
    with pytest.raises(ScopeCeilingError):
        crypto.sign(make("/home/user/project/a.txt", operation="write"))


def test_wildcard_operation_rule():
    crypto = IntentBoundCrypto(KEY)
    crypto.set_ceiling([("/tmp/**", "*")])
    assert crypto.sign(make("/tmp/x", operation="delete")).resource == "/tmp/x"
    with pytest.raises(ScopeCeilingError):
        crypto.sign(make("/home/user/x", operation="read"))


def test_ceiling_can_be_cleared():
    crypto = IntentBoundCrypto(KEY)
    crypto.set_ceiling([("/home/user/**", "read")])
    with pytest.raises(ScopeCeilingError):
        crypto.sign(make("/etc/hosts"))
    crypto.clear_ceiling()
    assert crypto.sign(make("/etc/hosts")).resource == "/etc/hosts"


def test_ceiling_uses_same_matcher_as_enforcement():
    """A token the ceiling refuses is also the token enforcement would refuse."""
    crypto = IntentBoundCrypto(KEY)
    crypto.set_ceiling([("/srv/app/**", "write")])
    intent = make("/srv/app/config.yml", operation="write")
    token = crypto.sign(intent)
    ok, _ = crypto.verify(token, "/srv/app/config.yml", "write", session_id="s1")
    assert ok
    with pytest.raises(ScopeCeilingError):
        crypto.sign(make("/srv/app/../secret", operation="write"))
