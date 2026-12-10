"""Cryptographic binding for optional request constraints."""

import hmac
import hashlib

from cryptbond.core import Intent, IntentBoundCrypto, Token


KEY = b"c" * 32


def test_constraints_are_serialized_and_verified():
    crypto = IntentBoundCrypto(KEY)
    constraints = {"body_sha256": "a" * 64, "recipient": "user@example.com"}
    intent = Intent(prompt="update contact", resource="/crm/contacts/1", operation="write",
                    constraints=constraints, session_id="s1")
    token = crypto.sign(intent, session_id="s1")
    restored = Token.from_json(token.to_json())
    assert restored.constraints == constraints
    allowed, _ = crypto.verify(restored, "/crm/contacts/1", "write", session_id="s1")
    assert allowed


def test_modified_constraints_fail_verification():
    crypto = IntentBoundCrypto(KEY)
    token = crypto.sign(Intent(prompt="update", resource="/crm/contacts/1", operation="write",
                               constraints={"body_sha256": "a" * 64}, session_id="s1"), session_id="s1")
    token.constraints["body_sha256"] = "b" * 64
    allowed, reason = crypto.verify(token, "/crm/contacts/1", "write", session_id="s1")
    assert not allowed
    assert reason == "Invalid signature"


def test_empty_constraints_keep_legacy_message_format():
    crypto = IntentBoundCrypto(KEY)
    intent = Intent(prompt="read", resource="/tmp/a", operation="read", session_id="s1")
    token = crypto.sign(intent, session_id="s1")
    legacy_message = crypto._build_message(
        intent.resource, intent.operation, intent.hash(), intent.session_id,
        token.timestamp, token.expiration, constraints=intent.constraints,
    )
    legacy_signature = hmac.new(crypto.master_key, legacy_message.encode(), hashlib.sha256).hexdigest()
    legacy = Token(resource=token.resource, operation=token.operation,
                   intent_hash=token.intent_hash, signature=legacy_signature,
                   session_id=token.session_id, timestamp=token.timestamp,
                   ttl=token.ttl, expiration=token.expiration, issuer=token.issuer)
    assert legacy.constraints == {}
    allowed, _ = crypto.verify(legacy, "/tmp/a", "read", session_id="s1")
    assert allowed
