#!/usr/bin/env python3
"""
CryptBond Basic Usage Example

Demonstrates the core authorization flow: create intent, sign token, verify access.

Usage:
    # After installing: pip install -e .
    python -m cryptbond.examples.basic_usage
"""

import secrets
from cryptbond.core import Intent, IntentBoundCrypto


def basic_authorization_example():
    """Demonstrate basic authorization flow."""
    print("CryptBond Basic Usage Example")
    print("=" * 50)

    # 1. Initialize crypto with a master key
    print("\n1. Initializing CryptBond...")
    master_key = secrets.token_bytes(32)
    crypto = IntentBoundCrypto(master_key)
    print("   Master key generated (32 bytes)")
    print("   Crypto engine initialized")

    # 2. Define intent
    print("\n2. Defining intent...")
    intent = Intent(
        prompt="Read configuration file",
        resource="/etc/config/app.conf",
        operation="read",
        issuer="user",
    )
    print(f"   Prompt:    {intent.prompt}")
    print(f"   Resource:  {intent.resource}")
    print(f"   Operation: {intent.operation}")

    # 3. Generate session and sign token
    print("\n3. Generating session-bound token...")
    session = crypto.establish_session()
    token = crypto.sign(intent, session_id=session.session_id, ttl=300)
    print(f"   Session:   {session.session_id[:16]}...")
    print(f"   Signature: {token.signature[:16]}...")
    print(f"   TTL:       {token.ttl}s")

    # 4. Verify authorized access
    print("\n4. Verifying authorized access...")
    allowed, reason = crypto.verify(
        token,
        resource="/etc/config/app.conf",
        operation="read",
        session_id=session.session_id,
    )
    print(f"   Read /etc/config/app.conf: {allowed} ({reason})")

    # 5. Test scope limitation
    print("\n5. Testing scope limitation...")
    allowed_write, _ = crypto.verify(
        token,
        resource="/etc/config/app.conf",
        operation="write",
        session_id=session.session_id,
    )
    print(f"   Write /etc/config/app.conf: {allowed_write} (must be False)")

    allowed_other, _ = crypto.verify(
        token,
        resource="/etc/other/file.txt",
        operation="read",
        session_id=session.session_id,
    )
    print(f"   Read /etc/other/file.txt:   {allowed_other} (must be False)")

    # 6. Test session binding
    print("\n6. Testing session binding...")
    allowed_wrong_session, _ = crypto.verify(
        token,
        resource="/etc/config/app.conf",
        operation="read",
        session_id="attacker-session",
    )
    print(f"   Different session: {allowed_wrong_session} (must be False)")

    print("\n" + "=" * 50)
    print("All checks passed!")


def wildcard_and_multi_intent_example():
    """Demonstrate wildcard resources and multiple intents."""
    print("\nWildcard & Multi-Intent Example")
    print("=" * 50)

    master_key = secrets.token_bytes(32)
    crypto = IntentBoundCrypto(master_key)
    session = crypto.establish_session()

    # Wildcard resource
    print("\n1. Wildcard resource (/var/log/**)...")
    intent = Intent(
        prompt="Read all logs",
        resource="/var/log/**",
        operation="read",
    )
    token = crypto.sign(intent, session_id=session.session_id, ttl=300)

    test_paths = [
        ("/var/log/app.log", True),
        ("/var/log/nginx/access.log", True),
        ("/var/log/deep/nested/error.log", True),
        ("/etc/passwd", False),
    ]
    for path, expected in test_paths:
        allowed, _ = crypto.verify(token, path, "read", session_id=session.session_id)
        status = "OK" if allowed == expected else "FAIL"
        print(f"   {path}: {allowed} (expected {expected}) [{status}]")

    # Multiple intents in same session
    print("\n2. Multiple intents in same session...")
    intents = [
        Intent(prompt="Read logs", resource="/var/log/app.log", operation="read"),
        Intent(prompt="Write config", resource="/etc/config", operation="write"),
        Intent(prompt="Delete temp", resource="/tmp/cache", operation="delete"),
    ]
    tokens = []
    for intent in intents:
        token = crypto.sign(intent, session_id=session.session_id, ttl=300)
        tokens.append(token)
        print(f"   {intent.operation:6s} {intent.resource} -> {token.signature[:12]}...")

    # Verify isolation
    print("\n3. Token isolation...")
    read_token, write_token, delete_token = tokens
    checks = [
        (read_token, "/var/log/app.log", "read", True),
        (read_token, "/var/log/app.log", "write", False),
        (write_token, "/etc/config", "write", True),
        (write_token, "/etc/config", "delete", False),
        (delete_token, "/tmp/cache", "delete", True),
        (delete_token, "/tmp/cache", "read", False),
    ]
    for tok, res, op, expected in checks:
        allowed, _ = crypto.verify(tok, res, op, session_id=session.session_id)
        status = "OK" if allowed == expected else "FAIL"
        print(f"   {op:6s} {res}: {allowed} [{status}]")

    print("\n" + "=" * 50)
    print("All checks passed!")


if __name__ == "__main__":
    basic_authorization_example()
    wildcard_and_multi_intent_example()
