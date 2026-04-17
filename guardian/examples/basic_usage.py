#!/usr/bin/env python3
"""
CryptBond Basic Usage Example

This example demonstrates the basic usage of CryptBond's intent-bound
token authorization system.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from guardian.core import Intent, IntentBoundCrypto, Token
from guardian.sdk.client import CryptBondClient


def basic_authorization_example():
    """Demonstrate basic authorization flow."""
    print("CryptBond Basic Usage Example")
    print("=" * 40)

    # 1. Create client
    print("\n1. Creating CryptBond client...")
    client = CryptBondClient()
    print("   Client created with auto-generated master key")

    # 2. Define intent
    print("\n2. Defining intent...")
    intent = Intent(
        prompt="Read configuration file",
        resource="/etc/config/app.conf",
        operation="read",
        issuer="user",
        session_id="session-001"
    )
    print(f"   Intent: {intent.prompt}")
    print(f"   Resource: {intent.resource}")
    print(f"   Operation: {intent.operation}")

    # 3. Generate token
    print("\n3. Generating authorization token...")
    token = client.authorize(intent, ttl=300)
    print(f"   Token signature: {token.signature[:32]}...")
    print(f"   Valid for: {token.ttl} seconds")

    # 4. Verify token
    print("\n4. Verifying token...")
    is_valid = client.verify(
        token,
        resource="/etc/config/app.conf",
        operation="read",
        intent=intent
    )
    print(f"   Token valid: {is_valid}")

    # 5. Test scope limitation
    print("\n5. Testing scope limitation...")
    is_valid_write = client.verify(
        token,
        resource="/etc/config/app.conf",
        operation="write"
    )
    print(f"   Write operation allowed: {is_valid_write} (should be False)")

    is_valid_other = client.verify(
        token,
        resource="/etc/other/file.txt",
        operation="read"
    )
    print(f"   Other resource allowed: {is_valid_other} (should be False)")

    print("\n" + "=" * 40)
    print("Example completed successfully!")


def multiple_intents_example():
    """Demonstrate multiple intents with different permissions."""
    print("\nMultiple Intents Example")
    print("=" * 40)

    client = CryptBondClient()

    # Create multiple intents
    intents = [
        Intent(prompt="Read logs", resource="/var/log/app.log", operation="read"),
        Intent(prompt="Write config", resource="/etc/config/app.conf", operation="write"),
        Intent(prompt="Delete temp", resource="/tmp/cache", operation="delete")
    ]

    tokens = []
    for intent in intents:
        token = client.authorize(intent)
        tokens.append(token)
        print(f"\nIntent: {intent.prompt}")
        print(f"   Token: {token.signature[:16]}...")
        print(f"   Resource: {intent.resource}")
        print(f"   Operation: {intent.operation}")

    # Verify each token only works for its specific operation
    print("\n" + "-" * 40)
    print("Testing token isolation...")

    for i, token in enumerate(tokens):
        intent = intents[i]
        is_valid = client.verify(token, intent.resource, intent.operation)
        print(f"   Token {i+1} valid for its operation: {is_valid}")

    print("\n" + "=" * 40)
    print("Multiple intents example completed!")


if __name__ == "__main__":
    basic_authorization_example()
    multiple_intents_example()
