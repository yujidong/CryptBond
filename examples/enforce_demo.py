#!/usr/bin/env python3
"""
Example: CryptBond Enforcement Module Demo

Shows how ``cryptbond protect`` + ``cryptbond.enforce`` work together.

Usage:
    # First, protect a command:
    cryptbond protect --config policies/read-downloads.json -- python -m cryptbond.examples.enforce_demo

    # Or run directly (enforcement inactive — everything allowed):
    python -m cryptbond.examples.enforce_demo
"""

import cryptbond.enforce
from cryptbond.core.exceptions import AccessDeniedError


def main():
    print("CryptBond Enforcement Module Demo")
    print("=" * 50)

    if cryptbond.enforce.is_active():
        token = cryptbond.enforce.get_token()
        print(f"\nEnforcement ACTIVE")
        print(f"  Resource:  {cryptbond.enforce.get_scope()}")
        print(f"  Operation: {cryptbond.enforce.get_operations()}")
        print(f"  Session:   {token.session_id[:16]}...")
    else:
        print(f"\nEnforcement INACTIVE")
        print(f"  (No CRYPTBOND_TOKEN in environment)")
        print(f"  All operations will be allowed.")

    print(f"\nTesting operations...")
    print("-" * 50)

    test_operations = [
        ("/home/user/Downloads/photo.jpg", "read"),
        ("/home/user/Downloads/report.pdf", "read"),
        ("/home/user/Downloads/new_file.txt", "write"),
        ("/etc/passwd", "read"),
        ("/home/user/Documents/secret.txt", "read"),
    ]

    for resource, operation in test_operations:
        allowed, reason = cryptbond.enforce.check(resource, operation)
        status = "ALLOWED" if allowed else "BLOCKED"
        print(f"  {status:8s} {operation:6s} {resource}")
        if not allowed:
            print(f"           Reason: {reason}")

    print(f"\nTesting block_unauthorized()...")
    print("-" * 50)
    try:
        cryptbond.enforce.block_unauthorized("/etc/shadow", "read")
        print("  /etc/shadow read: ALLOWED")
    except AccessDeniedError as e:
        print(f"  /etc/shadow read: BLOCKED — {e}")

    print("\n" + "=" * 50)
    print("Demo complete.")


if __name__ == "__main__":
    main()
