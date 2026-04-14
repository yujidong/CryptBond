#!/usr/bin/env python3
"""
Guardian OpenClaw Protection Example

This example demonstrates how to protect an OpenClaw AI agent
with Guardian's intent-bound token authorization.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from guardian.core import Intent
from guardian.integrations.openclaw import OpenClawGuard


def protect_openclaw_example():
    """Demonstrate OpenClaw protection with Guardian."""
    print("Guardian OpenClaw Protection Example")
    print("=" * 50)

    # 1. Create OpenClaw guard
    print("\n1. Creating OpenClaw guard...")
    guard = OpenClawGuard(
        workspace="/home/user/workspace",
        config={
            "openclaw_api": "http://localhost:5000",
            "session_timeout": 3600
        }
    )
    print("   Guard created")

    # 2. Define intent
    print("\n2. Defining protection intent...")
    intent = Intent(
        prompt="Organize download folder",
        resource="/home/user/Downloads",
        operation="read",
        issuer="user",
        session_id="openclaw-session-001"
    )
    print(f"   Intent: {intent.prompt}")

    # 3. Start protection
    print("\n3. Starting protection...")
    token = guard.protect(intent)
    print(f"   Protection token: {token.signature[:32]}...")

    # 4. Check status
    print("\n4. Checking protection status...")
    status = guard.status()
    print(f"   Protected: {status['protected']}")
    print(f"   Token valid: {status['token_valid']}")
    print(f"   Remaining TTL: {status['remaining_ttl']}s")

    # 5. Verify operations
    print("\n5. Verifying authorized operations...")
    is_authorized = guard.verify("/home/user/Downloads/file.txt", "read")
    print(f"   Read operation authorized: {is_authorized}")

    is_authorized_write = guard.verify("/home/user/Downloads/file.txt", "write")
    print(f"   Write operation authorized: {is_authorized_write} (should be False)")

    # 6. Stop protection
    print("\n6. Stopping protection...")
    guard.stop()
    print("   Protection stopped")

    print("\n" + "=" * 50)
    print("OpenClaw protection example completed!")


if __name__ == "__main__":
    protect_openclaw_example()
