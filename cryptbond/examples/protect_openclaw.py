#!/usr/bin/env python3
"""
Example: Protect an OpenClaw agent with CryptBond

Demonstrates the complete flow of integrating CryptBond with an
OpenClaw-style AI agent that uses tool calling.

The pattern:
    1. User declares what the agent is allowed to do (Intent)
    2. CryptBond signs an intent-bound token
    3. Agent tool calls are wrapped with CryptBond verification
    4. Unauthorized operations raise AccessDeniedError

Usage:
    python -m cryptbond.examples.protect_openclaw
"""

import os
import secrets
from cryptbond.core import Intent, IntentBoundCrypto
from cryptbond.integrations.openclaw import OpenClawGuard
from cryptbond.core.exceptions import AccessDeniedError


def main():
    print("CryptBond + OpenClaw Integration Example")
    print("=" * 60)

    # ----------------------------------------------------------
    # Step 1: Define what the agent is allowed to do
    # ----------------------------------------------------------
    print("\n1. Defining intent...")

    intent = Intent(
        prompt="Read and organize files in the Downloads folder",
        resource="/home/user/Downloads/**",
        operation="read",
        issuer="user",
    )

    print(f"   Prompt:    {intent.prompt}")
    print(f"   Resource:  {intent.resource}")
    print(f"   Operation: {intent.operation}")

    # ----------------------------------------------------------
    # Step 2: Create OpenClawGuard with a master key
    # ----------------------------------------------------------
    print("\n2. Creating OpenClawGuard...")

    # In production, use a persistent key or daemon mode:
    #   guard = OpenClawGuard(workspace="/home/user")
    #   (reads CRYPTBOND_MASTER_KEY from env, or connects to daemon)
    #
    # For this demo, we generate a temporary key:
    master_key = secrets.token_bytes(32)
    guard = OpenClawGuard(
        workspace="/home/user",
        master_key=master_key,
    )

    print(f"   Workspace: {guard.workspace}")

    # ----------------------------------------------------------
    # Step 3: Protect the session — signs the intent-bound token
    # ----------------------------------------------------------
    print("\n3. Activating protection...")

    token = guard.protect(intent, ttl=300)

    print(f"   Session:   {token.session_id[:16]}...")
    print(f"   Expires:   {token.remaining_ttl}s")
    print(f"   Signature: {token.signature[:16]}...")

    # ----------------------------------------------------------
    # Step 4: Define agent tools wrapped with CryptBond
    # ----------------------------------------------------------
    print("\n4. Defining protected tools...")

    def read_file(path: str) -> str:
        """Agent tool: read a file. Verified by CryptBond."""
        guard.block_unauthorized(path, "read")
        # In real use: return open(path).read()
        return f"[content of {path}]"

    def write_file(path: str, content: str) -> None:
        """Agent tool: write to a file. Verified by CryptBond."""
        guard.block_unauthorized(path, "write")
        # In real use: with open(path, "w") as f: f.write(content)
        print(f"   [would write to {path}]")

    def list_directory(path: str) -> list:
        """Agent tool: list a directory. Verified by CryptBond."""
        guard.block_unauthorized(path, "read")
        # In real use: return os.listdir(path)
        return ["file1.txt", "file2.pdf", "photo.jpg"]

    print("   Tools defined: read_file, write_file, list_directory")

    # ----------------------------------------------------------
    # Step 5: Simulate agent tool calls
    # ----------------------------------------------------------
    print("\n5. Simulating agent tool calls...")
    print("-" * 60)

    # --- Allowed operations ---
    test_cases_allowed = [
        ("read_file", "/home/user/Downloads/report.pdf"),
        ("list_directory", "/home/user/Downloads"),
        ("read_file", "/home/user/Downloads/subfolder/notes.txt"),
    ]

    for tool_name, path in test_cases_allowed:
        try:
            if tool_name == "read_file":
                result = read_file(path)
            elif tool_name == "list_directory":
                result = list_directory(path)
            print(f"   ALLOWED  {tool_name}({path})")
        except AccessDeniedError as e:
            print(f"   BLOCKED  {tool_name}({path}) — {e}")

    # --- Blocked operations ---
    test_cases_blocked = [
        ("read_file", "/etc/shadow"),
        ("write_file", "/home/user/Downloads/new_file.txt"),
        ("read_file", "/home/user/Documents/secret.txt"),
        ("write_file", "/etc/passwd"),
    ]

    for tool_name, path in test_cases_blocked:
        try:
            if tool_name == "read_file":
                result = read_file(path)
            elif tool_name == "write_file":
                write_file(path, "malicious content")
            print(f"   ALLOWED  {tool_name}({path})")
        except AccessDeniedError:
            print(f"   BLOCKED  {tool_name}({path})")

    # ----------------------------------------------------------
    # Step 6: Check protection status
    # ----------------------------------------------------------
    print("\n6. Protection status:")
    status = guard.status()
    for key, value in status.items():
        print(f"   {key}: {value}")

    # ----------------------------------------------------------
    # Step 7: Stop protection
    # ----------------------------------------------------------
    guard.stop()
    print("\n7. Protection stopped.")
    print("=" * 60)
    print("Integration example complete.")


if __name__ == "__main__":
    main()
