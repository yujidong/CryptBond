#!/usr/bin/env python3
"""
CryptBond CLI - Protect Command

Wraps an arbitrary command with CryptBond access control.

Usage:
    cryptbond protect --config policy.json -- your-command --arg1 --arg2

The command runs with CRYPTBOND_TOKEN set in its environment.
"""

import json
import logging
import os
import subprocess
import sys

from cryptbond.core import IntentBoundCrypto
from cryptbond.cli.utils import get_or_create_master_key
from cryptbond.cli.policy import load_policy, policy_to_intents

logger = logging.getLogger(__name__)


def execute(config_path: str, command: list) -> int:
    """
    Execute a command under CryptBond protection.

    Args:
        config_path: Path to the JSON policy file.
        command: Command and arguments to execute.

    Returns:
        Process exit code.
    """
    # 1. Load policy
    policy = load_policy(config_path)

    # 2. Create session and master key
    master_key = get_or_create_master_key()
    crypto = IntentBoundCrypto(master_key)
    session = crypto.establish_session()

    # 3. Sign one token per operation
    intents = policy_to_intents(policy, session.session_id)
    tokens = []
    for intent in intents:
        token = crypto.sign(intent, session_id=session.session_id, ttl=policy.ttl)
        tokens.append(token)

    # 4. Prepare environment
    env = os.environ.copy()
    try:
        if len(tokens) == 1:
            env["CRYPTBOND_TOKEN"] = tokens[0].to_json()
        else:
            env["CRYPTBOND_TOKEN"] = json.dumps([t.to_dict() for t in tokens])
    except (TypeError, ValueError) as e:
        print(f"Error: Failed to serialize token: {e}", file=sys.stderr)
        return 1
    env["CRYPTBOND_SESSION_ID"] = session.session_id
    env["CRYPTBOND_MASTER_KEY"] = master_key.hex()

    # 5. Display protection info
    print(f"CryptBond Protection Active")
    print(f"  Resource:   {policy.resource}")
    print(f"  Operations: {', '.join(policy.operations)}")
    print(f"  TTL:        {policy.ttl}s")
    print(f"  Session:    {session.session_id[:16]}...")
    print(f"  Command:    {' '.join(command)}")
    print()

    # 6. Launch command
    try:
        result = subprocess.run(command, env=env)
        return result.returncode
    except FileNotFoundError:
        print(f"Error: Command not found: {command[0]}", file=sys.stderr)
        return 127
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
