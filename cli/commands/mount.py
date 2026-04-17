#!/usr/bin/env python3
"""
CryptBond CLI - Mount Command

Mounts a CryptBond-protected FUSE filesystem.

Usage:
    cryptbond mount --config policy.json /mnt/safe

All file operations under the mount point are enforced by the policy.
"""

import logging
import sys

from cryptbond.cli.utils import get_or_create_master_key
from cryptbond.cli.policy import load_policy, policy_to_intents

logger = logging.getLogger(__name__)


def execute(config_path: str, mount_point: str, foreground: bool = True) -> None:
    """
    Mount a CryptBond-protected filesystem.

    Args:
        config_path: Path to the JSON policy file.
        mount_point: Where to mount the protected filesystem.
        foreground: Run in foreground (True) or background (False).
    """
    # Platform check
    if sys.platform == "win32":
        print("Error: FUSE mount is not available on Windows.", file=sys.stderr)
        print("Use 'cryptbond protect' to wrap commands with access control instead.", file=sys.stderr)
        sys.exit(1)

    # Load policy
    policy = load_policy(config_path)

    # Create session and sign token
    master_key = get_or_create_master_key()
    from cryptbond.core import IntentBoundCrypto
    crypto = IntentBoundCrypto(master_key)
    session = crypto.establish_session()

    # Use the first operation for FUSE (FUSE enforcement is per-operation)
    intents = policy_to_intents(policy, session.session_id)
    token = crypto.sign(intents[0], session_id=session.session_id, ttl=policy.ttl)

    print(f"Mounting CryptBond-protected filesystem")
    print(f"  Resource:   {policy.resource}")
    print(f"  Operations: {', '.join(policy.operations)}")
    print(f"  TTL:        {policy.ttl}s")
    print(f"  Mount:      {mount_point}")
    print()

    # Import and mount
    try:
        from cryptbond.engine.fuse import mount_cryptbond_fs
    except ImportError:
        print("Error: FUSE is not available. Install fuse-python:", file=sys.stderr)
        print("  pip install fuse-python", file=sys.stderr)
        sys.exit(1)

    # Determine real root from resource path
    resource = policy.resource.rstrip("*").rstrip("/")
    if not resource:
        resource = "/"

    mount_cryptbond_fs(
        mount_point=mount_point,
        real_root=resource,
        master_key=master_key,
        intent=intents[0],
        foreground=foreground,
    )
