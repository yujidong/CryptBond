"""
CryptBond CLI - Shared Utilities

Common helpers used across CLI commands.
"""

import secrets
from pathlib import Path
from typing import Optional


def get_or_create_master_key(key_path: Optional[str] = None) -> bytes:
    """
    Get or create the user's master key.

    The key is stored at ~/.cryptbond/master.key (or the specified path).
    If no key exists, a new 32-byte key is generated and persisted.

    Args:
        key_path: Optional path to the key file. Defaults to ~/.cryptbond/master.key.

    Returns:
        32-byte master key.
    """
    if key_path is None:
        key_file = Path.home() / ".cryptbond" / "master.key"
    else:
        key_file = Path(key_path)

    if key_file.exists():
        try:
            data = key_file.read_bytes()
            if len(data) >= 32:
                return data
        except OSError:
            pass

    # Generate new key
    master_key = secrets.token_bytes(32)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_bytes(master_key)

    try:
        key_file.chmod(0o600)
    except OSError:
        pass  # Windows doesn't support chmod

    return master_key


def find_project_root() -> Path:
    """Find the project root by walking up from CWD looking for pyproject.toml."""
    current = Path.cwd()
    for parent in [current] + list(current.parents):
        if (parent / "pyproject.toml").exists():
            return parent
    return current
