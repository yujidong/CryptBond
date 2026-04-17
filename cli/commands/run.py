#!/usr/bin/env python3
"""
CryptBond CLI - Run Command

Implements the 'cryptbond run' command for running AI agents with protection.

Workflow:
    1. Parse intent from natural language task
    2. Create session and generate intent-bound token
    3. Start agent process with token injection
    4. Monitor execution and enforce scope
"""

import click
import secrets
import logging
from typing import Optional
from pathlib import Path

from cryptbond.core import Intent, IntentBoundCrypto


logger = logging.getLogger(__name__)


def execute(
    task: str,
    agent: str,
    scope: Optional[str],
    ttl: int,
    auto_approve: bool,
    dry_run: bool
):
    """
    Execute the run command.

    Args:
        task: The task description for the AI agent
        agent: The agent to use (aider, claude, custom)
        scope: Resource scope for the session (overrides auto-detection)
        ttl: Token validity in seconds
        auto_approve: Whether to auto-approve read operations
        dry_run: Show what would happen without executing
    """
    # 1. Create session
    session_id = secrets.token_hex(16)
    master_key = _get_or_create_master_key()
    crypto = IntentBoundCrypto(master_key)

    # 2. Parse intent from task
    from cryptbond.cli.intent_parser import IntentParser
    parser = IntentParser()
    parsed = parser.parse(task)

    if parsed:
        resource, operation = parsed[0]
    else:
        resource = "."
        operation = "read"

    # Override with explicit scope if provided
    if scope:
        resource = scope

    # 3. Display session information
    click.echo(click.style("\nCryptBond Session", bold=True, fg='cyan'))
    click.echo("=" * 50)
    click.echo(f"Session ID: {session_id}")
    click.echo(f"Task: {task}")
    click.echo(f"Agent: {agent}")
    click.echo(f"Resource: {resource}")
    click.echo(f"Operation: {operation}")
    click.echo(f"TTL: {ttl} seconds")
    click.echo(f"Auto-approve reads: {'Yes' if auto_approve else 'No'}")
    click.echo(f"Dry run: {'Yes' if dry_run else 'No'}")

    # 4. Create Intent and sign token
    intent = Intent(
        prompt=task,
        resource=resource,
        operation=operation,
        issuer="user",
        session_id=session_id
    )
    token = crypto.sign(intent, ttl=ttl, session_id=session_id)

    click.echo(click.style("\n[CryptBond Protection Active]", fg='green'))
    click.echo(f"  Intent bound to: {resource} ({operation})")
    click.echo(f"  Token expires in: {ttl}s")
    click.echo(f"  Token hash: {token.intent_hash[:16]}...")

    # 5. Handle dry-run mode
    if dry_run:
        click.echo(click.style("\n[DRY RUN - No execution]", fg='yellow'))
        click.echo("Session would be created with the above configuration.")
        click.echo("\nTo actually run, remove the --dry-run flag.")
        return

    # 6. Create session directory
    session_dir = Path.home() / '.cryptbond' / 'sessions' / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    click.echo(click.style("\nSession initialized", fg='green'))
    click.echo(f"Session directory: {session_dir}")

    # 7. Start agent with token
    try:
        from cryptbond.cli.agent_manager import AgentManager, AgentNotFoundError
        manager = AgentManager()

        click.echo(f"\nStarting agent: {agent}")
        process_info = manager.start(agent, token, timeout=ttl)

        click.echo(f"Agent PID: {process_info.process.pid}")
        click.echo(f"Status: {process_info.status.value}")

        # 8. Wait for completion
        try:
            exit_code = manager.wait(agent, timeout=ttl)
            click.echo(click.style(
                f"\nAgent completed with exit code: {exit_code}",
                fg='green' if exit_code == 0 else 'red'
            ))
        except Exception as e:
            click.echo(click.style(f"\nAgent error: {e}", fg='red'))
            manager.stop(agent)

    except ImportError:
        click.echo(click.style(
            "\nAgent manager not available. Token generated but no agent started.",
            fg='yellow'
        ))
        click.echo(f"Token (JSON): {token.to_json()}")
    except AgentNotFoundError as e:
        click.echo(click.style(f"\nAgent not found: {e}", fg='red'))
        click.echo("Available agents: default, aider, claude, custom")
    except Exception as e:
        click.echo(click.style(f"\nFailed to start agent: {e}", fg='red'))
        logger.exception("Agent start failed")

    click.echo(f"\nSession ID: {session_id}")
    click.echo("Use 'cryptbond audit' to view activity log")


def _get_or_create_master_key() -> bytes:
    """
    Get or create user's master key.

    The key is stored at ~/.cryptbond/master.key.
    """
    key_file = Path.home() / '.cryptbond' / 'master.key'

    if key_file.exists():
        try:
            return key_file.read_bytes()
        except Exception:
            pass

    # Generate new key
    master_key = secrets.token_bytes(32)

    # Ensure directory exists
    key_file.parent.mkdir(parents=True, exist_ok=True)

    # Save key
    key_file.write_bytes(master_key)
    try:
        key_file.chmod(0o600)  # Owner read/write only
    except OSError:
        pass  # Windows doesn't support chmod

    return master_key
