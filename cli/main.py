#!/usr/bin/env python3
"""
CryptBond CLI - Main Entry Point

Provides the main CLI interface for CryptBond authorization system.
"""

import click
import secrets
from typing import Optional

from cryptbond.core import Intent, IntentBoundCrypto
from cryptbond.cli.commands import run as run_cmd
from cryptbond.cli.commands import approve as approve_cmd
from cryptbond.cli.commands import audit as audit_cmd


@click.group()
@click.version_option(version='0.1.0', prog_name='cryptbond')
def cli():
    """
    CryptBond: Safe AI Agent Authorization

    CryptBond enables users to delegate scoped permissions to AI agents
    without requiring administrator involvement.

    \b
    Commands:
        run       Run an AI agent with CryptBond protection
        approve   Approve a pending permission request
        status    Show current session status
        audit     View audit log of agent actions

    Use 'cryptbond <command> --help' for detailed command information.
    """
    pass


@cli.command()
@click.argument('task')
@click.option('--agent', default='default', help='Agent to use (aider, claude, custom)')
@click.option('--scope', default=None, help='Resource scope (e.g., /home/user/Downloads)')
@click.option('--ttl', default=300, help='Token validity in seconds (default: 300)')
@click.option('--auto-approve', is_flag=True, help='Auto-approve read operations')
@click.option('--dry-run', is_flag=True, help='Show what would happen without executing')
def run(task: str, agent: str, scope: Optional[str], ttl: int, auto_approve: bool, dry_run: bool):
    """
    Run an AI agent with CryptBond protection.

    This command creates a CryptBond-protected session for running AI agents.
    The agent's actions will be constrained to the declared intent and scope.

    \b
    Example:
        cryptbond run "organize my downloads folder" --agent aider --scope ~/Downloads
    """
    run_cmd.execute(task, agent, scope, ttl, auto_approve, dry_run)


@cli.command()
@click.argument('request_id', required=False)
@click.option('--all', 'approve_all', is_flag=True, help='Approve all pending requests')
@click.option('--list', 'list_pending', is_flag=True, help='List pending requests')
def approve(request_id: Optional[str], approve_all: bool, list_pending: bool):
    """
    Approve a pending permission request.

    When an AI agent requests permission for an operation outside its scope,
    you can approve the request using this command.

    \b
    Examples:
        cryptbond approve abc123
        cryptbond approve --list
        cryptbond approve --all
    """
    approve_cmd.execute(request_id, approve_all, list_pending)


@cli.command()
def status():
    """
    Show current session status.

    Displays information about active CryptBond sessions, including
    authorized intents and token status.
    """
    click.echo("CryptBond Status")
    click.echo("=" * 50)

    # Check for active sessions
    session_file = _get_session_file_path()
    if not session_file.exists():
        click.echo("\nNo active session")
        click.echo("\nTo start a session, use:")
        click.echo("  cryptbond run \"your task\" --agent aider")
        return

    # Display session information
    click.echo("\nSession: Active")
    click.echo("\nUse 'cryptbond audit' to see activity log")


@cli.command()
@click.option('--limit', default=20, help='Number of entries to show')
@click.option('--session', default=None, help='Filter by session ID')
@click.option('--format', 'output_format', type=click.Choice(['table', 'json']), default='table',
              help='Output format')
def audit(limit: int, session: Optional[str], output_format: str):
    """
    View audit log of agent actions.

    Shows a log of all actions performed by AI agents under CryptBond
    authorization.

    \b
    Examples:
        cryptbond audit
        cryptbond audit --limit 50
        cryptbond audit --session abc123 --format json
    """
    audit_cmd.execute(limit, session, output_format)


def _get_or_create_master_key() -> bytes:
    """
    Get or create user's master key.

    Generates a new key each time.
    """
    return secrets.token_bytes(32)


def _get_session_file_path():
    """Get the path to the session file."""
    from pathlib import Path
    return Path.home() / '.cryptbond' / 'session.json'


def main():
    """Main entry point for CLI."""
    cli()


if __name__ == '__main__':
    main()
