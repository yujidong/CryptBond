#!/usr/bin/env python3
"""
Guardian CLI - Main Entry Point

Provides the main CLI interface for Guardian authorization system.
"""

import click
import secrets
from typing import Optional

from guardian.core import Intent, IntentBoundCrypto
from guardian.cli.commands import run as run_cmd
from guardian.cli.commands import approve as approve_cmd
from guardian.cli.commands import audit as audit_cmd


@click.group()
@click.version_option(version='0.1.0', prog_name='guardian')
def cli():
    """
    Guardian: Safe AI Agent Authorization

    Guardian enables users to delegate scoped permissions to AI agents
    without requiring administrator involvement.

    \b
    Commands:
        run       Run an AI agent with Guardian protection
        approve   Approve a pending permission request
        status    Show current session status
        audit     View audit log of agent actions

    Use 'guardian <command> --help' for detailed command information.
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
    Run an AI agent with Guardian protection.

    This command creates a Guardian-protected session for running AI agents.
    The agent's actions will be constrained to the declared intent and scope.

    \b
    Example:
        guardian run "organize my downloads folder" --agent aider --scope ~/Downloads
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
        guardian approve abc123
        guardian approve --list
        guardian approve --all
    """
    approve_cmd.execute(request_id, approve_all, list_pending)


@cli.command()
def status():
    """
    Show current session status.

    Displays information about active Guardian sessions, including
    authorized intents and token status.
    """
    click.echo("Guardian Status")
    click.echo("=" * 50)

    # Check for active sessions
    session_file = _get_session_file_path()
    if not session_file.exists():
        click.echo("\nNo active session")
        click.echo("\nTo start a session, use:")
        click.echo("  guardian run \"your task\" --agent aider")
        return

    # Display session information
    # (Full implementation in Sprint 2)
    click.echo("\nSession: Active")
    click.echo("Session ID: (will be implemented in Sprint 2)")
    click.echo("\nUse 'guardian audit' to see activity log")


@cli.command()
@click.option('--limit', default=20, help='Number of entries to show')
@click.option('--session', default=None, help='Filter by session ID')
@click.option('--format', 'output_format', type=click.Choice(['table', 'json']), default='table',
              help='Output format')
def audit(limit: int, session: Optional[str], output_format: str):
    """
    View audit log of agent actions.

    Shows a log of all actions performed by AI agents under Guardian
    authorization.

    \b
    Examples:
        guardian audit
        guardian audit --limit 50
        guardian audit --session abc123 --format json
    """
    audit_cmd.execute(limit, session, output_format)


def _get_or_create_master_key() -> bytes:
    """
    Get or create user's master key.

    For Sprint 1, generates a new key each time.
    Sprint 2 will implement proper key management with secure storage.
    """
    return secrets.token_bytes(32)


def _get_session_file_path():
    """Get the path to the session file."""
    from pathlib import Path
    return Path.home() / '.guardian' / 'session.json'


def main():
    """Main entry point for CLI."""
    cli()


if __name__ == '__main__':
    main()
