#!/usr/bin/env python3
"""
CryptBond CLI - Main Entry Point

Provides the main CLI interface for CryptBond authorization system.
"""

import sys
import click
from typing import Optional, Tuple

from cryptbond.cli.commands import run as run_cmd
from cryptbond.cli.commands import approve as approve_cmd
from cryptbond.cli.commands import audit as audit_cmd
from cryptbond.cli.commands import proxy_cmd


@click.group()
@click.version_option(version='0.1.0', prog_name='cryptbond')
def cli():
    """
    CryptBond: Safe AI Agent Authorization

    CryptBond enables users to delegate scoped permissions to AI agents
    without requiring administrator involvement.

    \b
    Commands:
        proxy     Start CryptBond Proxy for OpenClaw (recommended)
        protect   Run a command with CryptBond access control (zero-code)
        mount     Mount a CryptBond-protected filesystem (Linux)
        run       Run an AI agent with CryptBond protection
        approve   Approve a pending permission request
        status    Show current session status
        audit     View audit log of agent actions

    Use 'cryptbond <command> --help' for detailed command information.
    """
    pass


@cli.command(
    context_settings=dict(
        ignore_unknown_options=True,
        allow_extra_args=True,
    )
)
@click.option('--config', required=True, type=click.Path(exists=True),
              help='Path to policy config file (JSON)')
@click.pass_context
def protect(ctx, config):
    """
    Run a command with CryptBond protection (zero-code).

    Reads a policy file, creates scoped tokens, and runs the given
    command with CRYPTBOND_TOKEN set in its environment.

    \b
    Usage:
        cryptbond protect --config POLICY -- COMMAND [ARGS]...

    \b
    Examples:
        cryptbond protect --config policy.json -- ls ~/Downloads
        cryptbond protect --config policy.json -- python my-agent.py
        cryptbond protect --config policy.json -- aider --file main.py
    """
    # Extract command after -- from sys.argv
    raw_argv = sys.argv[1:]
    command = []
    if '--' in raw_argv:
        sep_idx = raw_argv.index('--')
        command = raw_argv[sep_idx + 1:]

    if not command:
        click.echo(
            "Error: No command specified. Use -- to separate options from command.\n"
            "Example: cryptbond protect --config policy.json -- your-command",
            err=True
        )
        ctx.exit(1)
        return

    from cryptbond.cli.commands.protect import execute
    exit_code = execute(config, command)
    ctx.exit(exit_code)


@cli.command()
@click.option('--config', required=True, type=click.Path(exists=True),
              help='Path to policy config file (JSON)')
@click.argument('mount_point')
@click.option('--background', is_flag=True,
              help='Run in background (daemon mode)')
def mount(config, mount_point, background):
    """
    Mount a CryptBond-protected filesystem (Linux only).

    File operations under the mount point are enforced by the policy.
    Out-of-scope operations return EACCES (Permission denied).

    \b
    Examples:
        cryptbond mount --config policy.json /mnt/safe
        cryptbond mount --config policy.json /mnt/safe --background
    """
    from cryptbond.cli.commands.mount import execute
    execute(config, mount_point, foreground=not background)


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


# Register the proxy command from its own module (has its own click options)
cli.add_command(proxy_cmd.proxy, name="proxy")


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
        click.echo("  cryptbond protect --config policy.json -- your-command")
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


def _get_session_file_path():
    """Get the path to the session file."""
    from pathlib import Path
    return Path.home() / '.cryptbond' / 'session.json'


def main():
    """Main entry point for CLI."""
    cli()


if __name__ == '__main__':
    main()
