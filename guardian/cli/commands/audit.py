#!/usr/bin/env python3
"""
Guardian CLI - Audit Command

Implements the 'guardian audit' command for viewing agent action logs.
"""

import click
import json
from typing import Optional
from pathlib import Path
from datetime import datetime


def execute(limit: int, session: Optional[str], output_format: str):
    """
    Execute the audit command.

    Args:
        limit: Maximum number of entries to display
        session: Filter by session ID
        output_format: Output format (table or json)
    """
    audit_dir = Path.home() / '.guardian' / 'audit'

    click.echo(click.style("\nGuardian Audit Log", bold=True, fg='cyan'))

    if output_format == 'json':
        _output_json(audit_dir, limit, session)
    else:
        _output_table(audit_dir, limit, session)


def _output_table(audit_dir: Path, limit: int, session: Optional[str]):
    """Output audit log in table format."""
    entries = _load_audit_entries(audit_dir, limit, session)

    if not entries:
        click.echo("=" * 80)
        click.echo("\nNo audit entries found")
        if session:
            click.echo(f"(filtering by session: {session})")
        click.echo("\nAudit log will be populated when agents run with Guardian protection.")
        return

    click.echo("=" * 80)
    click.echo(f"Showing {len(entries)} entries")

    if session:
        click.echo(f"Session filter: {session}")

    click.echo("")

    for i, entry in enumerate(entries, 1):
        _display_entry_table(entry, i)

    click.echo("=" * 80)
    click.echo(f"Total: {len(entries)} entries shown")
    click.echo("\nOptions:")
    click.echo("  --limit N    Show N entries")
    click.echo("  --session ID Filter by session")
    click.echo("  --format json  JSON output")


def _output_json(audit_dir: Path, limit: int, session: Optional[str]):
    """Output audit log in JSON format."""
    entries = _load_audit_entries(audit_dir, limit, session)
    click.echo(json.dumps(entries, indent=2))


def _load_audit_entries(audit_dir: Path, limit: int, session: Optional[str]) -> list:
    """
    Load audit entries from audit log files.

    Args:
        audit_dir: Directory containing audit logs
        limit: Maximum number of entries to load
        session: Optional session ID filter

    Returns:
        List of audit entries
    """
    if not audit_dir.exists():
        return []

    entries = []

    # Load from different audit files
    audit_files = [
        audit_dir / 'operations.json',
        audit_dir / 'approvals.json',
        audit_dir / 'denials.json'
    ]

    for audit_file in audit_files:
        if audit_file.exists():
            try:
                with open(audit_file, 'r') as f:
                    file_entries = json.load(f)
                    if isinstance(file_entries, list):
                        entries.extend(file_entries)
            except Exception:
                pass

    # Filter by session if specified
    if session:
        entries = [e for e in entries if e.get('session_id') == session]

    # Sort by timestamp (most recent first)
    entries.sort(key=lambda x: x.get('timestamp', ''), reverse=True)

    # Apply limit
    return entries[:limit]


def _display_entry_table(entry: dict, index: int):
    """Display a single audit entry in table format."""
    timestamp = entry.get('timestamp', 'unknown')
    session_id = entry.get('session_id', 'unknown')
    action_type = entry.get('action_type', entry.get('type', 'unknown'))
    resource = entry.get('resource', 'N/A')
    operation = entry.get('operation', 'N/A')
    status = entry.get('status', 'N/A')
    agent = entry.get('agent', 'unknown')

    # Color code status
    if status == 'approved' or status == 'allowed':
        status_display = click.style(status, fg='green')
    elif status == 'denied' or status == 'blocked':
        status_display = click.style(status, fg='red')
    else:
        status_display = click.style(status, fg='yellow')

    click.echo(f"\n{index}. [{timestamp}]")
    click.echo(f"   Session:  {session_id}")
    click.echo(f"   Agent:    {agent}")
    click.echo(f"   Type:     {action_type}")
    click.echo(f"   Operation: {operation}")
    click.echo(f"   Resource: {resource}")
    click.echo(f"   Status:   {status_display}")

    # Show additional details if available
    if 'reason' in entry:
        click.echo(f"   Reason:   {entry['reason']}")
    if 'approved_by' in entry:
        click.echo(f"   Approved by: {entry['approved_by']}")


def _create_mock_audit_entries():
    """
    Create mock audit entries for testing.

    This is for Sprint 1 demonstration only.
    Sprint 2 will have real audit entries from agent operations.
    """
    audit_dir = Path.home() / '.guardian' / 'audit'
    audit_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now()

    mock_operations = [
        {
            "timestamp": now.isoformat(),
            "session_id": "session_001",
            "agent": "aider",
            "action_type": "file_operation",
            "operation": "read",
            "resource": "/home/user/Downloads/file1.txt",
            "status": "allowed",
            "reason": "Within declared scope"
        },
        {
            "timestamp": now.isoformat(),
            "session_id": "session_001",
            "agent": "aider",
            "action_type": "file_operation",
            "operation": "read",
            "resource": "/home/user/Downloads/file2.txt",
            "status": "allowed",
            "reason": "Within declared scope"
        },
        {
            "timestamp": now.isoformat(),
            "session_id": "session_001",
            "agent": "aider",
            "action_type": "file_operation",
            "operation": "write",
            "resource": "/home/user/Documents/secret.txt",
            "status": "blocked",
            "reason": "Outside declared scope"
        }
    ]

    operations_file = audit_dir / 'operations.json'
    with open(operations_file, 'w') as f:
        json.dump(mock_operations, f, indent=2)

    click.echo(f"Created mock audit entries for testing")
