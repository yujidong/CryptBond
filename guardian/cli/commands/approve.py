#!/usr/bin/env python3
"""
Guardian CLI - Approve Command

Implements the 'guardian approve' command for approving permission requests.
"""

import click
import json
from typing import Optional
from pathlib import Path
from datetime import datetime


def execute(
    request_id: Optional[str],
    approve_all: bool,
    list_pending: bool
):
    """
    Execute the approve command.

    Args:
        request_id: ID of the specific request to approve
        approve_all: Whether to approve all pending requests
        list_pending: Whether to list pending requests
    """
    pending_file = Path.home() / '.guardian' / 'pending_requests.json'

    # Handle list mode
    if list_pending:
        _list_pending_requests(pending_file)
        return

    # Handle approve all mode
    if approve_all:
        _approve_all_requests(pending_file)
        return

    # Handle specific request approval
    if request_id:
        _approve_specific_request(pending_file, request_id)
        return

    # No arguments - show usage
    click.echo("Usage: guardian approve [REQUEST_ID]")
    click.echo("       guardian approve --list")
    click.echo("       guardian approve --all")
    click.echo("\nUse 'guardian approve --help' for more information.")


def _list_pending_requests(pending_file: Path):
    """List all pending permission requests."""
    click.echo(click.style("\nPending Permission Requests", bold=True, fg='cyan'))
    click.echo("=" * 70)

    if not pending_file.exists():
        click.echo("\nNo pending requests")
        return

    try:
        with open(pending_file, 'r') as f:
            requests = json.load(f)
    except Exception as e:
        click.echo(click.style(f"\nError reading requests: {e}", fg='red'))
        return

    if not requests:
        click.echo("\nNo pending requests")
        return

    for i, (req_id, request) in enumerate(requests.items(), 1):
        click.echo(f"\n{i}. Request ID: {click.style(req_id, fg='yellow')}")
        click.echo(f"   Session: {request.get('session_id', 'unknown')}")
        click.echo(f"   Operation: {request.get('operation', 'unknown')}")
        click.echo(f"   Resource: {request.get('resource', 'unknown')}")
        click.echo(f"   Reason: {request.get('reason', 'N/A')}")
        click.echo(f"   Time: {request.get('timestamp', 'unknown')}")

    click.echo(f"\n{'=' * 70}")
    click.echo(f"Total: {len(requests)} pending request(s)")
    click.echo("\nTo approve:")
    click.echo("  guardian approve <REQUEST_ID>")
    click.echo("  guardian approve --all")


def _approve_all_requests(pending_file: Path):
    """Approve all pending requests."""
    if not pending_file.exists():
        click.echo("No pending requests to approve")
        return

    try:
        with open(pending_file, 'r') as f:
            requests = json.load(f)
    except Exception as e:
        click.echo(click.style(f"Error reading requests: {e}", fg='red'))
        return

    if not requests:
        click.echo("No pending requests to approve")
        return

    count = len(requests)
    click.echo(f"Approving {count} pending request(s)...")

    # Move approved requests to audit log
    _archive_requests(requests)

    # Clear pending requests
    pending_file.write_text('{}')

    click.echo(click.style(f"\n✓ Approved {count} request(s)", fg='green'))


def _approve_specific_request(pending_file: Path, request_id: str):
    """Approve a specific request by ID."""
    if not pending_file.exists():
        click.echo(click.style(f"Error: Request {request_id} not found", fg='red'))
        return

    try:
        with open(pending_file, 'r') as f:
            requests = json.load(f)
    except Exception as e:
        click.echo(click.style(f"Error reading requests: {e}", fg='red'))
        return

    if request_id not in requests:
        click.echo(click.style(f"Error: Request {request_id} not found", fg='red'))
        click.echo("\nUse 'guardian approve --list' to see pending requests")
        return

    request = requests[request_id]

    # Show request details
    click.echo(click.style("\nApproving Request", bold=True, fg='cyan'))
    click.echo("=" * 70)
    click.echo(f"Request ID: {request_id}")
    click.echo(f"Session: {request.get('session_id', 'unknown')}")
    click.echo(f"Operation: {request.get('operation', 'unknown')}")
    click.echo(f"Resource: {request.get('resource', 'unknown')}")

    # Archive the approved request
    _archive_requests({request_id: request})

    # Remove from pending
    del requests[request_id]
    with open(pending_file, 'w') as f:
        json.dump(requests, f, indent=2)

    click.echo(click.style(f"\n✓ Request {request_id} approved", fg='green'))


def _archive_requests(requests: dict):
    """
    Archive approved requests to the audit log.

    Sprint 2 will implement proper audit logging.
    """
    audit_file = Path.home() / '.guardian' / 'audit' / 'approvals.json'
    audit_file.parent.mkdir(parents=True, exist_ok=True)

    # Load existing audit log
    if audit_file.exists():
        try:
            with open(audit_file, 'r') as f:
                audit_log = json.load(f)
        except Exception:
            audit_log = []
    else:
        audit_log = []

    # Add new entries
    for req_id, request in requests.items():
        audit_entry = {
            'request_id': req_id,
            **request,
            'approved_at': datetime.now().isoformat(),
            'approved_by': 'user'
        }
        audit_log.append(audit_entry)

    # Save audit log
    with open(audit_file, 'w') as f:
        json.dump(audit_log, f, indent=2)


def _create_mock_pending_requests():
    """
    Create mock pending requests for testing.

    This is for Sprint 1 demonstration only.
    Sprint 2 will have real requests from agents.
    """
    pending_file = Path.home() / '.guardian' / 'pending_requests.json'
    pending_file.parent.mkdir(parents=True, exist_ok=True)

    mock_requests = {
        "abc123": {
            "session_id": "session_001",
            "operation": "write",
            "resource": "/home/user/Downloads/new_folder",
            "reason": "Create directory for organization",
            "timestamp": datetime.now().isoformat()
        },
        "def456": {
            "session_id": "session_001",
            "operation": "delete",
            "resource": "/home/user/Downloads/old_file.txt",
            "reason": "Remove duplicate file",
            "timestamp": datetime.now().isoformat()
        }
    }

    with open(pending_file, 'w') as f:
        json.dump(mock_requests, f, indent=2)

    click.echo(f"Created mock pending requests for testing")
