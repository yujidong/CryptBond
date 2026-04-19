#!/usr/bin/env python3
"""
CryptBond CLI - Proxy Command

Starts the CryptBond Proxy server for OpenClaw integration.

Usage:
    cryptbond proxy --config policy.json --upstream http://localhost:11434/v1
    cryptbond proxy --config policy.json --upstream http://localhost:11434/v1 --port 8001
"""

import json
import logging
import sys

import click

from cryptbond.cli.policy import load_policy

logger = logging.getLogger(__name__)


@click.command()
@click.option(
    "--config", required=True, type=click.Path(exists=True),
    help="Path to the JSON policy file.",
)
@click.option(
    "--upstream", required=True,
    help="Upstream LLM API URL (e.g. http://localhost:11434/v1).",
)
@click.option(
    "--port", default=8001, type=int,
    help="Port to listen on (default: 8001).",
)
@click.option(
    "--host", default="127.0.0.1",
    help="Host to bind (default: 127.0.0.1).",
)
@click.option(
    "--ttl", default=None, type=int,
    help="Token TTL in seconds (overrides policy file).",
)
@click.option(
    "--debug", is_flag=True, default=False,
    help="Enable debug logging.",
)
def proxy(config, upstream, port, host, ttl, debug):
    """Start CryptBond Proxy for OpenClaw.

    The proxy sits between OpenClaw and the LLM API, intercepting
    tool calls and blocking unauthorized file operations.

    Configure OpenClaw to point its baseUrl to this proxy instead
    of the real LLM API.
    """
    try:
        from cryptbond.proxy.server import run_proxy
    except ImportError as e:
        click.echo(f"Error: Proxy dependencies not installed: {e}", err=True)
        click.echo("Install with: pip install cryptbond[proxy]", err=True)
        click.echo("  or: pip install flask requests", err=True)
        sys.exit(1)

    # Load policy
    try:
        policy = load_policy(config)
    except (json.JSONDecodeError, FileNotFoundError) as e:
        click.echo(f"Error loading policy: {e}", err=True)
        sys.exit(1)

    # Display policy info
    click.echo(f"CryptBond Proxy")
    click.echo(f"  Policy:     {config}")
    click.echo(f"  Resource:   {policy.resource}")
    click.echo(f"  Operations: {', '.join(policy.operations)}")
    click.echo(f"  Upstream:   {upstream}")
    click.echo(f"  Port:       {port}")
    click.echo()

    # Start proxy
    run_proxy(
        upstream_url=upstream,
        resource=policy.resource,
        operations=policy.operations,
        ttl=ttl or policy.ttl,
        host=host,
        port=port,
        debug=debug,
    )
