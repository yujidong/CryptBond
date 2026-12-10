#!/usr/bin/env python3
"""
CryptBond CLI - Command Line Interface

Provides command-line tools for managing CryptBond authorization.
"""

import os
import json
import secrets
import click
from typing import Optional

from cryptbond.core import Intent, Token, IntentBoundCrypto
from cryptbond.sdk.client import CryptBondClient


@click.group()
def cli():
    """CryptBond - Intent-Bound Token Authorization for AI Agents."""
    pass


@cli.command()
def init():
    """Initialize CryptBond configuration."""
    # Generate master key
    master_key = secrets.token_hex(32)

    # Create configuration
    config = {
        "master_key": master_key,
        "version": "0.1.0"
    }

    # Save configuration
    config_path = "cryptbond.json"
    with open(config_path, "w") as f:
        json.dump(config, f, indent=2)

    click.echo("CryptBond configuration initialized")
    click.echo(f"Master Key: {master_key}")
    click.echo("Configuration saved to cryptbond.json")
    click.echo("")
    click.echo("WARNING: Keep your master key secure!")


@cli.command()
@click.argument("prompt")
@click.option("--resource", "-r", required=True, help="Target resource path")
@click.option("--operation", "-o", required=True, help="Operation type (read/write/delete)")
@click.option("--ttl", "-t", default=300, help="Token validity in seconds")
@click.option("--config", "-c", default="cryptbond.json", help="Configuration file path")
def authorize(prompt: str, resource: str, operation: str, ttl: int, config: str):
    """Authorize an intent and generate a token."""
    # Load configuration
    try:
        with open(config, "r") as f:
            config_data = json.load(f)
    except FileNotFoundError:
        click.echo(f"Error: Configuration file not found: {config}", err=True)
        click.echo("Run 'cryptbond init' first to initialize configuration.")
        return

    # Create client
    master_key = config_data.get("master_key", "").encode()
    client = CryptBondClient(master_key=master_key)

    # Create intent
    intent = Intent(
        prompt=prompt,
        resource=resource,
        operation=operation
    )

    # Authorize
    token = client.authorize(intent, ttl=ttl)

    click.echo("Intent authorized successfully")
    click.echo(f"Token: {token.to_json()}")
    click.echo(f"Expires in: {ttl} seconds")


@cli.command()
@click.option("--config", "-c", default="cryptbond.json", help="Configuration file path")
def status(config: str):
    """Show CryptBond status."""
    # Load configuration
    try:
        with open(config, "r") as f:
            config_data = json.load(f)
        master_key = config_data.get("master_key", "").encode()
        client = CryptBondClient(master_key=master_key)
        tokens = client.get_cached_tokens()

        click.echo("CryptBond Status")
        click.echo("=" * 40)
        click.echo(f"Cached tokens: {len(tokens)}")
        click.echo(f"Configuration: {config}")

    except FileNotFoundError:
        click.echo(f"Error: Configuration file not found: {config}", err=True)
        return


@cli.command()
@click.option("--config", "-c", default="cryptbond.json", help="Configuration file path")
def clear(config: str):
    """Clear all cached tokens."""
    # Load configuration
    try:
        with open(config, "r") as f:
            config_data = json.load(f)
        master_key = config_data.get("master_key", "").encode()
        client = CryptBondClient(master_key=master_key)
        client.clear_cache()

        click.echo("Token cache cleared")

    except FileNotFoundError:
        click.echo(f"Error: Configuration file not found: {config}", err=True)
        return


def main():
    """Main entry point for CLI."""
    cli()


if __name__ == "__main__":
    main()
