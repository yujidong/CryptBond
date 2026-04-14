#!/bin/bash
# Guardian Setup Script
# This script sets up the Guardian development environment

set -e

echo "Guardian Setup Script"
echo "====================="

# Check Python version
PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
REQUIRED_VERSION="3.9"

echo "Python version: $PYTHON_VERSION"

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Upgrade pip
echo "Upgrading pip..."
pip install --upgrade pip

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt

# Install development dependencies
echo "Installing development dependencies..."
pip install pytest pytest-cov black mypy

# Create necessary directories
echo "Creating directories..."
mkdir -p /var/log/guardian
mkdir -p /var/lib/guardian

# Set up environment variables
export GUARDIAN_MASTER_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
export GUARDIAN_LOG_DIR="/var/log/guardian"
export GUARDIAN_AUDIT_LOG="/var/log/guardian/audit.log"

# Save environment variables to .env file
echo "GUARDIAN_MASTER_KEY=$GUARDIAN_MASTER_KEY" > .env
echo "GUARDIAN_LOG_DIR=$GUARDIAN_LOG_DIR" >> .env
echo "GUARDIAN_AUDIT_LOG=$GUARDIAN_AUDIT_LOG" >> .env

# Run tests
echo "Running tests..."
python3 -m pytest guardian/tests/core/test_crypto.py -v

echo ""
echo "Setup complete!"
echo "=================="
echo "To activate the virtual environment in future sessions, run:"
echo "  source venv/bin/activate"
echo ""
echo "Environment variables have been saved to .env"
