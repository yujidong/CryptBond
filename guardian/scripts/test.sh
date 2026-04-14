#!/bin/bash
# Guardian Test Script
# Runs all tests for the Guardian project

set -e

echo "Guardian Test Suite"
echo "=================="

# Check if virtual environment is activated
if [ -z "$VIRTUAL_ENV" ]; then
    echo "Activating virtual environment..."
    source venv/bin/activate
fi

# Run tests with coverage
echo "Running tests with coverage..."
python3 -m pytest \
    guardian/tests/ \
    -v \
    --cov=guardian \
    --cov-report=term-missing \
    --cov-fail-under=80

# Run type checking
echo ""
echo "Running type checking..."
python3 -m mypy guardian/ --ignore-missing-imports

# Run code formatting check
echo ""
echo "Checking code formatting..."
python3 -m black guardian/ --check

echo ""
echo "All tests completed!"
