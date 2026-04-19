#!/bin/bash
# CryptBond Proxy Docker Entrypoint
#
# Reads configuration from environment variables and starts the proxy.
#
# Required:
#   CRYPTBOND_UPSTREAM  - Upstream LLM API URL (e.g. http://host.docker.internal:11434/v1)
#
# Optional:
#   CRYPTBOND_PORT      - Port to listen on (default: 8001)
#   CRYPTBOND_HOST      - Host to bind (default: 0.0.0.0)
#   CRYPTBOND_TTL       - Token TTL in seconds (default: 300)
#
# The policy file must be mounted at /app/policy.json.

set -e

POLICY_FILE="/app/policy.json"

# Validate
if [ -z "$CRYPTBOND_UPSTREAM" ]; then
    echo "ERROR: CRYPTBOND_UPSTREAM environment variable is required."
    echo "Set it to the real LLM API URL, e.g.:"
    echo "  CRYPTBOND_UPSTREAM=http://host.docker.internal:11434/v1"
    exit 1
fi

if [ ! -f "$POLICY_FILE" ]; then
    echo "ERROR: Policy file not found at $POLICY_FILE"
    echo "Mount it as a volume: -v ./policy.json:/app/policy.json:ro"
    exit 1
fi

# Defaults
PORT="${CRYPTBOND_PORT:-8001}"
HOST="${CRYPTBOND_HOST:-0.0.0.0}"
TTL="${CRYPTBOND_TTL:-300}"

echo "============================================================"
echo "  CryptBond Proxy for OpenClaw"
echo "============================================================"
echo "  Upstream:  $CRYPTBOND_UPSTREAM"
echo "  Policy:    $POLICY_FILE"
echo "  Host:      $HOST"
echo "  Port:      $PORT"
echo "  TTL:       ${TTL}s (auto-renews)"
echo "============================================================"
echo ""

exec cryptbond proxy \
    --config "$POLICY_FILE" \
    --upstream "$CRYPTBOND_UPSTREAM" \
    --port "$PORT" \
    --host "$HOST" \
    --ttl "$TTL"
