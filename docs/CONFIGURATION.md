# CryptBond Configuration Guide

Detailed configuration instructions for different deployment scenarios.

## Docker Environment Variables

The CryptBond Docker image is configured entirely through environment variables:

| Variable | Required | Default | Description |
|---|---|---|---|
| `CRYPTBOND_UPSTREAM` | Yes | — | Real LLM API URL that OpenClaw was using |
| `CRYPTBOND_PORT` | No | `8001` | Port the proxy listens on |
| `CRYPTBOND_HOST` | No | `0.0.0.0` | Host the proxy binds to |
| `CRYPTBOND_TTL` | No | `300` | Token time-to-live in seconds (auto-renews) |

The policy file must be mounted at `/app/policy.json` inside the container.

## Deployment Scenarios

### Which scenario applies to me?

- **Scenario 1** — You run OpenClaw in Docker and Ollama on the host (most common)
- **Scenario 2** — You use a cloud LLM API (MiniMax, OpenAI, Anthropic)
- **Scenario 3** — Fresh install, want everything in one `docker compose up`
- **Scenario 4** — You run CryptBond on the host (for debugging)

Scenarios 1-3 assume you are **writing your own `docker-compose.yml`** in a project directory. If you cloned the CryptBond repo, use the pre-built compose files in `cryptbond/docker/` instead (see README Quick Start).

### Scenario 1: OpenClaw (Docker) + Ollama (local) + CryptBond (Docker)

The most common setup. All three components run on the same machine.

```
OpenClaw (Docker) → CryptBond Proxy (Docker) → Ollama (host)
```

Add the following service to your `docker-compose.yml`:
```yaml
services:
  cryptbond-proxy:
    build:
      context: ./cryptbond
      dockerfile: docker/Dockerfile.cryptbond
    environment:
      - CRYPTBOND_UPSTREAM=http://host.docker.internal:11434/v1
    volumes:
      - ./policy.json:/app/policy.json:ro
    ports:
      - "8001:8001"
    restart: unless-stopped
```

In OpenClaw's `openclaw.json`, change the provider `baseUrl`:
```json
{
  "baseUrl": "http://cryptbond-proxy:8001/v1"
}
```

Use the container name (`cryptbond-proxy`) if both are in the same Docker Compose network. If they are in separate Compose files, use `http://host.docker.internal:8001/v1`.

### Scenario 2: OpenClaw (Docker) + Cloud LLM + CryptBond (Docker)

Using a cloud API like MiniMax, OpenAI, or Anthropic.

```
OpenClaw (Docker) → CryptBond Proxy (Docker) → Cloud API
```

Add the following service to your `docker-compose.yml`:
```yaml
services:
  cryptbond-proxy:
    build:
      context: ./cryptbond
      dockerfile: docker/Dockerfile.cryptbond
    environment:
      - CRYPTBOND_UPSTREAM=https://api.minimaxi.com/anthropic
    volumes:
      - ./policy.json:/app/policy.json:ro
    ports:
      - "8001:8001"
    restart: unless-stopped
```

The proxy transparently passes through the `apiKey` from OpenClaw's request to the upstream API. No additional configuration needed.

In OpenClaw's `openclaw.json`:
```json
{
  "baseUrl": "http://cryptbond-proxy:8001/v1",
  "apiKey": "your-real-api-key"
}
```

### Scenario 3: Full Docker Compose (CryptBond + OpenClaw)

For fresh deployments, create a `docker-compose.yml` with everything in one file:

```yaml
services:
  cryptbond-proxy:
    build:
      context: ./cryptbond
      dockerfile: docker/Dockerfile.cryptbond
    environment:
      - CRYPTBOND_UPSTREAM=http://host.docker.internal:11434/v1
    volumes:
      - ./policy.json:/app/policy.json:ro
    ports:
      - "8001:8001"
    networks:
      - app-net
    restart: unless-stopped

  openclaw:
    image: ghcr.io/openclaw/openclaw:latest
    volumes:
      - ./openclaw-config:/root/.openclaw
    ports:
      - "18789:18789"
    depends_on:
      - cryptbond-proxy
    networks:
      - app-net
    restart: unless-stopped

networks:
  app-net:
    driver: bridge
```

In `openclaw-config/openclaw.json`, use the CryptBond container name:
```json
{
  "baseUrl": "http://cryptbond-proxy:8001/v1"
}
```

### Scenario 4: CryptBond Proxy on Host + OpenClaw in Docker

If you prefer to run CryptBond directly on the host (e.g., for debugging):

```bash
cryptbond proxy \
  --config policy.json \
  --upstream http://localhost:11434/v1 \
  --port 8001
```

In OpenClaw's `openclaw.json` (inside the Docker container):
```json
{
  "baseUrl": "http://host.docker.internal:8001/v1"
}
```

## Upstream URL Reference

The `CRYPTBOND_UPSTREAM` (Docker) or `--upstream` (CLI) value is the real LLM API URL that OpenClaw was using before you added CryptBond. Look at your existing OpenClaw `openclaw.json` config — the current `baseUrl` field is what goes here.

| LLM Provider | Upstream URL |
|---|---|
| Ollama (local, no Docker) | `http://localhost:11434/v1` |
| Ollama (host, from Docker) | `http://host.docker.internal:11434/v1` |
| MiniMax (Anthropic API) | `https://api.minimaxi.com/anthropic` |
| OpenAI | `https://api.openai.com/v1` |
| Anthropic | `https://api.anthropic.com` |
| Any OpenAI-compatible | `https://your-api.example.com/v1` |

## Policy Reference

```json
{
    "description": "Agent can read and organize Downloads",
    "resource": "/home/user/Downloads/**",
    "operations": ["read", "write", "delete"],
    "ttl": 300
}
```

Fields:
- `description` (string) — Human-readable description
- `resource` (string) — File path pattern with optional `*` (single level) and `**` (recursive) wildcards
- `operations` (array) — Allowed operations: `read`, `write`, `delete`, `list`, `move`, `create`
- `ttl` (integer) — Token time-to-live in seconds (tokens auto-renew)

> **Which path format?** The `resource` path must match what the LLM agent actually outputs. If the agent runs in a Docker container, paths are typically like `/root/.openclaw/workspace/**`. If the agent accesses Windows files through a WSL2 mount, use `/mnt/c/Users/...` format. Not sure? Observe what paths the agent uses in its output, and use those exact paths. The matching algorithm supports both `/` and `\` separators.

## OpenClaw Configuration

OpenClaw's config file is typically at `~/.openclaw/openclaw.json` (or `/root/.openclaw/openclaw.json` inside Docker). To add CryptBond, find the `providers` section and change only the `baseUrl`:

> The provider name (e.g., `ollama-openai` below) depends on your OpenClaw setup — do not change it, just update the `baseUrl` inside.

**Before** (direct LLM access):
```json
{
  "models": {
    "providers": {
      "ollama-openai": {
        "baseUrl": "http://host.docker.internal:11434/v1",
        "apiKey": "ollama-local",
        "api": "openai-completions"
      }
    }
  }
}
```

**After** (with CryptBond proxy):
```json
{
  "models": {
    "providers": {
      "ollama-openai": {
        "baseUrl": "http://cryptbond-proxy:8001/v1",
        "apiKey": "ollama-local",
        "api": "openai-completions"
      }
    }
  }
}
```

Only the `baseUrl` changes. The original `baseUrl` becomes `CRYPTBOND_UPSTREAM`, and the new `baseUrl` points to the CryptBond proxy. Choose the right one for your setup:

| Your Setup | How to tell | New `baseUrl` |
|---|---|---|
| Both in Docker, same compose file | Both services in one `docker-compose.yml` | `http://cryptbond-proxy:8001/v1` |
| Both in Docker, separate compose files | Two separate `docker-compose.yml` files | `http://host.docker.internal:8001/v1` |
| OpenClaw in Docker, CryptBond on host | `docker ps` shows OpenClaw but not CryptBond | `http://host.docker.internal:8001/v1` |
| OpenClaw on host, CryptBond in Docker | `docker ps` shows CryptBond but not OpenClaw | `http://localhost:8001/v1` |
