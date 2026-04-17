# Guardian: Cryptographic Access Control for AI Agents

Guardian is a cryptographic access control framework that enables unprivileged users to confine autonomous AI agent operations at fine granularity. It generates HMAC-SHA-256 signed tokens that bind authorization to user intent, session identity, and temporal validity, enforcing scope at both the API level (HTTP proxy) and the kernel level (FUSE filesystem).

**Paper**: *Cryptographic Access Control Without Privilege for AI Agents* (IEEE TSC, under review)

## Repository Structure

```
├── guardian/              # Core Guardian framework
│   ├── core/              # Cryptographic primitives (zero external dependencies)
│   ├── engine/fuse/       # FUSE filesystem enforcement engine
│   ├── daemon/            # Key-isolated daemon for production deployment
│   ├── sdk/               # Python SDK (CryptBondClient)
│   ├── cli/               # Command-line interface
│   ├── integrations/      # Third-party integrations (OpenClaw)
│   ├── examples/          # Usage examples
│   ├── tests/             # Unit tests and benchmark suite
│   │   ├── benchmark/     # Paper experiment scripts
│   │   ├── core/          # Core crypto tests
│   │   ├── cli/           # CLI tests
│   │   └── daemon/        # Daemon tests
│   ├── docker/            # Docker build for daemon
│   └── scripts/           # Setup and test scripts
│
├── bdr_benchmark/         # Behavioral Deviation Rate benchmark framework
│
├── openclaw_guardian_integration/   # End-to-end deployment with OpenClaw
│   ├── guardian_agent/    # Authorization API (Flask)
│   ├── guardian_proxy/    # Enforcing HTTP proxy
│   ├── guardian_fuse/     # FUSE filesystem enforcement
│   ├── openclaw-config/   # OpenClaw agent configuration
│   ├── docker-compose.yml # Multi-container deployment
│   └── tests/             # Integration tests
```

## Setup

### Core Framework

```bash
cd guardian
pip install -e .
```

The core cryptographic layer (`guardian/core/`) uses only the Python standard library. The FUSE engine requires `fusepy` and Linux.

### OpenClaw Integration

```bash
cd openclaw_guardian_integration

# Copy and configure environment
cp .env.example .env
# Edit .env: set GUARDIAN_MASTER_KEY, MINIMAX_API_KEY, etc.

# Deploy
docker-compose up -d

# Verify
curl http://localhost:8000/health
curl http://localhost:8001/health
```

## Running Experiments

All benchmark scripts are in `guardian/tests/benchmark/`:

```bash
cd guardian

# BDR enforcement precision (73 tasks, 280 actions)
python -m tests.benchmark.paper_bdr_benchmark

# Performance microbenchmarks (5000 iterations)
python -m tests.benchmark.paper_performance_benchmark

# Ablation study
python -m tests.benchmark.ablation_benchmark

# Comparison with existing systems
python -m tests.benchmark.comparison_benchmark

# Attack resistance (10,594 adversarial attempts)
python -m tests.benchmark.paper_attack_benchmark

# Intent parser evaluation (120 prompts)
python -m tests.benchmark.intent_parser_evaluation

# Real agent execution (requires OpenClaw + MiniMax)
python -m tests.benchmark.real_agent_execution_benchmark
```

## Quick Start (Python SDK)

```python
from guardian.sdk import CryptBondClient
from guardian.core import Intent

client = CryptBondClient()

# Authorize an intent
intent = Intent(
    prompt="Read the config file",
    resource="/etc/app/config.json",
    operation="read"
)
token = client.authorize(intent, ttl=300)

# Verify an operation
is_allowed = client.verify(token, "/etc/app/config.json", "read")  # True
is_blocked = client.verify(token, "/etc/app/secrets.key", "read")  # False
```

## Security Properties

1. **Unforgeability**: Tokens require the master key (HMAC-SHA-256 SUF-CMA security)
2. **Tamper resistance**: Any field modification invalidates the signature
3. **Scope confinement**: Resource pattern + operation type strictly enforced
4. **Session isolation**: Tokens bound to a specific session
5. **Freshness**: Tokens expire after configurable TTL

## License

MIT License. See `guardian/LICENSE` for details.

## Author

Yuji Dong (yuji.dong@outlook.com)
