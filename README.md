# CryptBond: Cryptographic Access Control for AI Agents

CryptBond is a cryptographic access control framework that enables unprivileged users to confine autonomous AI agent operations at fine granularity. It generates HMAC-SHA-256 signed tokens that bind authorization to user intent, session identity, and temporal validity, enforcing scope at both the API level (daemon/proxy) and the kernel level (FUSE filesystem).

**Paper**: *Cryptographic Access Control Without Privilege for AI Agents* (Yuji Dong, Jie Zhang)

## Quick Start

**Zero-code (recommended):**
```bash
cd cryptbond
pip install -e .

# Write or copy a policy file
cp policies/read-downloads.json my-policy.json

# Protect any command — no Python code needed
cryptbond protect --config my-policy.json -- ls ~/Downloads
```

**Python API:**
```bash
cd cryptbond
pip install -e .

# Verify installation
python -c "from cryptbond.core import Intent; print('CryptBond installed!')"

# Run examples
python -m cryptbond.examples.basic_usage
```

```python
import secrets
from cryptbond.core import Intent, IntentBoundCrypto

crypto = IntentBoundCrypto(secrets.token_bytes(32))
session = crypto.establish_session()

intent = Intent(prompt="Read config", resource="/etc/app/*", operation="read")
token = crypto.sign(intent, session_id=session.session_id, ttl=300)

allowed, reason = crypto.verify(token, "/etc/app/config.json", "read",
                                session_id=session.session_id)
# allowed = True

allowed, reason = crypto.verify(token, "/etc/shadow", "read",
                                session_id=session.session_id)
# allowed = False (resource out of scope)
```

See [cryptbond/README.md](cryptbond/README.md) for full documentation, including **4 integration patterns** for any AI agent (LangChain, MCP, Claude, OpenAI, etc.).

## Repository Structure

```
cryptbond/
├── policies/                # Example policy files (zero-code configs)
├── core/                    # Cryptographic primitives (zero external dependencies)
│   ├── crypto.py            # IntentBoundCrypto (HMAC-SHA-256)
│   ├── intent.py            # Intent definition
│   ├── token.py             # Token dataclass
│   ├── session.py           # Secure session establishment
│   └── exceptions.py        # Exception hierarchy
│
├── engine/fuse/             # FUSE filesystem enforcement (Linux)
│   └── cryptbond_fs.py      # Intercepts file operations, blocks violations
│
├── daemon/                  # Key-isolated daemon for production deployment
│   ├── server.py            # Holds master key, serves crypto operations
│   ├── client.py            # Connects without holding key
│   └── protocol.py          # HMAC-authenticated IPC protocol
│
├── sdk/                     # Python SDK (CryptBondClient)
├── cli/                     # Command-line interface
├── examples/                # Usage examples
├── tests/                   # Tests and benchmark suite
│   ├── core/                # Core crypto + security regression tests
│   ├── daemon/              # Daemon IPC tests
│   ├── cli/                 # Intent parser tests
│   └── benchmark/           # Paper evaluation benchmarks
│
paper/                       # LaTeX paper source
```

## Running Experiments

All benchmark scripts are in `cryptbond/tests/benchmark/`:

```bash
cd cryptbond

# Core enforcement precision (73 tasks, 280 actions)
python -m cryptbond.tests.benchmark.paper_bdr_benchmark

# Performance microbenchmarks (5000 iterations)
python -m cryptbond.tests.benchmark.paper_performance_benchmark

# Ablation study (security property contributions)
python -m cryptbond.tests.benchmark.ablation_benchmark

# Comparison with existing systems
python -m cryptbond.tests.benchmark.comparison_benchmark

# Attack resistance (10,594 adversarial attempts)
python -m cryptbond.tests.benchmark.paper_attack_benchmark
```

## Security Properties

1. **Unforgeability**: Tokens require the master key (HMAC-SHA-256 SUF-CMA security)
2. **Tamper resistance**: Any field modification invalidates the signature
3. **Scope confinement**: Resource pattern + operation type strictly enforced
4. **Session isolation**: Tokens bound to a specific session
5. **Freshness**: Tokens expire after configurable TTL

## License

MIT License. See `cryptbond/LICENSE` for details.

## Author

Yuji Dong (yuji.dong@outlook.com)
