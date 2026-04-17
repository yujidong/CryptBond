# CryptBond (CryptBond)

**Cryptographic Access Control for AI Agents**

CryptBond binds cryptographic tokens to declared intents, ensuring AI agents can only perform operations within their authorized scope — without requiring administrator privileges.

## The Problem

AI agents with broad file system access may deviate from their declared task and perform unauthorized operations. Traditional access control requires admin-managed permissions that don't map to agent workflows.

## The Solution

CryptBond generates **intent-bound cryptographic tokens** that constrain agent behavior to exactly what was declared. Any operation outside the declared scope is cryptographically blocked.

```
User: "Organize my Downloads folder"
  → Token: {resource: ~/Downloads, operation: read, TTL: 5min}
  → Agent can ONLY read files under ~/Downloads
  → Attempts to write, delete, or escape the directory are BLOCKED
```

## Key Properties

| Property | Mechanism |
|---|---|
| **Unforgeable** | HMAC-SHA256 signatures require master key |
| **Tamper-proof** | Any token modification invalidates the signature |
| **Session-bound** | Tokens cannot be transferred between sessions |
| **Intent-bound** | Scope limited to declared resource + operation |
| **Time-limited** | Tokens expire after configurable TTL |
| **Zero dependencies** | Core crypto uses only Python standard library |

## Quick Start

### 1. Install

```bash
cd cryptbond
pip install -e .
```

### 2. Verify

```bash
python -c "from cryptbond.core import Intent; print('CryptBond installed successfully!')"
```

### 3. Use the Core API

```python
import secrets
from cryptbond.core import Intent, IntentBoundCrypto

# Initialize with a master key
master_key = secrets.token_bytes(32)
crypto = IntentBoundCrypto(master_key)

# Define what the agent is allowed to do
intent = Intent(
    prompt="Organize download folder",
    resource="/home/user/Downloads/**",
    operation="read",
)

# Create a session and sign the intent
session = crypto.establish_session()
token = crypto.sign(intent, session_id=session.session_id, ttl=300)

# Verify authorized access
allowed, reason = crypto.verify(
    token, "/home/user/Downloads/file.txt", "read",
    session_id=session.session_id,
)
assert allowed  # True — within scope

# Verify unauthorized access is blocked
allowed, reason = crypto.verify(
    token, "/etc/shadow", "read",
    session_id=session.session_id,
)
assert not allowed  # False — outside scope

allowed, reason = crypto.verify(
    token, "/home/user/Downloads/file.txt", "write",
    session_id=session.session_id,
)
assert not allowed  # False — operation not authorized

# Verify cross-session theft is prevented
allowed, reason = crypto.verify(
    token, "/home/user/Downloads/file.txt", "read",
    session_id="attacker-session",
)
assert not allowed  # False — wrong session
```

### 4. Run the Examples

```bash
python -m cryptbond.examples.basic_usage
python -m cryptbond.examples.intent_parser_demo
```

## Architecture

```
cryptbond/
├── core/                    # Cryptographic core (zero dependencies)
│   ├── intent.py            # Intent definition
│   ├── crypto.py            # IntentBoundCrypto (HMAC-SHA256)
│   ├── token.py             # Token dataclass
│   ├── session.py           # Secure session establishment
│   └── exceptions.py        # Exception hierarchy
│
├── engine/fuse/             # FUSE filesystem enforcement (Linux)
│   └── cryptbond_fs.py      # Intercepts file operations, blocks violations
│
├── daemon/                  # Key isolation daemon
│   ├── server.py            # Holds master key, serves crypto operations
│   ├── client.py            # Connects to daemon without holding key
│   └── protocol.py          # Length-prefixed IPC protocol with HMAC auth
│
├── sdk/                     # Python SDK
│   └── client.py            # CryptBondClient high-level API
│
├── cli/                     # Command-line interface
│   ├── main.py              # Click CLI entry point
│   ├── intent_parser.py     # Natural language intent extraction
│   └── commands/            # CLI commands (run, approve, audit)
│
├── examples/                # Usage examples
│   ├── basic_usage.py       # Core API demonstration
│   └── intent_parser_demo.py # Intent parsing demonstration
│
└── tests/
    ├── core/                # Core crypto + security regression tests
    ├── daemon/              # Daemon IPC tests
    ├── cli/                 # Intent parser tests
    └── benchmark/           # Paper evaluation benchmarks
```

## Token Verification Flow

```
User declares intent
    ↓
IntentBoundCrypto.establish_session() → SessionContext
    ↓
IntentBoundCrypto.sign(intent, session_id) → Token
    ↓
Agent receives token (via env var, IPC, or API)
    ↓
Every operation verified against token scope:
    1. Check expiration
    2. Check session match (prevents cross-session theft)
    3. Verify HMAC signature (prevents tampering)
    4. Check operation scope (read/write/delete)
    5. Check resource scope (path matching with * and ** wildcards)
    ↓
Out-of-scope operations → BLOCKED (FUSE / Proxy / Daemon)
```

## CLI Usage

```bash
# Run an agent with CryptBond protection
cryptbond run "organize my downloads folder" --agent aider --scope ~/Downloads

# Dry-run mode (show what would happen)
cryptbond run "read config" --scope /etc/app --dry-run

# Approve pending requests
cryptbond approve --list
cryptbond approve abc123

# View audit log
cryptbond audit --limit 50
cryptbond audit --session abc123 --format json
```

## Daemon Mode (Key Isolation)

For production deployments, run the master key in a separate daemon process:

```python
from cryptbond.daemon.server import CryptBondDaemon
from cryptbond.daemon.client import CryptBondDaemonClient

# Server side (holds the master key)
daemon = CryptBondDaemon(master_key=b"...", host="127.0.0.1", port=19876)
daemon.serve()

# Client side (no master key needed)
client = CryptBondDaemonClient(host="127.0.0.1", port=19876)
token = client.authorize(intent)
allowed, reason = client.verify(token, resource, operation)
```

## Running Tests

```bash
pip install -e ".[dev]"
pytest cryptbond/tests/ -v
```

## Documentation

- [API Reference](docs/api.md)
- [Intent Parser](docs/INTENT_PARSER.md)

## License

MIT License
