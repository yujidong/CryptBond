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
| **Zero-code** | Use via config files, no Python required |

## Quick Start (Zero Code)

### 1. Install

```bash
cd cryptbond
pip install -e .
```

### 2. Write a policy (or copy an example)

```json
{
    "description": "Agent can read files in Downloads",
    "resource": "/home/user/Downloads/**",
    "operations": ["read"],
    "ttl": 300
}
```

Example policies are in `policies/`:
- `read-downloads.json` — read-only access
- `organize-downloads.json` — read + move files
- `edit-project.json` — read + write in a project

### 3. Protect any command

```bash
# Wrap any command with access control
cryptbond protect --config policies/read-downloads.json -- ls ~/Downloads

# Protect an AI agent
cryptbond protect --config policies/edit-project.json -- python my-agent.py
```

### 4. Mount a protected filesystem (Linux)

```bash
# Agent works normally — out-of-scope operations get "Permission denied"
cryptbond mount --config policies/read-downloads.json /mnt/safe
```

## Quick Start (Python API)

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
├── policies/                # Example policy files (zero-code configs)
│   ├── read-downloads.json
│   ├── organize-downloads.json
│   └── edit-project.json
│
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

## Integrating with AI Agents

CryptBond is agent-agnostic — it works with **any** AI agent framework. The integration pattern depends on where you can intercept the agent's file operations.

### Pattern 1: SDK Wrapper (Recommended)

Wrap the agent's file operations with CryptBond verification. Works with any Python-based agent:

```python
import secrets
from cryptbond.core import Intent, IntentBoundCrypto
from cryptbond.cli.interceptor import Interceptor

# 1. User declares intent → you create a scoped token
master_key = secrets.token_bytes(32)
crypto = IntentBoundCrypto(master_key)
session = crypto.establish_session()

intent = Intent(
    prompt="Organize my downloads",
    resource="/home/user/Downloads/**",
    operation="read",
)
token = crypto.sign(intent, session_id=session.session_id, ttl=300)

# 2. Create interceptor — the agent receives this, NOT the master key
interceptor = Interceptor(crypto, token, agent_name="my-agent")

# 3. Wrap every file operation through the interceptor
allowed, reason = interceptor.check("/home/user/Downloads/photo.jpg", "read")
if allowed:
    data = agent_read_file("/home/user/Downloads/photo.jpg")
else:
    raise PermissionError(f"Blocked: {reason}")
```

**Agent frameworks that fit this pattern:** LangChain, CrewAI, AutoGen, OpenAI Assistants API, any agent with a Python tool layer.

### Pattern 2: Tool Decorator

If your agent uses tool/function calling, wrap individual tools:

```python
from cryptbond.cli.interceptor import Interceptor
from cryptbond.core import Intent, IntentBoundCrypto, Token

interceptor = Interceptor(crypto, token, agent_name="my-agent")

def read_file(path: str) -> str:
    """Agent tool: read a file."""
    interceptor.block_unauthorized(path, "read")  # raises AccessDeniedError if blocked
    with open(path) as f:
        return f.read()

def write_file(path: str, content: str) -> None:
    """Agent tool: write to a file."""
    interceptor.block_unauthorized(path, "write")
    with open(path, "w") as f:
        f.write(content)

# Register these tools with your agent framework
# The agent can only call them within the token's scope
```

**Agent frameworks that fit this pattern:** MCP servers, OpenAI function calling, Claude tool use, any tool-based agent.

### Pattern 3: FUSE Mount (Zero Code Changes)

On Linux, mount a CryptBond filesystem. The agent has no idea it's being controlled:

```bash
# Mount a protected view of /home/user/Downloads at /mnt/safe-downloads
# Only read operations are allowed, everything else returns EACCES
cryptbond run "organize downloads" --scope ~/Downloads --mount /mnt/safe-downloads
```

Under the hood, CryptBond's FUSE driver intercepts every `open()`, `read()`, `write()`, `unlink()` syscall and verifies it against the token. The agent works normally — out-of-scope operations simply fail with `Permission denied`.

**Works with:** Any agent that runs on Linux, regardless of language or framework.

### Pattern 4: Daemon Mode (Key Isolation)

For production or multi-user setups, run the master key in a separate process:

```python
from cryptbond.sdk import CryptBondClient

# Agent process connects to daemon — master key never touches agent memory
client = CryptBondClient.from_daemon(host="127.0.0.1", port=19876)
token = client.authorize(intent, ttl=300)
is_allowed = client.verify(token, "/data/file.txt", "read")
```

### Which Pattern to Use?

| Scenario | Recommended Pattern |
|---|---|
| Quick prototype / development | SDK Wrapper (Pattern 1) |
| Agent uses tool/function calling | Tool Decorator (Pattern 2) |
| Can't modify agent code / strongest security | FUSE Mount (Pattern 3) |
| Production / multi-user | Daemon Mode (Pattern 4) |
| Non-Python agent (Go, JS, etc.) | FUSE Mount (Pattern 3) or Daemon via IPC |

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
