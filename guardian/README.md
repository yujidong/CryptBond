# Guardian

**Cryptographic Access Control for AI Agents**

Guardian binds cryptographic tokens to specific declared intents, ensuring AI agents can only perform operations within their authorized scope.

## Core Concept

**The Problem**: AI agents with broad system access may deviate from their declared task, performing unauthorized operations.

**Our Solution**: Guardian generates intent-bound cryptographic tokens that constrain agent behavior to exactly what was declared. Any operation outside the declared scope is blocked.

## Key Features

- **Intent-Bound Tokens**: HMAC-SHA256 signed credentials bound to specific resource + operation
- **Session Binding**: Tokens tied to a session, preventing cross-session theft
- **FUSE Enforcement**: Filesystem-level interception blocks unauthorized file operations
- **Enforcing Proxy**: HTTP proxy intercepts and blocks unauthorized agent tool calls
- **Audit Logging**: Complete audit trail of all authorization decisions
- **Zero External Dependencies**: Core crypto layer uses only Python standard library

## Installation

```bash
pip install -e .
```

## Quick Start

### Python API

```python
from guardian.sdk import CryptBondClient
from guardian.core import Intent

client = CryptBondClient()

intent = Intent(
    prompt="Organize download folder",
    resource="/home/user/Downloads",
    operation="read"
)

token = client.authorize(intent, ttl=300)

# Verify an operation
is_allowed = client.verify(token, "/home/user/Downloads/file.txt", "read")
```

### Command Line

```bash
# Run an agent with Guardian protection (dry-run)
guardian run "organize my downloads folder" --agent default --dry-run

# Run with explicit scope
guardian run "read config" --scope /etc/app --operation read --ttl 300
```

### With OpenClaw Integration

```bash
cd openclaw_guardian_integration

# Start the full stack
docker-compose up -d

# Guardian Agent API: http://localhost:8000
# Guardian Proxy:     http://localhost:8001
# Ollama:             http://localhost:11434
```

## Architecture

```
guardian/
├── core/               # Cryptographic core (zero dependencies)
│   ├── intent.py       # Intent definition
│   ├── crypto.py       # IntentBoundCrypto (HMAC-SHA256)
│   ├── token.py        # Token dataclass
│   └── exceptions.py   # Exception hierarchy
│
├── engine/fuse/        # FUSE filesystem enforcement
│   └── guardian_fs.py  # Intercepts file operations, blocks violations
│
├── cli/                # Command-line interface
│   ├── main.py         # Click CLI entry point
│   ├── intent_parser.py# Natural language intent extraction
│   ├── agent_manager.py# Agent process management
│   └── commands/       # CLI commands (run, approve, audit)
│
├── sdk/                # Python SDK
│   └── client.py       # CryptBondClient API
│
└── integrations/       # Third-party integrations
    └── openclaw/       # OpenClaw agent integration
```

## Token Flow

```
User declares intent → IntentParser extracts resource/operation
       → IntentBoundCrypto.sign() generates HMAC-SHA256 token
       → Agent receives token via env var or API
       → Every operation verified against token scope
       → Out-of-scope operations blocked (FUSE / Proxy)
```

## Security Guarantees

1. **Unforgeable**: Valid tokens require the master key
2. **Tamper-proof**: Any modification invalidates the HMAC signature
3. **Session-bound**: Tokens cannot be transferred between sessions
4. **Intent-bound**: Scope limited to declared resource + operation
5. **Time-limited**: Tokens expire after TTL

## Documentation

- [API Reference](docs/api.md)
- [Intent Parser](docs/INTENT_PARSER.md)
- [Architecture](docs/architecture.md)
- [Security Analysis](docs/security.md)
- [Why Guardian](docs/why_guardian.md)

## License

MIT License - see [LICENSE](LICENSE) for details.
