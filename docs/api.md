# CryptBond API Reference

## Proxy Module (OpenClaw Integration)

### cryptbond.proxy

The HTTP proxy that sits between OpenClaw and the LLM API to enforce access control. This is the recommended integration method.

The proxy forces non-streaming mode when forwarding to the upstream LLM, even if OpenClaw sends `stream=true`. This ensures complete tool_call filtering. Tokens auto-renew when they expire.

```bash
# Start the proxy
cryptbond proxy --config policy.json --upstream http://localhost:11434/v1 --port 8001
```

#### CryptBondProxy

```python
from cryptbond.proxy.server import CryptBondProxy, run_proxy

# Start via function
run_proxy(
    upstream_url="http://localhost:11434/v1",
    resource="/home/user/Downloads/**",
    operations=["read", "write", "delete"],
    ttl=300,
    host="127.0.0.1",
    port=8001,
)
```

#### Proxy Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/v1/chat/completions` | POST | Forward to upstream LLM (non-streaming), filter tool_calls, return JSON |
| `/health` | GET | Proxy health check and status |
| `/audit` | GET | View blocked operations |
| `/v1/*` | Any | Catch-all: forward to upstream |

#### Internal Methods

- `check_tool_call(tool_call)` — Check if a tool call is authorized. Auto-renews tokens if expired.
- `filter_response(response_data)` — Filter tool_calls from a complete LLM response.
- `_renew_tokens()` — Renew all tokens by establishing a new session.

#### Helper Functions

```python
from cryptbond.proxy.helpers import (
    extract_tool_calls,     # Parse tool_calls from SSE or JSON
    parse_file_operation,   # Detect file path + operation from tool name
    create_denial_sse,      # Generate [CRYPTBOND BLOCKED] SSE event
    create_blocked_response, # Modify OpenAI response to remove blocked calls
)
```

## OpenClaw Integration

### OpenClawGuard

The primary integration point for protecting custom Python agents that work with OpenClaw.

```python
from cryptbond.integrations.openclaw import OpenClawGuard
from cryptbond.core import Intent

guard = OpenClawGuard(
    workspace="/home/user",            # Required: workspace directory
    master_key=b"your-32-byte-key",    # Optional: direct key (testing only)
    audit_log="/path/to/audit.jsonl",  # Optional: audit log file
)

# Protect with an intent
intent = Intent(
    prompt="Read project files",
    resource="/home/user/project/**",
    operation="read",
)
token = guard.protect(intent, ttl=300)

# Verify operations
guard.verify("/home/user/project/file.txt", "read")    # True
guard.verify("/etc/shadow", "read")                      # False
guard.block_unauthorized("/etc/shadow", "read")          # raises AccessDeniedError

# Stop protection
guard.stop()

# Check status
status = guard.status()
# {"workspace": "/home/user", "protected": True, "token_valid": True, "remaining_ttl": 250}
```

#### Key Management

OpenClawGuard supports three modes, checked in order:

1. **Daemon mode** (recommended): Set `CRYPTBOND_DAEMON_SOCKET` or `CRYPTBOND_DAEMON_PORT` environment variable. Master key stays in the daemon process.
2. **Environment variable**: Set `CRYPTBOND_MASTER_KEY` (hex-encoded, 32+ bytes).
3. **Direct key**: Pass `master_key` parameter (testing only — key is in process memory).

#### Methods

- `protect(intent, ttl=300)` - Sign an intent and activate protection. Returns a Token.
- `verify(resource, operation)` - Check if an operation is authorized. Returns bool.
- `block_unauthorized(resource, operation)` - Raise AccessDeniedError if unauthorized.
- `stop()` - Stop protection and revoke tokens.
- `status()` - Get current protection status as a dict.

## Enforcement Module

### cryptbond.enforce

Reads `CRYPTBOND_TOKEN` from the environment (set by `cryptbond protect`) and provides verified file operations. This is the agent-side component that makes CLI enforcement work.

```python
import cryptbond.enforce

# Check if enforcement is active
cryptbond.enforce.is_active()  # True if CRYPTBOND_TOKEN is set and valid

# Verify operations
allowed, reason = cryptbond.enforce.check("/data/file.txt", "read")

# Block unauthorized operations (raises AccessDeniedError)
cryptbond.enforce.block_unauthorized("/data/file.txt", "write")

# Get token info
cryptbond.enforce.get_scope()       # "/home/user/Downloads/**"
cryptbond.enforce.get_operations()  # "read"
cryptbond.enforce.get_token()       # Token object or None
```

When `CRYPTBOND_TOKEN` is not set, all operations pass through — safe for development.

## Core Module

### Intent

```python
from cryptbond.core import Intent

intent = Intent(
    prompt="Read configuration file",   # Required: User's original instruction
    resource="/etc/config/app.conf",    # Target resource path (supports * and ** wildcards)
    operation="read",                   # Operation type: read | write | delete
    issuer="user",                      # Optional: Issuer identifier (default: "user")
    session_id="session-001"            # Optional: Session identifier
)
```

#### Methods

- `hash()` - Returns SHA-256 hash of the intent
- `to_dict()` - Serialize to dictionary
- `from_dict(data)` - Deserialize from dictionary

### Token

```python
from cryptbond.core import Token

# Tokens are created by IntentBoundCrypto.sign(), not manually.
# For deserialization:
token = Token.from_dict(data)
token = Token.from_json(json_string)
```

#### Properties

- `expiration` - Token expiration timestamp
- `remaining_ttl` - Remaining time-to-live in seconds

#### Methods

- `is_expired()` - Check if token has expired
- `to_dict()` - Serialize to dictionary
- `to_json()` - Serialize to JSON string
- `from_dict(data)` - Deserialize from dictionary (class method)
- `from_json(json_str)` - Deserialize from JSON string (class method)

### IntentBoundCrypto

```python
import secrets
from cryptbond.core import IntentBoundCrypto

crypto = IntentBoundCrypto(master_key=secrets.token_bytes(32))
```

#### Methods

- `establish_session()` - Create a cryptographically bound session context
- `sign(intent, session_id, ttl=300)` - Generate session-bound authorization token
- `verify(token, resource, operation, session_id, intent=None)` - Verify operation authorization
- `verify_token_only(token, resource, operation, session_id)` - Verify token signature without scope checks

## Interceptor

Wraps file operations with CryptBond verification and audit logging.

```python
import secrets
from cryptbond.core import Intent, IntentBoundCrypto
from cryptbond.cli.interceptor import Interceptor

master_key = secrets.token_bytes(32)
crypto = IntentBoundCrypto(master_key)
session = crypto.establish_session()

intent = Intent(
    prompt="Read project files",
    resource="/home/user/project/**",
    operation="read",
)
token = crypto.sign(intent, session_id=session.session_id, ttl=300)

interceptor = Interceptor(crypto, token, agent_name="my-agent")

# Check operations
allowed, reason = interceptor.check("/home/user/project/file.txt", "read")

# Block unauthorized (raises AccessDeniedError)
interceptor.block_unauthorized("/etc/shadow", "read")

# Get audit log
entries = interceptor.get_audit_log(limit=50)

# Get metrics
metrics = interceptor.get_metrics()
# {"total_checks": 10, "allowed": 7, "denied": 3, ...}
```

## SDK Module

### CryptBondClient

```python
from cryptbond.sdk import CryptBondClient

# With explicit master key
client = CryptBondClient(master_key=b"your-32-byte-key")

# From environment variable (CRYPTBOND_MASTER_KEY, hex-encoded)
client = CryptBondClient()

# Daemon mode (no master key in agent process)
client = CryptBondClient.from_daemon(host="127.0.0.1", port=19876)
```

#### Methods

- `authorize(intent, ttl=300)` - Authorize an intent, return a Token
- `verify(token, resource, operation, intent=None)` - Verify operation authorization
- `revoke(token)` - Revoke a token (removes from cache; token remains valid until TTL expires)
- `get_cached_tokens()` - Get all cached tokens
- `clear_cache()` - Clear token cache

## FUSE Module

### CryptBondFS

FUSE filesystem that enforces CryptBond policy at the OS level. See Method 1 in the README.

```python
from cryptbond.engine.fuse import CryptBondFS, mount_cryptbond_fs

# Create and mount
mount_cryptbond_fs(
    mount_point="/mnt/safe",
    real_root="/home/user/Downloads",
    master_key=secrets.token_bytes(32),
    intent=intent,
    foreground=True,
)
```

## Daemon Module

### CryptBondDaemon (Server)

```python
import secrets
from cryptbond.daemon.server import CryptBondDaemon

daemon = CryptBondDaemon(
    master_key=secrets.token_bytes(32),
    host="127.0.0.1",
    port=19876,
)
daemon.serve()  # Blocks, runs in foreground
```

### CryptBondDaemonClient (Client)

```python
from cryptbond.daemon.client import CryptBondDaemonClient

client = CryptBondDaemonClient(
    host="127.0.0.1",
    port=19876,
    shared_secret="..."  # HMAC shared secret from daemon
)
```

#### Methods

- `health()` - Check daemon health
- `authorize(intent)` - Sign an intent via the daemon, returns Token
- `verify(token, resource, operation)` - Verify a token via the daemon

## Policy Configuration

Policy files are JSON configs that define allowed operations without writing code:

```json
{
    "description": "Agent can read files in Downloads folder",
    "resource": "/home/user/Downloads/**",
    "operations": ["read"],
    "ttl": 300
}
```

Fields:
- `description` (string) — Human-readable description
- `resource` (string) — Resource path with optional `*` and `**` wildcards
- `operations` (array of strings) — Allowed operations: read, write, delete, list, move, create
- `ttl` (integer) — Token time-to-live in seconds

## Exceptions

```python
from cryptbond.core.exceptions import (
    CryptBondError,            # Base exception
    IntentValidationError,     # Invalid intent parameters
    TokenExpiredError,         # Token has expired
    TokenInvalidError,         # Token signature verification failed
    AccessDeniedError,         # Operation not authorized
    CryptoError,               # Cryptographic operation error
    SignatureVerificationError, # HMAC signature mismatch
    ReplayAttackError,         # Replay attack detected
)
```
