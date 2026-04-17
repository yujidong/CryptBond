# CryptBond API Reference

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

## SDK Module

### CryptBondClient

```python
from cryptbond.sdk import CryptBondClient

# Auto-generate master key
client = CryptBondClient()

# With explicit master key
client = CryptBondClient(master_key=b"your-32-byte-key")
```

#### Methods

- `authorize(intent, ttl=300)` - Authorize an intent, return a Token
- `verify(token, resource, operation, intent=None)` - Verify operation authorization
- `revoke(token)` - Revoke a token
- `get_cached_tokens()` - Get all cached tokens
- `clear_cache()` - Clear token cache

## Exceptions

```python
from cryptbond.core.exceptions import (
    CryptBondError,            # Base exception
    IntentValidationError,     # Invalid intent parameters
    TokenExpiredError,         # Token has expired
    TokenInvalidError,         # Token signature/signature verification failed
    AccessDeniedError,         # Operation not authorized
    CryptoError,               # Cryptographic operation error
    SignatureVerificationError, # HMAC signature mismatch
    ReplayAttackError,         # Replay attack detected
)
```
