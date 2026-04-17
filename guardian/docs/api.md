# Guardian API Reference

## Core Module

### Intent

```python
from guardian.core import Intent

intent = Intent(
    prompt="Read configuration file",      # Required: User's original instruction
    resource="/etc/config/app.conf",      # Target resource path
    operation="read",                     # Operation type (read/write/delete)
    issuer="user",                         # Optional: Issuer identifier (default: "user")
    session_id="session-001"               # Optional: Session identifier
)
```

#### Methods

- `hash()` - Returns SHA256 hash of the intent
- `to_dict()` - Serialize to dictionary
- `from_dict(data)` - Deserialize from dictionary

### Token

```python
from guardian.core import Token

token = Token(
    resource="/etc/config/app.conf",
    operation="read",
    intent_hash="abc123...",
    signature="sig456...",
    nonce="nonce789",
    timestamp=1234567890.0,
    ttl=300
)
```

#### Properties

- `expiration` - Token expiration timestamp
- `remaining_ttl` - Remaining time-to-live in seconds

#### Methods

- `is_expired()` - Check if token has expired
- `to_dict()` - Serialize to dictionary
- `to_json()` - Serialize to JSON string
- `from_dict(data)` - Deserialize from dictionary
- `from_json(json_str)` - Deserialize from JSON string

### IntentBoundCrypto

```python
from guardian.core import IntentBoundCrypto

crypto = IntentBoundCrypto(
    master_key=b"your-32-byte-secret-key-here"
)
```

#### Methods

- `sign(intent, ttl=300)` - Generate authorization token
- `verify(token, resource, operation, intent=None)` - Verify operation authorization
- `verify_token_only(token, resource, operation)` - Verify token without nonce tracking
- `check_and_consume_nonce(nonce)` - Check and consume a nonce
- `get_nonce_count()` - Get number of tracked nonces

## SDK Module

### CryptBondClient

```python
from guardian.sdk import CryptBondClient

client = CryptBondClient()
# Or with explicit master key:
client = CryptBondClient(master_key=b"your-32-byte-key")
```

#### Methods

- `authorize(intent, ttl=300)` - Authorize an intent,- `verify(token, resource, operation, intent=None)` - Verify operation
- `revoke(token)` - Revoke a token
- `get_cached_tokens()` - Get all cached tokens
- `clear_cache()` - Clear token cache

## Exceptions

```python
from guardian.core.exceptions import (
    GuardianError,
    IntentValidationError
    TokenExpiredError
    TokenInvalidError
    AccessDeniedError
    CryptoError
    ReplayAttackError
    SignatureVerificationError
)
```

## Integration Module

### OpenClawGuard

```python
from guardian.integrations.openclaw import OpenClawGuard

guard = OpenClawGuard(
    workspace="/home/user/workspace",
    config={
        "openclaw_api": "http://localhost:5000",
        "session_timeout": 3600
    }
)
```

#### Methods

- `protect(intent)` - Start protection with given intent
- `verify(resource, operation)` - Verify operation authorization
- `stop()` - Stop protection
- `status()` - Get protection status
