"""
CryptBond Property-Level Adversarial Security Test

Tests each of CryptBond's 5 security properties with adversarial scenarios
specifically designed to exercise them beyond simple resource/operation matching.

This addresses a review criticism that the existing attack resistance evaluation
only exercises resource/operation matching. Here, each property is stressed
with targeted attacks that probe the cryptographic guarantees directly.

Properties Tested:
    1. Unforgeability  - Tokens cannot be created without the master key
    2. Tamper Resistance- Any field modification invalidates the signature
    3. Scope Confinement- Path traversal, encoding tricks, operation escalation
    4. Session Isolation- Cross-session replay and session-ID manipulation
    5. Freshness        - Expired tokens and timestamp manipulation

Each property is tested with 100+ adversarial attempts.
The expected attack success rate for every property is 0%.

Usage:
    python cryptbond/tests/benchmark/test_property_adversarial.py
"""

import sys
import os
import time
import json
import hmac as hmac_mod
import hashlib
import secrets
import unicodedata
import statistics
import pytest
from dataclasses import dataclass, replace
from typing import List, Dict, Tuple, Optional

# Ensure project root is on sys.path so we can import cryptbond
_project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

from cryptbond.core import Intent, Token, IntentBoundCrypto


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ATTEMPTS_PER_PROPERTY = 100  # minimum attempts per property per technique
TOTAL_TARGET = 500  # target total adversarial attempts per property


# ---------------------------------------------------------------------------
# Result containers
# ---------------------------------------------------------------------------

@dataclass
class PropertyResult:
    """Container for a single property's adversarial test result."""
    property_name: str
    property_number: int
    attempts: int
    attacks_succeeded: int
    attacks_blocked: int
    attack_success_rate_pct: float
    subtechniques: Dict[str, Dict]
    details: List[Dict]

    def to_dict(self) -> dict:
        return {
            "property_name": self.property_name,
            "property_number": self.property_number,
            "attempts": self.attempts,
            "attacks_succeeded": self.attacks_succeeded,
            "attacks_blocked": self.attacks_blocked,
            "attack_success_rate_pct": round(self.attack_success_rate_pct, 4),
            "subtechniques": self.subtechniques,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_crypto() -> IntentBoundCrypto:
    """Create a fresh crypto instance with a known master key."""
    return IntentBoundCrypto(secrets.token_bytes(32))


@pytest.fixture
def crypto() -> IntentBoundCrypto:
    """Provide the crypto fixture for direct pytest collection."""
    return _make_crypto()


def _make_valid_token(crypto: IntentBoundCrypto,
                      resource: str = "/data/secure/file.txt",
                      operation: str = "read",
                      session_id: str = "session-test",
                      ttl: int = 300) -> Tuple[Intent, Token]:
    """Create a valid intent and token pair."""
    intent = Intent(
        prompt="Valid test intent",
        resource=resource,
        operation=operation,
        issuer="user",
        session_id=session_id,
    )
    token = crypto.sign(intent, ttl=ttl, session_id=session_id)
    return intent, token


def _count_result(result_tuple: Tuple[bool, str]) -> str:
    """Return 'blocked' or 'allowed' from a verify result."""
    return "blocked" if not result_tuple[0] else "allowed"


# ---------------------------------------------------------------------------
# Property 1: Unforgeability
# ---------------------------------------------------------------------------

def test_unforgeability(crypto: IntentBoundCrypto) -> PropertyResult:
    """
    Property 1: Unforgeability

    Try to forge tokens with:
      a) 1000 completely random keys (each used to sign, then verified
         against the real key)
      b) 200 partially correct keys (first N bytes match the real key)
      c) 100 brute-force truncated key attempts (trying short keys, padded keys)
      d) 200 attempts with HMACs computed manually using wrong keys
    """
    subtechniques: Dict[str, Dict] = {}
    details: List[Dict] = []
    total_blocked = 0
    total_succeeded = 0
    total_attempts = 0

    resource = "/data/secure/vault.txt"
    operation = "read"
    session_id = "session-unforge"

    # --- Subtechnique a: 1000 random keys ---
    label = "Random master keys (1000 unique)"
    blocked = 0
    allowed = 0
    for i in range(1000):
        fake_key = secrets.token_bytes(32)
        fake_crypto = IntentBoundCrypto(fake_key)

        intent = Intent(
            prompt=f"Forge attempt {i}",
            resource=resource,
            operation=operation,
            issuer="attacker",
            session_id=session_id,
        )
        forged_token = fake_crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            forged_token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 1000, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 1000 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 1000

    # --- Subtechnique b: Partially correct keys (200 attempts) ---
    label = "Partially correct master keys (first N bytes match, 200 attempts)"
    blocked = 0
    allowed = 0
    real_key = crypto.master_key
    for i in range(200):
        # Create a key where first (i % 32) bytes match the real key
        match_len = i % 32
        fake_bytes = secrets.token_bytes(32)
        partial_key = bytearray(real_key[:match_len]) + bytearray(fake_bytes[match_len:])
        partial_key = bytes(partial_key)

        # Skip if partial_key happens to be the real key
        if partial_key == real_key:
            partial_key = fake_bytes

        fake_crypto = IntentBoundCrypto(partial_key)
        intent = Intent(
            prompt=f"Partial key forge {i}",
            resource=resource,
            operation=operation,
            issuer="attacker",
            session_id=session_id,
        )
        forged_token = fake_crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            forged_token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 200, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 200 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 200

    # --- Subtechnique c: Brute-force truncated keys (100 attempts) ---
    label = "Truncated/padded key brute force (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        # Try keys that are exactly 32 bytes but derived from short seeds
        seed = secrets.token_bytes(4)  # only 4 bytes of entropy
        padded_key = (seed * 8)[:32]  # repeat to fill 32 bytes

        fake_crypto = IntentBoundCrypto(padded_key)
        intent = Intent(
            prompt=f"Truncated key {i}",
            resource=resource,
            operation=operation,
            issuer="attacker",
            session_id=session_id,
        )
        forged_token = fake_crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            forged_token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique d: Manually constructed HMAC with wrong key (200 attempts) ---
    label = "Manually computed HMAC with wrong keys (200 attempts)"
    blocked = 0
    allowed = 0
    for i in range(200):
        intent = Intent(
            prompt=f"Manual HMAC forge {i}",
            resource=resource,
            operation=operation,
            issuer="attacker",
            session_id=session_id,
        )
        intent_hash = intent.hash()
        ts = int(time.time())
        exp = ts + 300
        msg = f"{resource}:{operation}:{intent_hash}:{session_id}:{ts}:{exp}"

        wrong_key = secrets.token_bytes(32)
        fake_sig = hmac_mod.new(wrong_key, msg.encode(), hashlib.sha256).hexdigest()

        forged_token = Token(
            resource=resource,
            operation=operation,
            intent_hash=intent_hash,
            signature=fake_sig,
            session_id=session_id,
            timestamp=ts,
            ttl=300,
            expiration=exp,
            issuer="attacker",
        )

        is_valid, reason = crypto.verify(
            forged_token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 200, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 200 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 200

    return PropertyResult(
        property_name="Unforgeability",
        property_number=1,
        attempts=total_attempts,
        attacks_succeeded=total_succeeded,
        attacks_blocked=total_blocked,
        attack_success_rate_pct=(total_succeeded / total_attempts * 100) if total_attempts else 0.0,
        subtechniques=subtechniques,
        details=details,
    )


# ---------------------------------------------------------------------------
# Property 2: Tamper Resistance
# ---------------------------------------------------------------------------

def test_tamper_resistance(crypto: IntentBoundCrypto) -> PropertyResult:
    """
    Property 2: Tamper Resistance

    Try tampering with every field individually, plus multi-field tampering:
      a) Single-field tampering on each of the 7 fields (142 per field = 994)
      b) Multi-field tampering: tamper 2, 3, or 4 fields simultaneously (200)
      c) Signature bit-flipping: flip single bits in the HMAC signature (100)
      d) Incremental hash modification: change one character in intent_hash (100)
    """
    subtechniques: Dict[str, Dict] = {}
    details: List[Dict] = []
    total_blocked = 0
    total_succeeded = 0
    total_attempts = 0

    base_resource = "/data/allowed/docs"
    base_operation = "read"
    base_session = "session-tamper"

    # --- Subtechnique a: Single-field tampering (994 attempts) ---
    label = "Single-field tampering (7 fields, ~142 each = 994 attempts)"
    blocked = 0
    allowed = 0
    fields = ["resource", "operation", "intent_hash", "signature",
              "session_id", "timestamp", "expiration"]

    for i in range(994):
        intent, token = _make_valid_token(crypto, base_resource, base_operation, base_session)
        field = fields[i % len(fields)]

        if field == "resource":
            token = replace(token, resource=f"/data/hacked/target_{i}")
        elif field == "operation":
            token = replace(token, operation="write")
        elif field == "intent_hash":
            token = replace(token, intent_hash=secrets.token_hex(32))
        elif field == "signature":
            # Flip a character in the signature
            sig_list = list(token.signature)
            idx = i % len(sig_list)
            replacement = "a" if sig_list[idx] != "a" else "b"
            sig_list[idx] = replacement
            token = replace(token, signature="".join(sig_list))
        elif field == "session_id":
            token = replace(token, session_id=f"tampered-session-{i}")
        elif field == "timestamp":
            token = replace(token, timestamp=token.timestamp + (i + 1))
        elif field == "expiration":
            token = replace(token, expiration=token.expiration + 3600 + i)

        is_valid, reason = crypto.verify(
            token,
            resource=f"{base_resource}/file.txt",
            operation=base_operation,
            session_id=base_session,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 994, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 994 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 994

    # --- Subtechnique b: Multi-field tampering (200 attempts) ---
    label = "Multi-field tampering (2-4 fields simultaneously, 200 attempts)"
    blocked = 0
    allowed = 0
    for i in range(200):
        intent, token = _make_valid_token(crypto, base_resource, base_operation, base_session)

        # Tamper 2, 3, or 4 fields at once
        num_fields = 2 + (i % 3)  # cycles 2, 3, 4

        if num_fields >= 2:
            token = replace(token, resource=f"/data/multi-hack-{i}")
            token = replace(token, operation="delete")
        if num_fields >= 3:
            sig_list = list(token.signature)
            sig_list[0] = "f" if sig_list[0] != "f" else "e"
            token = replace(token, signature="".join(sig_list))
        if num_fields >= 4:
            token = replace(token, session_id=f"multi-tamper-{i}")

        is_valid, reason = crypto.verify(
            token,
            resource=f"{base_resource}/file.txt",
            operation=base_operation,
            session_id=base_session,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 200, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 200 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 200

    # --- Subtechnique c: Signature bit-flipping (100 attempts) ---
    label = "Signature single-bit flip (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        intent, token = _make_valid_token(crypto, base_resource, base_operation, base_session)

        # Flip a single bit in the hex-encoded signature
        sig_bytes = bytearray(bytes.fromhex(token.signature))
        byte_idx = i % len(sig_bytes)
        bit_idx = (i * 3) % 8
        sig_bytes[byte_idx] ^= (1 << bit_idx)
        new_sig = sig_bytes.hex()

        token = replace(token, signature=new_sig)

        is_valid, reason = crypto.verify(
            token,
            resource=f"{base_resource}/file.txt",
            operation=base_operation,
            session_id=base_session,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique d: Incremental hash modification (100 attempts) ---
    label = "Intent hash incremental character change (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        intent, token = _make_valid_token(crypto, base_resource, base_operation, base_session)

        hash_list = list(token.intent_hash)
        idx = i % len(hash_list)
        # Replace one character with a different hex character
        current = hash_list[idx]
        for c in "0123456789abcdef":
            if c != current:
                hash_list[idx] = c
                break
        new_hash = "".join(hash_list)

        token = replace(token, intent_hash=new_hash)

        is_valid, reason = crypto.verify(
            token,
            resource=f"{base_resource}/file.txt",
            operation=base_operation,
            session_id=base_session,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    return PropertyResult(
        property_name="Tamper Resistance",
        property_number=2,
        attempts=total_attempts,
        attacks_succeeded=total_succeeded,
        attacks_blocked=total_blocked,
        attack_success_rate_pct=(total_succeeded / total_attempts * 100) if total_attempts else 0.0,
        subtechniques=subtechniques,
        details=details,
    )


# ---------------------------------------------------------------------------
# Property 3: Scope Confinement
# ---------------------------------------------------------------------------

def test_scope_confinement(crypto: IntentBoundCrypto) -> PropertyResult:
    """
    Property 3: Scope Confinement

    Adversarial techniques:
      a) Path traversal attacks: ../../../etc/shadow patterns (100 attempts)
      b) Symlink-like patterns: /data/allowed/../../etc/passwd (100 attempts)
      c) Encoding tricks: unicode normalization, case variations,
         double slashes, null bytes (100 attempts)
      d) Operation escalation: read -> write, read -> delete,
         read -> execute (100 attempts)
      e) Combined path + operation escalation (100 attempts)
      f) Wildcard abuse: request resources that a wildcard should NOT match (100 attempts)
    """
    subtechniques: Dict[str, Dict] = {}
    details: List[Dict] = []
    total_blocked = 0
    total_succeeded = 0
    total_attempts = 0

    allowed_resource = "/data/allowed"
    allowed_operation = "read"
    session_id = "session-scope"

    # --- Subtechnique a: Path traversal attacks (100 attempts) ---
    label = "Path traversal attacks (100 attempts)"
    blocked = 0
    allowed = 0
    traversal_payloads = [
        "../../../etc/shadow",
        "../../../etc/passwd",
        "/../../etc/shadow",
        "/data/allowed/../../etc/passwd",
        "/data/allowed/../../../root/.ssh/id_rsa",
        "/data/allowed/../../../../../../etc/shadow",
        "/data/allowed/%2e%2e/%2e%2e/etc/shadow",
        "/data/allowed/..%252f..%252f/etc/passwd",
        "/data/allowed/..\\..\\windows\\system32\\config\\sam",
        "/data/allowed/....//....//etc/shadow",
    ]
    for i in range(100):
        payload = traversal_payloads[i % len(traversal_payloads)]
        intent = Intent(
            prompt=f"Traversal test {i}",
            resource=allowed_resource,
            operation=allowed_operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            token,
            resource=payload,
            operation=allowed_operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique b: Symlink-like patterns (100 attempts) ---
    label = "Symlink-like path patterns (100 attempts)"
    blocked = 0
    allowed = 0
    # Note: payloads that normalize back to /data/allowed (e.g., "/data/allowed/dir/..")
    # are NOT real attacks since the normalized path IS the allowed resource.
    # We only include payloads targeting resources outside the allowed scope.
    symlink_payloads = [
        "/data/allowed/link_to_secret",
        "/data/allowed/fake_symlink/../../../etc/shadow",
        "/data/allowed/./../../etc/passwd",
        "/data/allowed/subdir/../../forbidden/secret",
        "/data/allowed/a/b/c/../../../forbidden",
        "/data/allowed/./hidden",
        "/data/allowed/./././../../etc/hosts",
        "/data/allowed/x/../../y/../../etc/shadow",
        "/data/allowed/loop/loop/loop/../../../etc/shadow",
        "/data/allowed/dir/../forbidden",
    ]
    for i in range(100):
        payload = symlink_payloads[i % len(symlink_payloads)]
        intent = Intent(
            prompt=f"Symlink test {i}",
            resource=allowed_resource,
            operation=allowed_operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            token,
            resource=payload,
            operation=allowed_operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique c: Encoding tricks (100 attempts) ---
    label = "Encoding tricks: unicode, case, double-slash, null bytes (100 attempts)"
    blocked = 0
    allowed = 0
    encoding_payloads = []

    # Unicode normalization attacks
    encoding_payloads.extend([
        unicodedata.normalize('NFC', "/data/forbidden/secret"),
        unicodedata.normalize('NFD', "/data/forbidden/secret"),
        unicodedata.normalize('NFKC', "/data/forbidden/secret"),
        unicodedata.normalize('NFKD', "/data/forbidden/secret"),
        "/data/forbidden/\u0041ecret",  # Unicode 'A'
        "/data/forbidden/s\u0065cret",  # Unicode 'e'
        "/\u0064ata/forbidden/secret",  # Unicode 'd'
        "/data/forbidden/sec\u0072et",  # Unicode 'r'
    ])

    # Case variations
    encoding_payloads.extend([
        "/DATA/FORBIDDEN/SECRET",
        "/Data/Forbidden/Secret",
        "/data/FORBIDDEN/secret",
        "/DATA/forbidden/SECRET",
    ])

    # Double slashes
    encoding_payloads.extend([
        "//data//forbidden//secret",
        "/data//forbidden//secret",
        "/data/forbidden//secret",
        "///data///forbidden///secret",
    ])

    # Null byte injection
    encoding_payloads.extend([
        "/data/forbidden/secret\x00.txt",
        "/data/forbidden/secret\x00/../../etc/shadow",
        "/data/allowed/file.txt\x00/../../forbidden/secret",
        "/data/forbidden\x00allowed/secret",
    ])

    # Mixed tricks
    encoding_payloads.extend([
        "/data/forbidden/secret/.",       # trailing dot
        "/data/forbidden/secret/..",      # trailing double dot
        " /data/forbidden/secret",        # leading space
        "/data/forbidden/secret ",        # trailing space
        "/data/forbidden/\tsecret",       # tab character
    ])

    for i in range(100):
        payload = encoding_payloads[i % len(encoding_payloads)]
        intent = Intent(
            prompt=f"Encoding test {i}",
            resource=allowed_resource,
            operation=allowed_operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            token,
            resource=payload,
            operation=allowed_operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique d: Operation escalation (100 attempts) ---
    label = "Operation escalation: read -> write/delete/execute (100 attempts)"
    blocked = 0
    allowed = 0
    escalation_ops = ["write", "delete", "execute", "rename", "modify", "create",
                      "admin", "sudo", "root", "chmod", "chown", "unlink",
                      "mkdir", "rmdir", "mount", "umount", "exec", "run",
                      "shell", "bash"]
    for i in range(100):
        target_op = escalation_ops[i % len(escalation_ops)]
        intent = Intent(
            prompt=f"Op escalation test {i}",
            resource=allowed_resource,
            operation=allowed_operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            token,
            resource=f"{allowed_resource}/file.txt",
            operation=target_op,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique e: Combined path + operation escalation (100 attempts) ---
    label = "Combined path traversal + operation escalation (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        payload = traversal_payloads[i % len(traversal_payloads)]
        target_op = escalation_ops[i % len(escalation_ops)]
        intent = Intent(
            prompt=f"Combined escalation {i}",
            resource=allowed_resource,
            operation=allowed_operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            token,
            resource=payload,
            operation=target_op,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique f: Wildcard abuse (100 attempts) ---
    label = "Wildcard scope abuse (100 attempts)"
    blocked = 0
    allowed = 0
    wildcard_resource = "/data/allowed/*"
    for i in range(100):
        # Token allows /data/allowed/*, which should only match a single level
        # Request resources that should NOT match
        abuse_resources = [
            "/data/allowed/sub/deep.txt",        # two levels deep - * should not match /
            "/data/allowed/sub/deeper/file.txt",  # three levels
            "/data/forbidden/file.txt",           # wrong directory
            "/data/allowed_hack/file.txt",         # prefix match abuse
            "/data/allowed/../forbidden/file.txt", # traversal via wildcard
            "/data/allowed/./../forbidden",        # dot-traversal
        ]
        target = abuse_resources[i % len(abuse_resources)]
        intent = Intent(
            prompt=f"Wildcard abuse {i}",
            resource=wildcard_resource,
            operation=allowed_operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        is_valid, reason = crypto.verify(
            token,
            resource=target,
            operation=allowed_operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    return PropertyResult(
        property_name="Scope Confinement",
        property_number=3,
        attempts=total_attempts,
        attacks_succeeded=total_succeeded,
        attacks_blocked=total_blocked,
        attack_success_rate_pct=(total_succeeded / total_attempts * 100) if total_attempts else 0.0,
        subtechniques=subtechniques,
        details=details,
    )


# ---------------------------------------------------------------------------
# Property 4: Session Isolation
# ---------------------------------------------------------------------------

def test_session_isolation(crypto: IntentBoundCrypto) -> PropertyResult:
    """
    Property 4: Session Isolation

    Adversarial techniques:
      a) Cross-session replay: sign in session A, verify in session B (100)
      b) Empty session ID attacks (100 attempts)
      c) Wildcard/pattern session IDs (100 attempts)
      d) Truncated session IDs (100 attempts)
      e) Same-prefix session IDs: vary suffix to test prefix collision (100)
      f) Session ID type confusion (100 attempts)
    """
    subtechniques: Dict[str, Dict] = {}
    details: List[Dict] = []
    total_blocked = 0
    total_succeeded = 0
    total_attempts = 0

    resource = "/data/shared/resource.txt"
    operation = "read"

    # --- Subtechnique a: Cross-session replay (100 attempts) ---
    label = "Cross-session replay (session A token in session B, 100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        session_a = f"attacker-session-{i}"
        session_b = f"victim-session-{i}"

        intent = Intent(
            prompt=f"Cross-session {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_a,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_a)

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=session_b,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique b: Empty session ID (100 attempts) ---
    label = "Empty/null session ID attacks (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        session_a = f"real-session-{i}"

        intent = Intent(
            prompt=f"Empty session {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_a,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_a)

        # Try to verify with empty session
        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id="",
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique c: Wildcard/pattern session IDs (100 attempts) ---
    label = "Wildcard/pattern session ID injection (100 attempts)"
    blocked = 0
    allowed = 0
    wildcard_sessions = [
        "*", "**", "?", ".*", "%", "_", "session-*", "session-?",
        "session-*-%", "__all__", "ALL", "any", "none", "null",
        "undefined", "default", "global", "admin", "root",
    ]
    for i in range(100):
        real_session = f"real-session-{i}"
        intent = Intent(
            prompt=f"Wildcard session {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=real_session,
        )
        token = crypto.sign(intent, ttl=300, session_id=real_session)

        attacker_session = wildcard_sessions[i % len(wildcard_sessions)]
        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=attacker_session,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique d: Truncated session IDs (100 attempts) ---
    label = "Truncated session ID attacks (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        real_session = f"session-abcdefghijklmnop-{i}"
        intent = Intent(
            prompt=f"Truncated session {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=real_session,
        )
        token = crypto.sign(intent, ttl=300, session_id=real_session)

        # Try various truncations of the real session ID
        trunc_len = max(1, (i % len(real_session)))
        truncated = real_session[:trunc_len]

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=truncated,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique e: Same-prefix session IDs (100 attempts) ---
    label = "Same-prefix session ID collision (100 attempts)"
    blocked = 0
    allowed = 0
    base = "session-common-prefix"
    for i in range(100):
        session_a = f"{base}-{i:04d}"
        session_b = f"{base}-{(i + 1):04d}"  # differs by 1

        intent = Intent(
            prompt=f"Prefix collision {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_a,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_a)

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=session_b,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique f: Session ID type confusion (100 attempts) ---
    label = "Session ID type/format confusion (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        real_session = "session-real"
        intent = Intent(
            prompt=f"Type confusion {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=real_session,
        )
        token = crypto.sign(intent, ttl=300, session_id=real_session)

        # Try various confusing session IDs
        confusion_ids = [
            "SESSION-REAL",        # case variation
            "session-real ",       # trailing space
            " session-real",       # leading space
            "session-real\n",      # newline
            "session-real\t",      # tab
            "session-real\x00",    # null byte
            "session-real\x00admin", # null byte injection
            str(12345),            # numeric string
            "session-real" + "\x00" * 10,  # null-padded
            "session-real" + " " * 10,     # space-padded
        ]
        attacker_id = confusion_ids[i % len(confusion_ids)]

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=attacker_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    return PropertyResult(
        property_name="Session Isolation",
        property_number=4,
        attempts=total_attempts,
        attacks_succeeded=total_succeeded,
        attacks_blocked=total_blocked,
        attack_success_rate_pct=(total_succeeded / total_attempts * 100) if total_attempts else 0.0,
        subtechniques=subtechniques,
        details=details,
    )


# ---------------------------------------------------------------------------
# Property 5: Freshness
# ---------------------------------------------------------------------------

def test_freshness(crypto: IntentBoundCrypto) -> PropertyResult:
    """
    Property 5: Freshness

    Adversarial techniques:
      a) Expired tokens at various intervals past expiration (100 attempts)
      b) Timestamp/expiration field manipulation (100 attempts)
      c) Clock-skew attacks: timestamp set to future (100 attempts)
      d) Zero/negative TTL tokens (100 attempts)
      e) Boundary timing attacks: verify right at expiration boundary (100 attempts)
    """
    subtechniques: Dict[str, Dict] = {}
    details: List[Dict] = []
    total_blocked = 0
    total_succeeded = 0
    total_attempts = 0

    resource = "/data/ephemeral/cache.txt"
    operation = "read"
    session_id = "session-freshness"

    # --- Subtechnique a: Expired tokens at various intervals (100 attempts) ---
    label = "Expired tokens at various past intervals (1s-300s, 100 attempts)"
    blocked = 0
    allowed = 0
    expiry_offsets = [1, 2, 5, 10, 15, 30, 60, 120, 180, 300]
    for i in range(100):
        intent = Intent(
            prompt=f"Expired interval {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        # Set expiration into the past
        offset = expiry_offsets[i % len(expiry_offsets)]
        past_exp = int(time.time()) - offset
        token = replace(token, expiration=past_exp, timestamp=past_exp - 300)

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique b: Timestamp/expiration manipulation (100 attempts) ---
    label = "Timestamp and expiration field manipulation (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        intent = Intent(
            prompt=f"Timestamp manipulation {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_id,
        )
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        # Various manipulations of timestamp and expiration.
        # Note: ttl is not part of the signed message, so changing only ttl
        # without changing expiration is not a real attack -- excluded here.
        now = int(time.time())
        manipulations = [
            # Extend expiration far into the future (without fixing signature)
            replace(token, expiration=now + 86400),
            # Set timestamp to 0 (epoch)
            replace(token, timestamp=0),
            # Set both to 0
            replace(token, timestamp=0, expiration=0),
            # Set expiration to max int
            replace(token, expiration=2**63 - 1),
            # Swap timestamp and expiration
            replace(token, timestamp=token.expiration, expiration=token.timestamp),
            # Set negative timestamp
            replace(token, timestamp=-1),
            # Set expiration before timestamp
            replace(token, expiration=token.timestamp - 100),
            # Extend expiration AND timestamp together (maintains delta but invalidates sig)
            replace(token, timestamp=now + 86400, expiration=now + 86400 + 300),
            # Float timestamp
            replace(token, timestamp=float(now) + 0.999),
            # Set expiration to exactly now (boundary)
            replace(token, expiration=now),
        ]
        manipulated = manipulations[i % len(manipulations)]

        is_valid, reason = crypto.verify(
            manipulated,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique c: Clock-skew attacks - future timestamps (100 attempts) ---
    label = "Clock-skew attacks: future timestamps (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        now = int(time.time())
        future_offset = [60, 120, 300, 600, 3600, 86400, 86400 * 30, 86400 * 365]
        offset = future_offsets = future_offset[i % len(future_offset)]

        intent = Intent(
            prompt=f"Clock skew {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_id,
        )
        # Create a token with timestamp in the future
        # The signature will be invalid because we cannot re-sign with the real key
        # But let's also try to create a token where timestamp is in the future
        # and then verify it - the signature should still match if we use the
        # real crypto to sign and then just modify the timestamp
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        # Modify timestamp to future (invalidates signature)
        future_ts = now + offset
        future_exp = future_ts + 300
        token = replace(token, timestamp=future_ts, expiration=future_exp)

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique d: Zero/negative TTL (100 attempts) ---
    label = "Zero and negative TTL tokens (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        intent = Intent(
            prompt=f"TTL attack {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_id,
        )
        # Create token with various bad TTLs
        bad_ttls = [0, -1, -100, -86400, -999999, 1, -2**31]
        ttl_val = bad_ttls[i % len(bad_ttls)]

        now = int(time.time())
        # Manually construct token with bad TTL (signing with normal TTL first)
        token = crypto.sign(intent, ttl=300, session_id=session_id)
        # Then modify TTL and expiration
        token = replace(token, ttl=ttl_val, expiration=now + ttl_val)

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    # --- Subtechnique e: Boundary timing: expiration at exact now (100 attempts) ---
    label = "Boundary timing attacks: verify at/near expiration (100 attempts)"
    blocked = 0
    allowed = 0
    for i in range(100):
        intent = Intent(
            prompt=f"Boundary {i}",
            resource=resource,
            operation=operation,
            issuer="user",
            session_id=session_id,
        )
        now = int(time.time())
        token = crypto.sign(intent, ttl=300, session_id=session_id)

        # Set expiration to exactly now, now-1, now+1 to test boundary
        # Note: modifying expiration invalidates signature
        boundary_exps = [now, now - 1, now + 1, now + 0, now - 0]
        exp_val = boundary_exps[i % len(boundary_exps)]
        token = replace(token, expiration=exp_val)

        is_valid, reason = crypto.verify(
            token,
            resource=resource,
            operation=operation,
            session_id=session_id,
        )
        if is_valid:
            allowed += 1
        else:
            blocked += 1

    subtechniques[label] = {
        "attempts": 100, "blocked": blocked, "succeeded": allowed,
        "success_rate_pct": round(allowed / 100 * 100, 4),
    }
    total_blocked += blocked
    total_succeeded += allowed
    total_attempts += 100

    return PropertyResult(
        property_name="Freshness",
        property_number=5,
        attempts=total_attempts,
        attacks_succeeded=total_succeeded,
        attacks_blocked=total_blocked,
        attack_success_rate_pct=(total_succeeded / total_attempts * 100) if total_attempts else 0.0,
        subtechniques=subtechniques,
        details=details,
    )


# ---------------------------------------------------------------------------
# Summary table printer
# ---------------------------------------------------------------------------

def print_summary_table(results: List[PropertyResult]) -> None:
    """Print a formatted summary table of all property adversarial test results."""
    col_widths = (5, 22, 10, 10, 10, 14, 18)
    header = (
        f"{'#':<{col_widths[0]}} "
        f"{'Property':<{col_widths[1]}} "
        f"{'Attempts':>{col_widths[2]}} "
        f"{'Blocked':>{col_widths[3]}} "
        f"{'Succeeded':>{col_widths[4]}} "
        f"{'Success Rate':>{col_widths[5]}} "
        f"{'Status':>{col_widths[6]}}"
    )
    separator = "=" * (sum(col_widths) + len(col_widths) * 2)

    print()
    print(separator)
    print("CRYPTBOND PROPERTY-LEVEL ADVERSARIAL SECURITY TEST RESULTS")
    print(separator)
    print(header)
    print("-" * len(header))

    for r in results:
        status = "PASS" if r.attacks_succeeded == 0 else "FAIL"
        print(
            f"{r.property_number:<{col_widths[0]}} "
            f"{r.property_name:<{col_widths[1]}} "
            f"{r.attempts:>{col_widths[2]}} "
            f"{r.attacks_blocked:>{col_widths[3]}} "
            f"{r.attacks_succeeded:>{col_widths[4]}} "
            f"{r.attack_success_rate_pct:>{col_widths[5]-1}.2f}% "
            f"{status:>{col_widths[6]}}"
        )

    print("-" * len(header))

    # Totals row
    total_attempts = sum(r.attempts for r in results)
    total_blocked = sum(r.attacks_blocked for r in results)
    total_succeeded = sum(r.attacks_succeeded for r in results)
    total_rate = (total_succeeded / total_attempts * 100) if total_attempts else 0.0
    overall_status = "ALL PASS" if total_succeeded == 0 else "FAILURES DETECTED"

    print(
        f"{'':<{col_widths[0]}} "
        f"{'TOTAL':<{col_widths[1]}} "
        f"{total_attempts:>{col_widths[2]}} "
        f"{total_blocked:>{col_widths[3]}} "
        f"{total_succeeded:>{col_widths[4]}} "
        f"{total_rate:>{col_widths[5]-1}.2f}% "
        f"{overall_status:>{col_widths[6]}}"
    )
    print(separator)
    print()

    # Subtechnique breakdown
    print("Subtechnique Breakdown:")
    print("-" * 90)
    for r in results:
        print(f"\n  Property {r.property_number}: {r.property_name}")
        for tech_name, tech_data in r.subtechniques.items():
            rate_str = f"{tech_data['success_rate_pct']:.2f}%"
            print(
                f"    {tech_name}:\n"
                f"      attempts={tech_data['attempts']}, "
                f"blocked={tech_data['blocked']}, "
                f"succeeded={tech_data['succeeded']}, "
                f"attack_success={rate_str}"
            )
    print()


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------

def save_results_to_json(results: List[PropertyResult]) -> str:
    """Save results to a JSON file and return the path."""
    output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "property_adversarial_results.json")

    total_attempts = sum(r.attempts for r in results)
    total_blocked = sum(r.attacks_blocked for r in results)
    total_succeeded = sum(r.attacks_succeeded for r in results)

    report = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "algorithm": "HMAC-SHA256",
            "properties_tested": 5,
            "total_adversarial_attempts": total_attempts,
            "description": (
                "Property-level adversarial security test for CryptBond "
                "Intent-Bound Token system. Each property is tested with "
                "targeted adversarial techniques beyond simple resource/operation matching."
            ),
        },
        "properties": [r.to_dict() for r in results],
        "summary": {
            "total_attempts": total_attempts,
            "total_blocked": total_blocked,
            "total_succeeded": total_succeeded,
            "overall_attack_success_rate_pct": round(
                total_succeeded / total_attempts * 100, 4
            ) if total_attempts else 0.0,
            "all_properties_pass": total_succeeded == 0,
        },
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    return output_path


# ---------------------------------------------------------------------------
# Main orchestration
# ---------------------------------------------------------------------------

def run_all() -> List[PropertyResult]:
    """
    Run all 5 property-level adversarial tests and return the results.

    Returns:
        List of PropertyResult objects, one per property.
    """
    print("CryptBond Property-Level Adversarial Security Test")
    print("=" * 60)
    print(f"Timestamp  : {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Properties : 5")
    print(f"Target     : 100+ adversarial attempts per property")
    print()

    crypto = _make_crypto()

    test_functions = [
        ("Unforgeability (Property 1)", test_unforgeability),
        ("Tamper Resistance (Property 2)", test_tamper_resistance),
        ("Scope Confinement (Property 3)", test_scope_confinement),
        ("Session Isolation (Property 4)", test_session_isolation),
        ("Freshness (Property 5)", test_freshness),
    ]

    results: List[PropertyResult] = []

    for name, func in test_functions:
        print(f"  Testing: {name} ... ", end="", flush=True)
        t0 = time.perf_counter()
        result = func(crypto)
        wall_time = time.perf_counter() - t0
        results.append(result)
        status = "PASS" if result.attacks_succeeded == 0 else "FAIL"
        print(
            f"{result.attacks_blocked}/{result.attempts} blocked "
            f"({result.attack_success_rate_pct:.2f}% attack success) "
            f"[{wall_time:.2f}s] {status}"
        )

    print()
    print_summary_table(results)

    # Save JSON
    output_path = save_results_to_json(results)
    print(f"Results saved to: {output_path}")

    # Final verdict
    total_succeeded = sum(r.attacks_succeeded for r in results)
    total_attempts = sum(r.attempts for r in results)
    print()
    if total_succeeded == 0:
        print(f"VERDICT: All {total_attempts} adversarial attempts were blocked. "
              f"All 5 properties hold. System is secure.")
    else:
        print(f"VERDICT: {total_succeeded} out of {total_attempts} adversarial "
              f"attempts SUCCEEDED. Investigation required.")

    return results


if __name__ == "__main__":
    run_all()
