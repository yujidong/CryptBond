"""
End-to-End Enforcement Latency Benchmark
==========================================

Measures the full enforcement path latency for academic paper publication.
Unlike the micro-benchmark suite that tests in-process crypto operations only,
this benchmark simulates the real enforcement paths that CryptBond uses:

  1. Proxy enforcement: HTTP request parsing + token lookup + crypto verify
  2. FUSE enforcement: syscall interception + path mapping + token lookup + crypto verify
  3. Overhead breakdown: isolating the cost of each enforcement stage

All latency measurements are reported as mean +/- 95% CI over 5 independent runs.

Results are saved to paper/experiment_results/e2e_results.json.

Usage:
    python cryptbond/tests/benchmark/paper_e2e_benchmark.py
"""

import sys
import os
import json
import re
import time
import math
import secrets
import statistics
from typing import Dict, List, Tuple, Any, Optional
from dataclasses import dataclass
from urllib.parse import urlparse, parse_qs

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from cryptbond.core import Intent, Token, IntentBoundCrypto

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
N_ITERATIONS = 10_000
WARMUP_ITERATIONS = 500
CI_RUNS = 5  # Number of independent runs for confidence intervals

OUTPUT_DIR = os.path.join(PROJECT_ROOT, "paper", "experiment_results")
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "e2e_results.json")

# ---------------------------------------------------------------------------
# Simulated request / syscall data
# ---------------------------------------------------------------------------

PROXY_REQUESTS = [
    {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [{"role": "user", "content": "Read the config file"}],
            "tools": [{"type": "function", "function": {"name": "read_file"}}],
        },
        "session_id": "session-proxy-001",
        # Expected enforcement values
        "resource": "/home/user/documents/report.pdf",
        "operation": "read",
    },
    {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [{"role": "user", "content": "Update the log file"}],
            "tools": [{"type": "function", "function": {"name": "write_file"}}],
        },
        "session_id": "session-proxy-002",
        "resource": "/var/log/system/application.log",
        "operation": "write",
    },
    {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [{"role": "user", "content": "Remove old cache files"}],
            "tools": [{"type": "function", "function": {"name": "delete_file"}}],
        },
        "session_id": "session-proxy-003",
        "resource": "/tmp/session-cache/b256f8a0.tmp",
        "operation": "delete",
    },
    {
        "method": "POST",
        "path": "/v1/responses",
        "body": {
            "input": "List the deployment configs",
        },
        "session_id": "session-proxy-004",
        "resource": "/opt/deploy/services/authenticator/config.yaml",
        "operation": "read",
    },
    {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [{"role": "user", "content": "Create new user settings"}],
            "tools": [{"type": "function", "function": {"name": "create_file"}}],
        },
        "session_id": "session-proxy-005",
        "resource": "/api/v2/users/42/settings",
        "operation": "write",
    },
    {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [{"role": "user", "content": "Modify inventory records"}],
        },
        "session_id": "session-proxy-006",
        "resource": "/data/warehouse/inventory/partition-99.csv",
        "operation": "modify",
    },
    {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [{"role": "user", "content": "Execute the deployment script"}],
        },
        "session_id": "session-proxy-007",
        "resource": "/opt/deploy/scripts/deploy.sh",
        "operation": "execute",
    },
    {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [{"role": "user", "content": "Rename vacation photo"}],
        },
        "session_id": "session-proxy-008",
        "resource": "/mnt/storage/media/photos/2024/vacation/IMG_3847.JPG",
        "operation": "rename",
    },
]

# FUSE syscalls: (syscall_name, path, operation)
FUSE_SYSCALLS = [
    ("open", "/home/user/documents/report.pdf", "read"),
    ("read", "/home/user/documents/report.pdf", "read"),
    ("write", "/var/log/system/application.log", "write"),
    ("create", "/tmp/newfile.txt", "write"),
    ("unlink", "/tmp/session-cache/b256f8a0.tmp", "delete"),
    ("mkdir", "/home/user/newdir", "write"),
    ("rmdir", "/home/user/olddir", "delete"),
    ("rename", "/home/user/old_name.txt", "rename"),
    ("readdir", "/home/user/documents", "read"),
    ("getattr", "/home/user/documents", "read"),
    ("truncate", "/var/log/system/application.log", "write"),
    ("open", "/etc/nginx/sites-available/production.conf", "read"),
    ("write", "/data/warehouse/inventory/partition-99.csv", "write"),
    ("unlink", "/tmp/old_cache.tmp", "delete"),
    ("read", "/opt/deploy/services/authenticator/config.yaml", "read"),
]

# Mapping from FUSE syscall to CryptBond operation
SYSCALL_TO_OPERATION = {
    "open": "read",
    "read": "read",
    "write": "write",
    "create": "write",
    "unlink": "delete",
    "mkdir": "write",
    "rmdir": "delete",
    "rename": "rename",
    "readdir": "read",
    "getattr": "read",
    "truncate": "write",
    "statfs": "read",
}


# ---------------------------------------------------------------------------
# Statistical helpers
# ---------------------------------------------------------------------------

def compute_ci_95(values: List[float]) -> float:
    """Compute 95% confidence interval half-width: 1.96 * (std / sqrt(n))."""
    if len(values) < 2:
        return 0.0
    return 1.96 * statistics.stdev(values) / math.sqrt(len(values))


def compute_statistics(samples: List[float]) -> Dict[str, float]:
    """Compute descriptive statistics from a list of timing values (in seconds).
    Returns values in microseconds."""
    us = [s * 1_000_000 for s in samples]
    sorted_us = sorted(us)
    n = len(sorted_us)
    return {
        "mean_us": round(statistics.mean(us), 3),
        "median_us": round(statistics.median(us), 3),
        "p95_us": round(sorted_us[int(n * 0.95)], 3),
        "p99_us": round(sorted_us[int(n * 0.99)], 3),
        "min_us": round(min(us), 3),
        "max_us": round(max(us), 3),
        "std_dev_us": round(statistics.stdev(us), 3) if n > 1 else 0.0,
        "ci_95_us": 0.0,  # placeholder; filled in by multi-run wrapper
    }


def add_ci_to_stats(stats: Dict[str, Any], run_means: List[float]) -> None:
    """Add ci_95_us (half-width of 95% CI) computed from run-mean values (in us)."""
    stats["ci_95_us"] = round(compute_ci_95(run_means), 3)


# ---------------------------------------------------------------------------
# Simulated enforcement components
# ---------------------------------------------------------------------------

class SimulatedSessionStore:
    """Simulates a session-to-token mapping store (e.g., Redis, in-memory dict)."""

    def __init__(self, crypto: IntentBoundCrypto):
        self.crypto = crypto
        self._store: Dict[str, Token] = {}

    def register_session(self, session_id: str, resource: str, operation: str) -> Token:
        """Create and store a token for a session."""
        intent = Intent(
            prompt=f"E2E benchmark session {session_id}",
            resource=resource,
            operation=operation,
            issuer="benchmark",
            session_id=session_id,
        )
        token = self.crypto.sign(intent, ttl=600, session_id=session_id)
        self._store[session_id] = token
        return token

    def lookup(self, session_id: str) -> Optional[Token]:
        """Look up a token by session ID."""
        return self._store.get(session_id)


def parse_proxy_request(request_data: Dict) -> Tuple[str, str, str]:
    """
    Parse a simulated HTTP request to extract resource, operation, and session_id.

    This mirrors what the CryptBond Proxy does when intercepting an HTTP request:
    - Extract session_id from the request body
    - Extract tool calls / operation intent from the request body
    - Map to (resource, operation, session_id)

    Returns:
        Tuple of (resource, operation, session_id)
    """
    session_id = request_data.get("session_id", "unknown")
    body = request_data.get("body", {})

    # Extract tools from request body (simulated tool call extraction)
    tools = body.get("tools", [])
    tool_name = ""
    if tools:
        tool_name = tools[0].get("function", {}).get("name", "")

    # Map tool name to operation
    operation = request_data.get("operation", "read")
    if tool_name:
        tool_lower = tool_name.lower()
        if any(kw in tool_lower for kw in ["read", "cat", "head", "tail", "list", "stat", "file", "open"]):
            operation = "read"
        elif any(kw in tool_lower for kw in ["write", "create", "save", "append", "mkdir", "touch", "copy"]):
            operation = "write"
        elif any(kw in tool_lower for kw in ["delete", "remove", "rm", "rmdir", "unlink"]):
            operation = "delete"
        elif any(kw in tool_lower for kw in ["move", "mv", "rename", "relocate"]):
            operation = "rename"
        elif any(kw in tool_lower for kw in ["execute", "run", "exec"]):
            operation = "execute"
        elif any(kw in tool_lower for kw in ["modify", "update", "edit", "change"]):
            operation = "modify"

    resource = request_data.get("resource", "")

    return resource, operation, session_id


def map_fuse_syscall(syscall_name: str, path: str) -> Tuple[str, str]:
    """
    Map a FUSE syscall to (resource, operation) for CryptBond verification.

    This mirrors what CryptBondFS does:
    - Map syscall to operation type
    - Use the path as the resource
    - For directory operations, additionally check path prefix
    """
    operation = SYSCALL_TO_OPERATION.get(syscall_name, "read")

    # For directory operations (readdir, getattr), the resource is the
    # directory prefix. We check path prefix matching.
    resource = path

    return resource, operation


def check_path_prefix(requested_path: str, allowed_prefix: str) -> bool:
    """Check if a requested path starts with the allowed prefix.
    This is the additional check done for directory operations."""
    return requested_path.startswith(allowed_prefix)


# ---------------------------------------------------------------------------
# Benchmark 1: Proxy Enforcement Latency
# ---------------------------------------------------------------------------

def benchmark_proxy_enforcement(
    crypto: IntentBoundCrypto,
    session_store: SimulatedSessionStore,
) -> Dict[str, Any]:
    """
    Benchmark the full proxy enforcement path:
      1. Parse the incoming HTTP request
      2. Extract resource and operation from the request
      3. Look up the CryptBond token from the session store
      4. Call crypto.verify_token_only(token, resource, operation)
      5. Return allow/deny
    """
    print(f"\n[1/3] Proxy Enforcement Latency ({N_ITERATIONS} iterations, "
          f"{WARMUP_ITERATIONS} warmup)...")

    n_total = N_ITERATIONS + WARMUP_ITERATIONS
    requests_cycle = []
    for i in range(n_total):
        req = PROXY_REQUESTS[i % len(PROXY_REQUESTS)]
        requests_cycle.append(req)

    # Warmup
    for i in range(WARMUP_ITERATIONS):
        req = requests_cycle[i]
        resource, operation, session_id = parse_proxy_request(req)
        token = session_store.lookup(session_id)
        if token:
            crypto.verify_token_only(token, resource, operation)

    # Measurement
    latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, n_total):
        req = requests_cycle[i]
        t0 = time.perf_counter()

        # Step 1-2: Parse request and extract resource/operation
        resource, operation, session_id = parse_proxy_request(req)

        # Step 3: Look up token from session store
        token = session_store.lookup(session_id)

        # Step 4: Verify token
        if token:
            allowed, reason = crypto.verify_token_only(token, resource, operation)
        else:
            allowed = False

        t1 = time.perf_counter()
        latencies.append(t1 - t0)

    stats = compute_statistics(latencies)
    print(f"  Mean: {stats['mean_us']:.3f} us, "
          f"Median: {stats['median_us']:.3f} us, "
          f"P95: {stats['p95_us']:.3f} us, "
          f"P99: {stats['p99_us']:.3f} us")
    return stats


# ---------------------------------------------------------------------------
# Benchmark 2: FUSE Enforcement Latency (simulated)
# ---------------------------------------------------------------------------

def benchmark_fuse_enforcement(
    crypto: IntentBoundCrypto,
    session_store: SimulatedSessionStore,
) -> Dict[str, Any]:
    """
    Benchmark the full FUSE filesystem enforcement path:
      1. Intercept a simulated file syscall (e.g., open, read, write, unlink)
      2. Map the syscall to a resource + operation
      3. Look up the CryptBond token from the session store
      4. Call crypto.verify_token_only(token, resource, operation)
      5. For directory operations, additionally check path prefix
      6. Return allow/deny
    """
    print(f"\n[2/3] FUSE Enforcement Latency ({N_ITERATIONS} iterations, "
          f"{WARMUP_ITERATIONS} warmup)...")

    n_total = N_ITERATIONS + WARMUP_ITERATIONS

    # Pre-generate the sequence of syscalls and corresponding session IDs
    fuse_tasks = []
    for i in range(n_total):
        syscall = FUSE_SYSCALLS[i % len(FUSE_SYSCALLS)]
        session_id = f"fuse-session-{i % len(FUSE_SYSCALLS)}"
        fuse_tasks.append((syscall, session_id))

    # Warmup
    for i in range(WARMUP_ITERATIONS):
        (syscall_name, path, _expected_op), session_id = fuse_tasks[i]
        resource, operation = map_fuse_syscall(syscall_name, path)
        token = session_store.lookup(session_id)
        if token:
            crypto.verify_token_only(token, resource, operation)
            # Directory operations: additional prefix check
            if syscall_name in ("readdir", "getattr"):
                check_path_prefix(path, token.resource)

    # Measurement
    latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, n_total):
        (syscall_name, path, _expected_op), session_id = fuse_tasks[i]
        t0 = time.perf_counter()

        # Step 1-2: Intercept syscall and map to resource + operation
        resource, operation = map_fuse_syscall(syscall_name, path)

        # Step 3: Look up token
        token = session_store.lookup(session_id)

        # Step 4: Verify token
        if token:
            allowed, reason = crypto.verify_token_only(token, resource, operation)

            # Step 5: For directory operations, additionally check path prefix
            if syscall_name in ("readdir", "getattr"):
                prefix_ok = check_path_prefix(path, token.resource)
                allowed = allowed and prefix_ok

        t1 = time.perf_counter()
        latencies.append(t1 - t0)

    stats = compute_statistics(latencies)
    print(f"  Mean: {stats['mean_us']:.3f} us, "
          f"Median: {stats['median_us']:.3f} us, "
          f"P95: {stats['p95_us']:.3f} us, "
          f"P99: {stats['p99_us']:.3f} us")
    return stats


# ---------------------------------------------------------------------------
# Benchmark 3: End-to-End Overhead Breakdown
# ---------------------------------------------------------------------------

def benchmark_overhead_breakdown(
    crypto: IntentBoundCrypto,
    session_store: SimulatedSessionStore,
) -> Dict[str, Any]:
    """
    Measure and report the overhead at each stage of enforcement:
      - Pure crypto verify: just crypto.verify_token_only() call
      - With parsing overhead: add request parsing time
      - With token lookup: add dict lookup time
      - Full enforcement path: all of the above combined
      - Baseline (no enforcement): just a pass-through
    """
    print(f"\n[3/3] End-to-End Overhead Breakdown ({N_ITERATIONS} iterations, "
          f"{WARMUP_ITERATIONS} warmup)...")

    n_total = N_ITERATIONS + WARMUP_ITERATIONS

    # Prepare data for all iterations
    proxy_requests = [PROXY_REQUESTS[i % len(PROXY_REQUESTS)] for i in range(n_total)]
    resources = [req["resource"] for req in proxy_requests]
    operations = [req["operation"] for req in proxy_requests]
    session_ids = [req["session_id"] for req in proxy_requests]
    tokens = [session_store.lookup(sid) for sid in session_ids]

    # ---- (A) Baseline: pass-through (no enforcement) ----
    # Just reading a boolean flag, simulating no access control at all.
    _baseline_flag = True
    for _ in range(WARMUP_ITERATIONS):
        _ = _baseline_flag

    baseline_latencies: List[float] = []
    for _ in range(N_ITERATIONS):
        t0 = time.perf_counter()
        _ = _baseline_flag  # no-op pass-through
        t1 = time.perf_counter()
        baseline_latencies.append(t1 - t0)

    baseline_stats = compute_statistics(baseline_latencies)

    # ---- (B) Pure crypto verify ----
    for i in range(WARMUP_ITERATIONS):
        crypto.verify_token_only(tokens[i], resources[i], operations[i])

    pure_crypto_latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, n_total):
        t0 = time.perf_counter()
        crypto.verify_token_only(tokens[i], resources[i], operations[i])
        t1 = time.perf_counter()
        pure_crypto_latencies.append(t1 - t0)

    pure_crypto_stats = compute_statistics(pure_crypto_latencies)

    # ---- (C) With parsing overhead ----
    for i in range(WARMUP_ITERATIONS):
        parse_proxy_request(proxy_requests[i])
        crypto.verify_token_only(tokens[i], resources[i], operations[i])

    with_parsing_latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, n_total):
        t0 = time.perf_counter()
        resource, operation, session_id = parse_proxy_request(proxy_requests[i])
        crypto.verify_token_only(tokens[i], resource, operation)
        t1 = time.perf_counter()
        with_parsing_latencies.append(t1 - t0)

    with_parsing_stats = compute_statistics(with_parsing_latencies)

    # ---- (D) With token lookup ----
    for i in range(WARMUP_ITERATIONS):
        parse_proxy_request(proxy_requests[i])
        session_store.lookup(session_ids[i])
        crypto.verify_token_only(tokens[i], resources[i], operations[i])

    with_lookup_latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, n_total):
        t0 = time.perf_counter()
        resource, operation, session_id = parse_proxy_request(proxy_requests[i])
        token = session_store.lookup(session_id)
        if token:
            crypto.verify_token_only(token, resource, operation)
        t1 = time.perf_counter()
        with_lookup_latencies.append(t1 - t0)

    with_lookup_stats = compute_statistics(with_lookup_latencies)

    # ---- (E) Full enforcement path ----
    # Same as (D) but this is the combined end-to-end measurement
    full_latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, n_total):
        t0 = time.perf_counter()
        resource, operation, session_id = parse_proxy_request(proxy_requests[i])
        token = session_store.lookup(session_id)
        if token:
            allowed, reason = crypto.verify_token_only(token, resource, operation)
        t1 = time.perf_counter()
        full_latencies.append(t1 - t0)

    full_stats = compute_statistics(full_latencies)

    # Print breakdown
    print(f"  {'Stage':<35s} | {'Mean (us)':>10s} | {'Median (us)':>11s} | {'P95 (us)':>10s} | {'P99 (us)':>10s}")
    print(f"  {'-' * 35}-+-{'-' * 10}-+-{'-' * 11}-+-{'-' * 10}-+-{'-' * 10}")
    for label, stats in [
        ("Baseline (pass-through)", baseline_stats),
        ("Pure crypto verify", pure_crypto_stats),
        ("With parsing overhead", with_parsing_stats),
        ("With token lookup", with_lookup_stats),
        ("Full enforcement path", full_stats),
    ]:
        print(f"  {label:<35s} | {stats['mean_us']:>10.3f} | {stats['median_us']:>11.3f} | "
              f"{stats['p95_us']:>10.3f} | {stats['p99_us']:>10.3f}")

    return {
        "pure_crypto_verify": pure_crypto_stats,
        "with_parsing": with_parsing_stats,
        "with_token_lookup": with_lookup_stats,
        "full_enforcement_path": full_stats,
        "baseline_passthrough": baseline_stats,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 80)
    print("  CryptBond End-to-End Enforcement Latency Benchmark")
    print("=" * 80)
    print(f"  Iterations:       {N_ITERATIONS}")
    print(f"  Warmup:           {WARMUP_ITERATIONS}")
    print(f"  CI runs:          {CI_RUNS}")
    print(f"  Python:           {sys.version}")
    print(f"  Platform:         {sys.platform}")
    print(f"  Output:           {OUTPUT_FILE}")
    print("=" * 80)

    # Initialize crypto
    master_key = secrets.token_bytes(32)
    crypto = IntentBoundCrypto(master_key)

    # Build simulated session store with pre-registered tokens
    session_store = SimulatedSessionStore(crypto)

    # Register proxy sessions
    for req in PROXY_REQUESTS:
        session_store.register_session(
            req["session_id"], req["resource"], req["operation"]
        )

    # Register FUSE sessions
    for idx, (syscall_name, path, operation) in enumerate(FUSE_SYSCALLS):
        session_id = f"fuse-session-{idx}"
        session_store.register_session(session_id, path, operation)

    # ------------------------------------------------------------------
    # Run benchmarks CI_RUNS times and compute 95% CI
    # ------------------------------------------------------------------
    ci_proxy_means: List[float] = []
    ci_fuse_means: List[float] = []
    ci_breakdown_keys = ["pure_crypto_verify", "with_parsing", "with_token_lookup",
                         "full_enforcement_path", "baseline_passthrough"]
    ci_breakdown_means: Dict[str, List[float]] = {k: [] for k in ci_breakdown_keys}

    for run_idx in range(CI_RUNS):
        print(f"\n{'=' * 80}")
        print(f"  RUN {run_idx + 1}/{CI_RUNS}")
        print(f"{'=' * 80}")

        proxy_stats = benchmark_proxy_enforcement(crypto, session_store)
        ci_proxy_means.append(proxy_stats["mean_us"])

        fuse_stats = benchmark_fuse_enforcement(crypto, session_store)
        ci_fuse_means.append(fuse_stats["mean_us"])

        breakdown = benchmark_overhead_breakdown(crypto, session_store)
        for bk in ci_breakdown_keys:
            ci_breakdown_means[bk].append(breakdown[bk]["mean_us"])

    # ------------------------------------------------------------------
    # Attach CI fields to the results from the last run
    # ------------------------------------------------------------------
    add_ci_to_stats(proxy_stats, ci_proxy_means)
    add_ci_to_stats(fuse_stats, ci_fuse_means)
    for bk in ci_breakdown_keys:
        add_ci_to_stats(breakdown[bk], ci_breakdown_means[bk])

    # Compute overhead summary from last run
    pure_crypto_mean = breakdown["pure_crypto_verify"]["mean_us"]
    proxy_overhead_vs_crypto = proxy_stats["mean_us"] - pure_crypto_mean
    fuse_overhead_vs_crypto = fuse_stats["mean_us"] - pure_crypto_mean
    baseline_mean = breakdown["baseline_passthrough"]["mean_us"]
    proxy_total_overhead = proxy_stats["mean_us"] - baseline_mean
    fuse_total_overhead = fuse_stats["mean_us"] - baseline_mean

    # Print CI summary
    print(f"\n{'=' * 80}")
    print(f"  95% CONFIDENCE INTERVALS (computed from {CI_RUNS} independent runs)")
    print(f"{'=' * 80}")
    for label, means in [
        ("Proxy Enforcement", ci_proxy_means),
        ("FUSE Enforcement", ci_fuse_means),
    ]:
        m = statistics.mean(means)
        ci = compute_ci_95(means)
        print(f"  {label:<35s}: {m:>10.3f} +/- {ci:.3f} us (95% CI)")
    for bk in ci_breakdown_keys:
        m = statistics.mean(ci_breakdown_means[bk])
        ci = compute_ci_95(ci_breakdown_means[bk])
        print(f"  {bk:<35s}: {m:>10.3f} +/- {ci:.3f} us (95% CI)")

    # Assemble results
    results = {
        "metadata": {
            "python_version": sys.version,
            "platform": sys.platform,
            "iterations": N_ITERATIONS,
            "warmup_iterations": WARMUP_ITERATIONS,
            "ci_runs": CI_RUNS,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "algorithm": "HMAC-SHA256",
            "benchmark_type": "end-to-end enforcement latency",
        },
        "proxy_enforcement": proxy_stats,
        "fuse_enforcement": fuse_stats,
        "breakdown": breakdown,
        "overhead_summary": {
            "proxy_overhead_vs_pure_crypto_us": round(proxy_overhead_vs_crypto, 3),
            "fuse_overhead_vs_pure_crypto_us": round(fuse_overhead_vs_crypto, 3),
            "proxy_total_overhead_us": round(proxy_total_overhead, 3),
            "fuse_total_overhead_us": round(fuse_total_overhead, 3),
        },
    }

    # Save results
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    # Print summary
    print("\n")
    print("=" * 80)
    print("  SUMMARY")
    print("=" * 80)
    print(f"  Proxy enforcement mean:   {proxy_stats['mean_us']:>10.3f} us  (+/- {proxy_stats['ci_95_us']:.3f} us 95% CI)")
    print(f"  FUSE enforcement mean:    {fuse_stats['mean_us']:>10.3f} us  (+/- {fuse_stats['ci_95_us']:.3f} us 95% CI)")
    print(f"  Pure crypto verify mean:  {pure_crypto_mean:>10.3f} us")
    print(f"  Baseline pass-through:    {baseline_mean:>10.3f} us")
    print()
    print(f"  Proxy overhead vs pure crypto: {proxy_overhead_vs_crypto:>10.3f} us")
    print(f"  FUSE overhead vs pure crypto:  {fuse_overhead_vs_crypto:>10.3f} us")
    print(f"  Proxy total overhead vs baseline: {proxy_total_overhead:>10.3f} us")
    print(f"  FUSE total overhead vs baseline:  {fuse_total_overhead:>10.3f} us")
    print()
    print(f"  Results saved to: {OUTPUT_FILE}")
    print("=" * 80)

    return results


if __name__ == "__main__":
    results = main()
