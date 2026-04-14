#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Guardian Proxy Enforcement Latency Benchmark

Measures the REAL end-to-end proxy enforcement latency including:
  - HTTP request serialization
  - Localhost TCP round-trip (client -> server -> client)
  - Flask request parsing and routing
  - Token deserialization
  - crypto.verify() (HMAC signature check, expiration, scope)
  - HTTP response serialization

This provides a fair comparison with FUSE enforcement latency (1,322 us),
which was measured through a real kernel FUSE mount.

The previous measurement of ~3.6 us only measured the Python crypto.verify()
function call in-process, missing the entire HTTP stack overhead.

Architecture:
  - Starts a Flask server in a background thread
  - The server implements a /verify endpoint that performs token verification
    using the canonical guardian.core.crypto.IntentBoundCrypto module
  - The client sends real HTTP requests via urllib.request
  - Measures wall-clock time from request send to response receipt

Usage:
  python proxy_latency_benchmark.py
"""

import os
import sys
import json
import time
import socket
import threading
import statistics
import urllib.request
import urllib.error
from http.server import HTTPServer

# ---------------------------------------------------------------------------
# Path setup: import guardian.core from the project root
# ---------------------------------------------------------------------------
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
# Add project root so that 'guardian.core' resolves to guardian/core/__init__.py
sys.path.insert(0, _PROJECT_ROOT)

from flask import Flask, request as flask_request, jsonify

# guardian.core imports
from guardian.core import Intent, IntentBoundCrypto, Token

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
# Pick a random available port to avoid conflicts
def _find_free_port():
    """Find and return a free TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return s.getsockname()[1]


BENCHMARK_PORT = _find_free_port()
BENCHMARK_HOST = '127.0.0.1'
BASE_URL = f'http://{BENCHMARK_HOST}:{BENCHMARK_PORT}'

WARMUP_ITERATIONS = 100
MEASUREMENT_ITERATIONS = 1000

# Master key for crypto
MASTER_KEY = b'benchmark-master-key-32-bytes-long!'

# ---------------------------------------------------------------------------
# Flask app: Guardian proxy enforcement endpoint
# ---------------------------------------------------------------------------
app = Flask(__name__)

# Suppress Flask logging during benchmark
import logging
log = logging.getLogger('werkzeug')
log.setLevel(logging.WARNING)

_crypto = IntentBoundCrypto(MASTER_KEY)

# In-memory token store (simulates the proxy's session authorization cache)
_token_store = {}


@app.route('/verify', methods=['POST'])
def verify_endpoint():
    """
    Token verification endpoint -- mirrors the real enforcement path.

    This endpoint performs the exact same verification steps as the real
    Guardian proxy enforcement:

      1. Parse JSON request body
      2. Deserialize Token from dict
      3. Call crypto.verify(token, resource, operation, session_id)
      4. Serialize result to JSON response

    The crypto.verify() internally performs:
      - Expiration check
      - Session match
      - Intent hash verification (if intent provided)
      - HMAC-SHA256 signature verification
      - Operation scope check
      - Resource scope check
    """
    try:
        data = flask_request.get_json()

        token_dict = data.get('token')
        resource = data.get('resource', '')
        operation = data.get('operation', '')
        session_id = data.get('session_id', '')

        if not token_dict:
            return jsonify({'valid': False, 'message': 'Missing token'}), 400

        # Deserialize token
        token_obj = Token.from_dict(token_dict)

        # Core enforcement: verify the token
        allowed, reason = _crypto.verify(
            token_obj,
            resource=resource,
            operation=operation,
            session_id=session_id
        )

        return jsonify({
            'valid': allowed,
            'message': reason
        }), 200

    except Exception as e:
        return jsonify({
            'valid': False,
            'message': str(e)
        }), 500


@app.route('/health', methods=['GET'])
def health():
    """Health check for warmup."""
    return jsonify({'status': 'healthy'}), 200


# ---------------------------------------------------------------------------
# Server lifecycle
# ---------------------------------------------------------------------------
_server_thread = None


def start_server():
    """Start the Flask server in a background thread."""
    global _server_thread

    def run():
        app.run(
            host=BENCHMARK_HOST,
            port=BENCHMARK_PORT,
            debug=False,
            threaded=False,  # Single-threaded for consistent measurements
            use_reloader=False
        )

    _server_thread = threading.Thread(target=run, daemon=True)
    _server_thread.start()

    # Wait for server to be ready
    for attempt in range(50):
        try:
            conn = urllib.request.urlopen(f'{BASE_URL}/health', timeout=1)
            if conn.getcode() == 200:
                break
        except (urllib.error.URLError, ConnectionRefusedError, OSError):
            time.sleep(0.05)
    else:
        raise RuntimeError("Server failed to start within timeout")

    # Extra settle time
    time.sleep(0.2)


def stop_server():
    """Stop the Flask server."""
    # Flask development server doesn't have a clean shutdown from another
    # thread, but since it's daemon=True, it will die when the main thread exits.
    pass


# ---------------------------------------------------------------------------
# Token generation helpers
# ---------------------------------------------------------------------------
def generate_token(resource, operation, session_id):
    """Generate a valid Guardian intent-bound token."""
    intent = Intent(
        prompt=f"Benchmark test: {operation} on {resource}",
        resource=resource,
        operation=operation,
        issuer="benchmark",
        session_id=session_id
    )
    token = _crypto.sign(intent, ttl=300, session_id=session_id)
    return token


# ---------------------------------------------------------------------------
# HTTP request helper using urllib (no external dependencies)
# ---------------------------------------------------------------------------
def send_verify_request(token_dict, resource, operation, session_id):
    """
    Send a verification request and return (is_valid, latency_us).

    Uses urllib.request (standard library) to ensure we measure the real
    HTTP stack overhead including:
      - JSON serialization
      - HTTP request construction
      - TCP send/receive on localhost
      - Flask request parsing
      - Token verification
      - HTTP response construction
      - JSON deserialization of response
    """
    payload = json.dumps({
        'token': token_dict,
        'resource': resource,
        'operation': operation,
        'session_id': session_id
    }).encode('utf-8')

    req = urllib.request.Request(
        f'{BASE_URL}/verify',
        data=payload,
        headers={'Content-Type': 'application/json'},
        method='POST'
    )

    t_start = time.perf_counter_ns()
    try:
        resp = urllib.request.urlopen(req, timeout=5)
        body = resp.read()
        t_end = time.perf_counter_ns()
        result = json.loads(body)
        return result.get('valid', False), (t_end - t_start) / 1000.0  # to us
    except urllib.error.HTTPError as e:
        t_end = time.perf_counter_ns()
        body = e.read()
        result = json.loads(body)
        return result.get('valid', False), (t_end - t_start) / 1000.0


# ---------------------------------------------------------------------------
# Benchmark runner
# ---------------------------------------------------------------------------
def run_benchmark():
    """Run the full end-to-end proxy enforcement latency benchmark."""

    print("=" * 72)
    print("Guardian Proxy Enforcement Latency Benchmark")
    print("Measures FULL HTTP round-trip (not just crypto.verify())")
    print("=" * 72)
    print()
    print(f"Server:     http://{BENCHMARK_HOST}:{BENCHMARK_PORT}")
    print(f"Warmup:     {WARMUP_ITERATIONS} iterations")
    print(f"Measurement: {MEASUREMENT_ITERATIONS} iterations")
    print(f"Master key: {len(MASTER_KEY)} bytes")
    print()

    # Start server
    print("[1/5] Starting Guardian proxy server...")
    start_server()
    print(f"      Server started on port {BENCHMARK_PORT}")

    # ------------------------------------------------------------------
    # Phase 1: Prepare test tokens
    # ------------------------------------------------------------------
    print()
    print("[2/5] Generating test tokens...")

    session_id = "bench-session-001"

    # Token for ALLOW path: valid token, matching resource/operation
    allow_token = generate_token("/home/user/docs/report.txt", "read", session_id)

    # Token for DENY path (resource mismatch): valid token, wrong resource
    deny_resource_token = generate_token("/home/user/docs/report.txt", "read", session_id)

    # Token for DENY path (operation mismatch): valid token, wrong operation
    deny_operation_token = generate_token("/home/user/docs/report.txt", "read", session_id)

    # Token for DENY path (signature tampered): invalid signature
    tampered_dict = allow_token.to_dict().copy()
    tampered_dict['signature'] = 'deadbeef' + tampered_dict['signature'][8:]
    tampered_token = Token.from_dict(tampered_dict)

    print(f"      Allow token:   resource=/home/user/docs/report.txt op=read")
    print(f"      Deny tokens:   resource mismatch, operation mismatch, tampered signature")
    print()

    # ------------------------------------------------------------------
    # Phase 2: Warmup
    # ------------------------------------------------------------------
    print(f"[3/5] Warmup ({WARMUP_ITERATIONS} iterations)...")

    for i in range(WARMUP_ITERATIONS):
        valid, latency = send_verify_request(
            allow_token.to_dict(),
            "/home/user/docs/report.txt",
            "read",
            session_id
        )
        if not valid:
            print(f"      WARNING: Warmup request {i} returned invalid!")

    print("      Warmup complete.")
    print()

    # ------------------------------------------------------------------
    # Phase 3: Benchmark ALLOW path
    # ------------------------------------------------------------------
    print(f"[4/5] Benchmarking ALLOW path ({MEASUREMENT_ITERATIONS} iterations)...")

    allow_latencies = []
    allow_errors = 0

    for i in range(MEASUREMENT_ITERATIONS):
        valid, latency_us = send_verify_request(
            allow_token.to_dict(),
            "/home/user/docs/report.txt",
            "read",
            session_id
        )
        if not valid:
            allow_errors += 1
        allow_latencies.append(latency_us)

    # ------------------------------------------------------------------
    # Phase 4: Benchmark DENY paths
    # ------------------------------------------------------------------
    print(f"      Benchmarking DENY path - resource mismatch ({MEASUREMENT_ITERATIONS} iterations)...")

    deny_resource_latencies = []
    deny_resource_errors = 0

    for i in range(MEASUREMENT_ITERATIONS):
        valid, latency_us = send_verify_request(
            deny_resource_token.to_dict(),
            "/etc/shadow",  # Different resource
            "read",
            session_id
        )
        if valid:
            deny_resource_errors += 1  # Should have been denied
        deny_resource_latencies.append(latency_us)

    print(f"      Benchmarking DENY path - operation mismatch ({MEASUREMENT_ITERATIONS} iterations)...")

    deny_op_latencies = []
    deny_op_errors = 0

    for i in range(MEASUREMENT_ITERATIONS):
        valid, latency_us = send_verify_request(
            deny_operation_token.to_dict(),
            "/home/user/docs/report.txt",
            "write",  # Different operation
            session_id
        )
        if valid:
            deny_op_errors += 1  # Should have been denied
        deny_op_latencies.append(latency_us)

    print(f"      Benchmarking DENY path - tampered signature ({MEASUREMENT_ITERATIONS} iterations)...")

    deny_tampered_latencies = []
    deny_tampered_errors = 0

    for i in range(MEASUREMENT_ITERATIONS):
        valid, latency_us = send_verify_request(
            tampered_token.to_dict(),
            "/home/user/docs/report.txt",
            "read",
            session_id
        )
        if valid:
            deny_tampered_errors += 1  # Should have been denied
        deny_tampered_latencies.append(latency_us)

    print()

    # ------------------------------------------------------------------
    # Compute statistics
    # ------------------------------------------------------------------
    def compute_stats(latencies, label):
        """Compute and print statistics for a latency distribution."""
        latencies_sorted = sorted(latencies)
        n = len(latencies_sorted)

        mean_val = statistics.mean(latencies_sorted)
        median_val = statistics.median(latencies_sorted)
        stdev_val = statistics.stdev(latencies_sorted) if n > 1 else 0
        p90 = latencies_sorted[int(n * 0.90)]
        p95 = latencies_sorted[int(n * 0.95)]
        p99 = latencies_sorted[int(n * 0.99)]
        p999 = latencies_sorted[int(n * 0.999)] if n >= 1000 else latencies_sorted[-1]
        min_val = latencies_sorted[0]
        max_val = latencies_sorted[-1]

        print(f"  {label}:")
        print(f"    Mean:    {mean_val:>10.1f} us")
        print(f"    Median:  {median_val:>10.1f} us")
        print(f"    StdDev:  {stdev_val:>10.1f} us")
        print(f"    Min:     {min_val:>10.1f} us")
        print(f"    Max:     {max_val:>10.1f} us")
        print(f"    P90:     {p90:>10.1f} us")
        print(f"    P95:     {p95:>10.1f} us")
        print(f"    P99:     {p99:>10.1f} us")
        print(f"    P99.9:   {p999:>10.1f} us")
        print()

        return {
            'mean_us': round(mean_val, 1),
            'median_us': round(median_val, 1),
            'stdev_us': round(stdev_val, 1),
            'min_us': round(min_val, 1),
            'max_us': round(max_val, 1),
            'p90_us': round(p90, 1),
            'p95_us': round(p95, 1),
            'p99_us': round(p99, 1),
            'p999_us': round(p999, 1),
            'iterations': n,
        }

    print("[5/5] Results")
    print("=" * 72)
    print()

    allow_stats = compute_stats(allow_latencies, "ALLOW path (valid token, matching scope)")
    deny_resource_stats = compute_stats(deny_resource_latencies, "DENY path (resource mismatch)")
    deny_op_stats = compute_stats(deny_op_latencies, "DENY path (operation mismatch)")
    deny_tampered_stats = compute_stats(deny_tampered_latencies, "DENY path (tampered signature)")

    # Combined deny stats
    all_deny = deny_resource_latencies + deny_op_latencies + deny_tampered_latencies
    deny_combined_stats = compute_stats(all_deny, "DENY path (all deny cases combined)")

    # ------------------------------------------------------------------
    # Comparison context
    # ------------------------------------------------------------------
    print("=" * 72)
    print("COMPARISON CONTEXT")
    print("=" * 72)
    print()
    print(f"  Previous 'proxy enforcement' measurement:     ~3.6 us (Python function call only)")
    print(f"  This benchmark (ALLOW, mean):                {allow_stats['mean_us']:>8.1f} us (full HTTP round-trip)")
    print(f"  This benchmark (ALLOW, median):              {allow_stats['median_us']:>8.1f} us (full HTTP round-trip)")
    print(f"  FUSE enforcement (for comparison):           ~1,322 us (real kernel FUSE mount)")
    print()
    fuse_latency = 1322.0
    ratio = allow_stats['mean_us'] / fuse_latency
    print(f"  Proxy / FUSE ratio:                          {ratio:.3f}x")
    print(f"  HTTP stack overhead factor:                  {allow_stats['mean_us'] / 3.6:.1f}x over raw crypto.verify()")
    print()

    # ------------------------------------------------------------------
    # Sanity checks
    # ------------------------------------------------------------------
    if allow_errors > 0:
        print(f"  WARNING: {allow_errors} ALLOW requests incorrectly returned invalid!")
    if deny_resource_errors > 0:
        print(f"  WARNING: {deny_resource_errors} DENY-resource requests incorrectly returned valid!")
    if deny_op_errors > 0:
        print(f"  WARNING: {deny_op_errors} DENY-operation requests incorrectly returned valid!")
    if deny_tampered_errors > 0:
        print(f"  WARNING: {deny_tampered_errors} DENY-tampered requests incorrectly returned valid!")

    # ------------------------------------------------------------------
    # Build results JSON
    # ------------------------------------------------------------------
    results = {
        "benchmark": "guardian_proxy_enforcement_latency",
        "description": "Full HTTP round-trip proxy enforcement latency measurement",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": sys.platform,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "configuration": {
            "warmup_iterations": WARMUP_ITERATIONS,
            "measurement_iterations": MEASUREMENT_ITERATIONS,
            "server": "Flask development server (single-threaded)",
            "transport": "localhost TCP via urllib.request",
            "master_key_length_bytes": len(MASTER_KEY),
            "token_ttl_seconds": 300,
        },
        "results": {
            "allow_path": allow_stats,
            "deny_resource_mismatch": deny_resource_stats,
            "deny_operation_mismatch": deny_op_stats,
            "deny_tampered_signature": deny_tampered_stats,
            "deny_combined": deny_combined_stats,
        },
        "comparison": {
            "previous_function_only_us": 3.6,
            "fuse_enforcement_us": 1322.0,
            "proxy_to_fuse_ratio": round(ratio, 3),
            "http_overhead_factor": round(allow_stats['mean_us'] / 3.6, 1),
        },
        "correctness": {
            "allow_errors": allow_errors,
            "deny_resource_errors": deny_resource_errors,
            "deny_operation_errors": deny_op_errors,
            "deny_tampered_errors": deny_tampered_errors,
            "all_correct": (allow_errors == 0 and deny_resource_errors == 0
                           and deny_op_errors == 0 and deny_tampered_errors == 0),
        }
    }

    return results


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    results = run_benchmark()

    # Save results
    output_dir = os.path.join(_PROJECT_ROOT, 'paper', 'experiment_results')
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, 'proxy_latency_benchmark.json')

    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"Results saved to: {output_path}")
    print()
    print("Benchmark complete.")
