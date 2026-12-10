"""
CryptBond Cryptographic Access Control - Performance Microbenchmark Suite

Comprehensive performance measurements for academic paper.
Tests: Token generation latency, verification latency (success/failure),
throughput, overhead analysis, TTL impact, concurrency, and memory footprint.

All latency measurements are reported as mean +/- 95% CI over 5 independent runs.

Usage:
    python -m cryptbond.tests.benchmark.paper_performance_benchmark
"""

import sys
import os
import time
import json
import math
import secrets
import threading
import tracemalloc
import statistics
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Dict, Tuple, Any, Optional

# Ensure project root is on the path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from cryptbond.core import Intent, Token, IntentBoundCrypto

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
N_LATENCY = 5000        # iterations for latency tests
N_THROUGHPUT = 10000    # operations for throughput tests
N_CONCURRENT_OPS = 2000 # operations per thread in concurrency test
WARMUP_ITERATIONS = 200 # warmup iterations to allow JIT/cache effects to settle

RESOURCE_VARIANTS = [
    "/home/user/documents/report.pdf",
    "/var/log/system/application.log",
    "/api/v2/users/42/settings",
    "/data/warehouse/inventory/partition-99.csv",
    "/tmp/session-cache/b256f8a0-e12d-4c9e-ab34-5c8d9e0f1a2b.tmp",
    "/opt/deploy/services/authenticator/config.yaml",
    "/mnt/storage/media/photos/2024/vacation/IMG_3847.JPG",
    "/etc/nginx/sites-available/production.conf",
]

OPERATION_VARIANTS = ["read", "write", "delete", "execute", "list", "create", "modify", "rename"]

OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "performance_results.json")


# ---------------------------------------------------------------------------
# Statistical helpers
# ---------------------------------------------------------------------------

CI_RUNS = 5  # Number of independent runs for confidence intervals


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
        "n": n,
        "mean_us": round(statistics.mean(us), 3),
        "median_us": round(statistics.median(us), 3),
        "std_dev_us": round(statistics.stdev(us), 3) if n > 1 else 0.0,
        "min_us": round(min(us), 3),
        "max_us": round(max(us), 3),
        "p95_us": round(sorted_us[int(n * 0.95)], 3),
        "p99_us": round(sorted_us[int(n * 0.99)], 3),
        "ci_95_us": 0.0,  # placeholder; filled in by multi-run wrapper
    }


def add_ci_to_stats(stats: Dict[str, Any], run_means: List[float]) -> None:
    """Add ci_95_us (half-width of 95% CI) computed from run-mean values (in us)."""
    stats["ci_95_us"] = round(compute_ci_95(run_means), 3)


def format_stats_table(label: str, stats: Dict[str, float]) -> str:
    """Format a statistics dictionary as a readable table row."""
    ci = stats.get('ci_95_us', 0.0)
    mean_str = f"{stats['mean_us']:.3f} +/- {ci:.3f}" if ci > 0 else f"{stats['mean_us']:.3f}"
    return (
        f"  {label:<40s} | "
        f"{mean_str:>25s} | "
        f"{stats['median_us']:>10.3f} | "
        f"{stats['std_dev_us']:>10.3f} | "
        f"{stats['min_us']:>10.3f} | "
        f"{stats['max_us']:>10.3f} | "
        f"{stats['p95_us']:>10.3f} | "
        f"{stats['p99_us']:>10.3f}"
    )


def format_ops_table(label: str, ops_per_sec: float) -> str:
    """Format a throughput result as a readable table row."""
    return f"  {label:<40s} | {ops_per_sec:>15,.0f} ops/sec"


# ---------------------------------------------------------------------------
# Benchmark 1: Token Generation Latency
# ---------------------------------------------------------------------------

def benchmark_token_generation(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Benchmark token generation with varied resources."""
    print("\n[1/8] Benchmarking Token Generation Latency ({} iterations)...".format(N_LATENCY))

    # Pre-create intents to isolate sign() timing
    intents = []
    for i in range(N_LATENCY + WARMUP_ITERATIONS):
        idx = i % len(RESOURCE_VARIANTS)
        intents.append(Intent(
            prompt=f"Test prompt {i}",
            resource=RESOURCE_VARIANTS[idx],
            operation=OPERATION_VARIANTS[idx],
            issuer="benchmark_user",
            session_id=f"bench-session-{i % 100}",
        ))

    # Warmup
    for i in range(WARMUP_ITERATIONS):
        crypto.sign(intents[i], ttl=300)

    # Measurement
    latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, WARMUP_ITERATIONS + N_LATENCY):
        t0 = time.perf_counter()
        crypto.sign(intents[i], ttl=300)
        t1 = time.perf_counter()
        latencies.append(t1 - t0)

    stats = compute_statistics(latencies)
    print("  Done. Mean: {:.3f} us, Median: {:.3f} us, P99: {:.3f} us".format(
        stats["mean_us"], stats["median_us"], stats["p99_us"]
    ))
    return stats


# ---------------------------------------------------------------------------
# Benchmark 2: Token Verification Latency (Success Path)
# ---------------------------------------------------------------------------

def benchmark_verification_success(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Benchmark verification when resource and operation match."""
    print("\n[2/8] Benchmarking Verification Latency - Success Path ({} iterations)...".format(N_LATENCY))

    # Pre-generate tokens
    tokens_and_info = []
    for i in range(N_LATENCY + WARMUP_ITERATIONS):
        idx = i % len(RESOURCE_VARIANTS)
        intent = Intent(
            prompt=f"Verify test {i}",
            resource=RESOURCE_VARIANTS[idx],
            operation=OPERATION_VARIANTS[idx],
            issuer="benchmark_user",
            session_id=f"bench-session-{i % 100}",
        )
        token = crypto.sign(intent, ttl=300)
        tokens_and_info.append((token, RESOURCE_VARIANTS[idx], OPERATION_VARIANTS[idx]))

    # Warmup
    for i in range(WARMUP_ITERATIONS):
        token, res, op = tokens_and_info[i]
        crypto.verify_token_only(token, res, op)

    # Measurement
    latencies: List[float] = []
    for i in range(WARMUP_ITERATIONS, WARMUP_ITERATIONS + N_LATENCY):
        token, res, op = tokens_and_info[i]
        t0 = time.perf_counter()
        result = crypto.verify_token_only(token, res, op)
        t1 = time.perf_counter()
        latencies.append(t1 - t0)

    # Sanity check: all should succeed
    failures = 0
    for i in range(WARMUP_ITERATIONS, WARMUP_ITERATIONS + N_LATENCY):
        token, res, op = tokens_and_info[i]
        ok, _ = crypto.verify_token_only(token, res, op)
        if not ok:
            failures += 1
    if failures > 0:
        print(f"  WARNING: {failures}/{N_LATENCY} verifications unexpectedly failed!")

    stats = compute_statistics(latencies)
    print("  Done. Mean: {:.3f} us, Median: {:.3f} us, P99: {:.3f} us".format(
        stats["mean_us"], stats["median_us"], stats["p99_us"]
    ))
    return stats


# ---------------------------------------------------------------------------
# Benchmark 3: Token Verification Latency (Failure Path)
# ---------------------------------------------------------------------------

def benchmark_verification_failure(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Benchmark verification with wrong resource or wrong operation."""
    print("\n[3/8] Benchmarking Verification Latency - Failure Path ({} iterations)...".format(N_LATENCY))

    # Pre-generate tokens with known resource/operation
    tokens_wrong_resource = []
    tokens_wrong_operation = []
    for i in range(N_LATENCY + WARMUP_ITERATIONS):
        idx = i % len(RESOURCE_VARIANTS)
        wrong_idx = (idx + 1) % len(RESOURCE_VARIANTS)
        intent = Intent(
            prompt=f"Failure test {i}",
            resource=RESOURCE_VARIANTS[idx],
            operation=OPERATION_VARIANTS[idx],
            issuer="benchmark_user",
            session_id=f"bench-session-{i % 100}",
        )
        token = crypto.sign(intent, ttl=300)
        tokens_wrong_resource.append((token, RESOURCE_VARIANTS[wrong_idx], OPERATION_VARIANTS[idx]))
        tokens_wrong_operation.append((token, RESOURCE_VARIANTS[idx], OPERATION_VARIANTS[wrong_idx]))

    # Warmup
    for i in range(WARMUP_ITERATIONS):
        crypto.verify_token_only(*tokens_wrong_resource[i])
        crypto.verify_token_only(*tokens_wrong_operation[i])

    # Measure wrong-resource path
    latencies_wrong_resource: List[float] = []
    for i in range(WARMUP_ITERATIONS, WARMUP_ITERATIONS + N_LATENCY):
        token, wrong_res, op = tokens_wrong_resource[i]
        t0 = time.perf_counter()
        result = crypto.verify_token_only(token, wrong_res, op)
        t1 = time.perf_counter()
        latencies_wrong_resource.append(t1 - t0)

    # Measure wrong-operation path
    latencies_wrong_operation: List[float] = []
    for i in range(WARMUP_ITERATIONS, WARMUP_ITERATIONS + N_LATENCY):
        token, res, wrong_op = tokens_wrong_operation[i]
        t0 = time.perf_counter()
        result = crypto.verify_token_only(token, res, wrong_op)
        t1 = time.perf_counter()
        latencies_wrong_operation.append(t1 - t0)

    # Combined failure path (all failure cases)
    all_failure_latencies = latencies_wrong_resource + latencies_wrong_operation

    stats_resource = compute_statistics(latencies_wrong_resource)
    stats_operation = compute_statistics(latencies_wrong_operation)
    stats_combined = compute_statistics(all_failure_latencies)

    print("  Done. Wrong resource mean: {:.3f} us, Wrong operation mean: {:.3f} us".format(
        stats_resource["mean_us"], stats_operation["mean_us"]
    ))
    return {
        "wrong_resource": stats_resource,
        "wrong_operation": stats_operation,
        "combined": stats_combined,
    }


# ---------------------------------------------------------------------------
# Benchmark 4: Throughput Test
# ---------------------------------------------------------------------------

def benchmark_throughput(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Measure operations per second for sign and verify."""
    print("\n[4/8] Benchmarking Throughput ({} operations each)...".format(N_THROUGHPUT))

    # Token generation throughput
    intents = []
    for i in range(N_THROUGHPUT):
        idx = i % len(RESOURCE_VARIANTS)
        intents.append(Intent(
            prompt=f"Throughput gen {i}",
            resource=RESOURCE_VARIANTS[idx],
            operation=OPERATION_VARIANTS[idx],
            issuer="benchmark_user",
            session_id=f"bench-session-{i % 100}",
        ))

    # Warmup
    for i in range(50):
        crypto.sign(intents[i], ttl=300)

    t0 = time.perf_counter()
    tokens = []
    for i in range(N_THROUGHPUT):
        tokens.append(crypto.sign(intents[i], ttl=300))
    t1 = time.perf_counter()
    gen_elapsed = t1 - t0
    gen_throughput = N_THROUGHPUT / gen_elapsed

    # Token verification throughput (sequential, pre-generated tokens)
    t0 = time.perf_counter()
    for i in range(N_THROUGHPUT):
        idx = i % len(RESOURCE_VARIANTS)
        crypto.verify_token_only(tokens[i], RESOURCE_VARIANTS[idx], OPERATION_VARIANTS[idx])
    t1 = time.perf_counter()
    verify_elapsed = t1 - t0
    verify_throughput = N_THROUGHPUT / verify_elapsed

    print(f"  Token Generation: {gen_throughput:,.0f} ops/sec ({gen_elapsed:.3f}s total)")
    print(f"  Token Verification: {verify_throughput:,.0f} ops/sec ({verify_elapsed:.3f}s total)")

    return {
        "generation": {
            "operations": N_THROUGHPUT,
            "elapsed_sec": round(gen_elapsed, 6),
            "ops_per_sec": round(gen_throughput, 2),
        },
        "verification": {
            "operations": N_THROUGHPUT,
            "elapsed_sec": round(verify_elapsed, 6),
            "ops_per_sec": round(verify_throughput, 2),
        },
    }


# ---------------------------------------------------------------------------
# Benchmark 5: Overhead Analysis
# ---------------------------------------------------------------------------

def benchmark_overhead(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Compare baseline if-check vs CryptBond token verification overhead."""
    print("\n[5/8] Benchmarking Overhead Analysis...")

    # Baseline: simple if-check (no access control)
    resource = "/home/user/documents/report.pdf"
    operation = "read"
    allowed_resources = {"/home/user/documents/report.pdf"}
    allowed_operations = {"read", "write"}

    # Warmup
    for _ in range(WARMUP_ITERATIONS):
        _ = resource in allowed_resources and operation in allowed_operations

    baseline_latencies: List[float] = []
    for _ in range(N_LATENCY):
        t0 = time.perf_counter()
        result = resource in allowed_resources and operation in allowed_operations
        t1 = time.perf_counter()
        baseline_latencies.append(t1 - t0)

    # CryptBond verification
    intent = Intent(
        prompt="Overhead test",
        resource=resource,
        operation=operation,
        issuer="benchmark_user",
        session_id="bench-session-overhead",
    )
    token = crypto.sign(intent, ttl=300)

    # Warmup
    for _ in range(WARMUP_ITERATIONS):
        crypto.verify_token_only(token, resource, operation)

    cryptbond_latencies: List[float] = []
    for _ in range(N_LATENCY):
        t0 = time.perf_counter()
        result, reason = crypto.verify_token_only(token, resource, operation)
        t1 = time.perf_counter()
        cryptbond_latencies.append(t1 - t0)

    baseline_stats = compute_statistics(baseline_latencies)
    cryptbond_stats = compute_statistics(cryptbond_latencies)

    overhead_abs = cryptbond_stats["mean_us"] - baseline_stats["mean_us"]
    overhead_pct = (overhead_abs / baseline_stats["mean_us"]) * 100 if baseline_stats["mean_us"] > 0 else float('inf')
    overhead_factor = cryptbond_stats["mean_us"] / baseline_stats["mean_us"] if baseline_stats["mean_us"] > 0 else float('inf')

    print(f"  Baseline (if-check) mean: {baseline_stats['mean_us']:.3f} us")
    print(f"  CryptBond verify mean:     {cryptbond_stats['mean_us']:.3f} us")
    print(f"  Overhead:                 {overhead_abs:.3f} us ({overhead_pct:.1f}%, {overhead_factor:.1f}x)")

    return {
        "baseline": baseline_stats,
        "cryptbond_verify": cryptbond_stats,
        "overhead_abs_us": round(overhead_abs, 3),
        "overhead_pct": round(overhead_pct, 2),
        "overhead_factor": round(overhead_factor, 2),
    }


# ---------------------------------------------------------------------------
# Benchmark 6: TTL Impact Test
# ---------------------------------------------------------------------------

def benchmark_ttl_impact(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Test that TTL does not affect token generation/verification performance."""
    print("\n[6/8] Benchmarking TTL Impact on Performance...")
    ttl_values = [60, 300, 600, 3600]
    results = {}
    n_per_ttl = N_LATENCY // len(ttl_values)

    for ttl in ttl_values:
        # Pre-create intents
        intents = []
        for i in range(n_per_ttl + WARMUP_ITERATIONS):
            idx = i % len(RESOURCE_VARIANTS)
            intents.append(Intent(
                prompt=f"TTL test {ttl}s {i}",
                resource=RESOURCE_VARIANTS[idx],
                operation=OPERATION_VARIANTS[idx],
                issuer="benchmark_user",
                session_id=f"bench-session-ttl-{ttl}",
            ))

        # Warmup
        for i in range(WARMUP_ITERATIONS):
            crypto.sign(intents[i], ttl=ttl)

        # Generation measurement
        gen_latencies: List[float] = []
        tokens = []
        for i in range(WARMUP_ITERATIONS, WARMUP_ITERATIONS + n_per_ttl):
            t0 = time.perf_counter()
            token = crypto.sign(intents[i], ttl=ttl)
            t1 = time.perf_counter()
            gen_latencies.append(t1 - t0)
            tokens.append(token)

        # Verification measurement
        ver_latencies: List[float] = []
        for i in range(len(tokens)):
            idx = (i + WARMUP_ITERATIONS) % len(RESOURCE_VARIANTS)
            t0 = time.perf_counter()
            crypto.verify_token_only(tokens[i], RESOURCE_VARIANTS[idx], OPERATION_VARIANTS[idx])
            t1 = time.perf_counter()
            ver_latencies.append(t1 - t0)

        gen_stats = compute_statistics(gen_latencies)
        ver_stats = compute_statistics(ver_latencies)
        results[str(ttl)] = {
            "ttl_seconds": ttl,
            "generation": gen_stats,
            "verification": ver_stats,
        }
        print(f"  TTL={ttl:>5d}s: gen mean={gen_stats['mean_us']:.3f} us, ver mean={ver_stats['mean_us']:.3f} us")

    return results


# ---------------------------------------------------------------------------
# Benchmark 7: Concurrent Access Test
# ---------------------------------------------------------------------------

def benchmark_concurrency(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Measure throughput degradation with increasing thread counts."""
    print("\n[7/8] Benchmarking Concurrent Access...")
    thread_counts = [1, 2, 4, 8]
    results = {}

    for n_threads in thread_counts:
        ops_per_thread = N_CONCURRENT_OPS // n_threads

        # Pre-create intents per thread
        intent_batches = []
        for t in range(n_threads):
            batch = []
            for i in range(ops_per_thread):
                idx = (t * ops_per_thread + i) % len(RESOURCE_VARIANTS)
                batch.append(Intent(
                    prompt=f"Concurrent t{t} op{i}",
                    resource=RESOURCE_VARIANTS[idx],
                    operation=OPERATION_VARIANTS[idx],
                    issuer="benchmark_user",
                    session_id=f"bench-concurrent-{t}",
                ))
            intent_batches.append(batch)

        # Generation throughput (concurrent)
        gen_barrier = threading.Barrier(n_threads)
        gen_results: List[float] = [0.0] * n_threads
        gen_tokens: List[List[Token]] = [[] for _ in range(n_threads)]

        def gen_worker(thread_idx: int):
            batch = intent_batches[thread_idx]
            gen_barrier.wait()
            t0 = time.perf_counter()
            local_tokens = []
            for intent in batch:
                local_tokens.append(crypto.sign(intent, ttl=300))
            t1 = time.perf_counter()
            gen_results[thread_idx] = t1 - t0
            gen_tokens[thread_idx] = local_tokens

        threads = [threading.Thread(target=gen_worker, args=(t,)) for t in range(n_threads)]
        t_start = time.perf_counter()
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        t_end = time.perf_counter()

        total_gen_ops = sum(len(b) for b in intent_batches)
        gen_wall_time = t_end - t_start
        gen_throughput = total_gen_ops / gen_wall_time

        # Verification throughput (concurrent)
        ver_barrier = threading.Barrier(n_threads)
        ver_results: List[float] = [0.0] * n_threads

        def ver_worker(thread_idx: int):
            tokens = gen_tokens[thread_idx]
            batch = intent_batches[thread_idx]
            ver_barrier.wait()
            t0 = time.perf_counter()
            for i, token in enumerate(tokens):
                idx = (thread_idx * ops_per_thread + i) % len(RESOURCE_VARIANTS)
                crypto.verify_token_only(token, RESOURCE_VARIANTS[idx], OPERATION_VARIANTS[idx])
            t1 = time.perf_counter()
            ver_results[thread_idx] = t1 - t0

        threads = [threading.Thread(target=ver_worker, args=(t,)) for t in range(n_threads)]
        t_start = time.perf_counter()
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        t_end = time.perf_counter()

        total_ver_ops = sum(len(toks) for toks in gen_tokens)
        ver_wall_time = t_end - t_start
        ver_throughput = total_ver_ops / ver_wall_time

        results[str(n_threads)] = {
            "threads": n_threads,
            "total_operations": total_gen_ops,
            "generation": {
                "wall_time_sec": round(gen_wall_time, 6),
                "ops_per_sec": round(gen_throughput, 2),
            },
            "verification": {
                "wall_time_sec": round(ver_wall_time, 6),
                "ops_per_sec": round(ver_throughput, 2),
            },
        }
        print(f"  {n_threads} thread(s): gen={gen_throughput:,.0f} ops/s, ver={ver_throughput:,.0f} ops/s")

    return results


# ---------------------------------------------------------------------------
# Benchmark 8: Memory Footprint
# ---------------------------------------------------------------------------

def benchmark_memory(crypto: IntentBoundCrypto) -> Dict[str, Any]:
    """Measure memory footprint of token storage at different scales."""
    print("\n[8/8] Benchmarking Memory Footprint...")
    token_counts = [100, 1000, 10000]
    results = {}

    for count in token_counts:
        # Generate tokens
        tokens = []
        for i in range(count):
            idx = i % len(RESOURCE_VARIANTS)
            intent = Intent(
                prompt=f"Memory test {i}",
                resource=RESOURCE_VARIANTS[idx],
                operation=OPERATION_VARIANTS[idx],
                issuer="benchmark_user",
                session_id=f"bench-mem-{i % 50}",
            )
            tokens.append(crypto.sign(intent, ttl=300))

        # Measure using sys.getsizeof (shallow size of each Token object)
        shallow_sizes = [sys.getsizeof(t) for t in tokens]
        shallow_total = sum(shallow_sizes)
        shallow_per_token = shallow_total / count

        # Measure using tracemalloc (deeper allocation tracking)
        tracemalloc.start()
        snapshot_before = tracemalloc.take_snapshot()

        test_tokens = []
        for i in range(count):
            idx = i % len(RESOURCE_VARIANTS)
            intent = Intent(
                prompt=f"Memory trace test {i}",
                resource=RESOURCE_VARIANTS[idx],
                operation=OPERATION_VARIANTS[idx],
                issuer="benchmark_user",
                session_id=f"bench-mem-trace-{i % 50}",
            )
            test_tokens.append(crypto.sign(intent, ttl=300))

        snapshot_after = tracemalloc.take_snapshot()
        tracemalloc.stop()

        stats_diff = snapshot_after.compare_to(snapshot_before, 'lineno')
        traced_total_bytes = sum(stat.size_diff for stat in stats_diff)
        traced_per_token = traced_total_bytes / count if count > 0 else 0

        # Measure JSON serialization size
        json_sizes = [len(t.to_json().encode('utf-8')) for t in tokens]
        json_avg = sum(json_sizes) / count

        results[str(count)] = {
            "token_count": count,
            "shallow_size_bytes_per_token": round(shallow_per_token, 1),
            "shallow_total_bytes": round(shallow_total, 1),
            "traced_total_bytes": traced_total_bytes,
            "traced_bytes_per_token": round(traced_per_token, 1),
            "json_serialized_avg_bytes": round(json_avg, 1),
            "json_serialized_total_bytes": round(sum(json_sizes), 1),
        }
        print(f"  {count:>6d} tokens: shallow={shallow_per_token:.1f} B/token, "
              f"traced={traced_per_token:.1f} B/token, json={json_avg:.1f} B/token")

    return results


# ---------------------------------------------------------------------------
# LaTeX table generation
# ---------------------------------------------------------------------------

def generate_latex_tables(all_results: Dict[str, Any]) -> str:
    """Generate LaTeX table code for the academic paper."""
    lines = []
    lines.append("% ============================================================")
    lines.append("% CryptBond Performance Benchmark Results - Auto-generated")
    lines.append("% ============================================================")
    lines.append("")

    # Table 1: Latency Summary
    lines.append("% Table 1: Token Operation Latency (microseconds)")
    lines.append("\\begin{table}[htbp]")
    lines.append("  \\centering")
    lines.append("  \\caption{Token operation latency in microseconds ($\\mu s$) over 5,000 iterations}")
    lines.append("  \\label{tab:latency}")
    lines.append("  \\begin{tabular}{lrrrrrrr}")
    lines.append("    \\toprule")
    lines.append("    Operation & Mean & Median & Std Dev & Min & Max & P95 & P99 \\\\")
    lines.append("    \\midrule")

    gen = all_results["token_generation_latency"]
    lines.append(
        f"    Token Generation & "
        f"{gen['mean_us']:.1f} & {gen['median_us']:.1f} & {gen['std_dev_us']:.1f} & "
        f"{gen['min_us']:.1f} & {gen['max_us']:.1f} & {gen['p95_us']:.1f} & {gen['p99_us']:.1f} \\\\"
    )

    ver_succ = all_results["verification_success_latency"]
    lines.append(
        f"    Verify (Success) & "
        f"{ver_succ['mean_us']:.1f} & {ver_succ['median_us']:.1f} & {ver_succ['std_dev_us']:.1f} & "
        f"{ver_succ['min_us']:.1f} & {ver_succ['max_us']:.1f} & {ver_succ['p95_us']:.1f} & {ver_succ['p99_us']:.1f} \\\\"
    )

    ver_fail = all_results["verification_failure_latency"]["combined"]
    lines.append(
        f"    Verify (Failure) & "
        f"{ver_fail['mean_us']:.1f} & {ver_fail['median_us']:.1f} & {ver_fail['std_dev_us']:.1f} & "
        f"{ver_fail['min_us']:.1f} & {ver_fail['max_us']:.1f} & {ver_fail['p95_us']:.1f} & {ver_fail['p99_us']:.1f} \\\\"
    )

    lines.append("    \\bottomrule")
    lines.append("  \\end{tabular}")
    lines.append("\\end{table}")
    lines.append("")

    # Table 2: Throughput
    lines.append("% Table 2: Throughput")
    lines.append("\\begin{table}[htbp]")
    lines.append("  \\centering")
    lines.append("  \\caption{Throughput measurement over 10,000 sequential operations}")
    lines.append("  \\label{tab:throughput}")
    lines.append("  \\begin{tabular}{lr}")
    lines.append("    \\toprule")
    lines.append("    Operation & Operations/sec \\\\")
    lines.append("    \\midrule")

    tp = all_results["throughput"]
    lines.append(f"    Token Generation & {tp['generation']['ops_per_sec']:,.0f} \\\\")
    lines.append(f"    Token Verification & {tp['verification']['ops_per_sec']:,.0f} \\\\")
    lines.append("    \\bottomrule")
    lines.append("  \\end{tabular}")
    lines.append("\\end{table}")
    lines.append("")

    # Table 3: Overhead Analysis
    lines.append("% Table 3: Overhead Analysis")
    lines.append("\\begin{table}[htbp]")
    lines.append("  \\centering")
    lines.append("  \\caption{Access control overhead comparison}")
    lines.append("  \\label{tab:overhead}")
    lines.append("  \\begin{tabular}{lrr}")
    lines.append("    \\toprule")
    lines.append("    Method & Mean ($\\mu s$) & Overhead \\\\")
    lines.append("    \\midrule")

    oh = all_results["overhead_analysis"]
    lines.append(f"    Baseline (if-check) & {oh['baseline']['mean_us']:.1f} & --- \\\\")
    lines.append(f"    CryptBond Verify & {oh['cryptbond_verify']['mean_us']:.1f} & {oh['overhead_factor']:.1f}$\\times$ \\\\")
    lines.append("    \\bottomrule")
    lines.append("  \\end{tabular}")
    lines.append("\\end{table}")
    lines.append("")

    # Table 4: TTL Impact
    lines.append("% Table 4: TTL Impact on Performance")
    lines.append("\\begin{table}[htbp]")
    lines.append("  \\centering")
    lines.append("  \\caption{Token generation and verification latency across different TTL values ($\\mu s$)}")
    lines.append("  \\label{tab:ttl_impact}")
    lines.append("  \\begin{tabular}{rrrrr}")
    lines.append("    \\toprule")
    lines.append("    TTL (s) & Gen. Mean & Gen. P99 & Ver. Mean & Ver. P99 \\\\")
    lines.append("    \\midrule")

    ttl_results = all_results["ttl_impact"]
    for ttl_key in sorted(ttl_results.keys(), key=lambda k: int(k)):
        entry = ttl_results[ttl_key]
        lines.append(
            f"    {entry['ttl_seconds']} & "
            f"{entry['generation']['mean_us']:.1f} & "
            f"{entry['generation']['p99_us']:.1f} & "
            f"{entry['verification']['mean_us']:.1f} & "
            f"{entry['verification']['p99_us']:.1f} \\\\"
        )

    lines.append("    \\bottomrule")
    lines.append("  \\end{tabular}")
    lines.append("\\end{table}")
    lines.append("")

    # Table 5: Concurrency
    lines.append("% Table 5: Concurrency Scalability")
    lines.append("\\begin{table}[htbp]")
    lines.append("  \\centering")
    lines.append("  \\caption{Throughput under concurrent access}")
    lines.append("  \\label{tab:concurrency}")
    lines.append("  \\begin{tabular}{rrrr}")
    lines.append("    \\toprule")
    lines.append("    Threads & Gen. (ops/s) & Ver. (ops/s) & Total Wall Time (s) \\\\")
    lines.append("    \\midrule")

    conc = all_results["concurrency"]
    for thread_key in sorted(conc.keys(), key=lambda k: int(k)):
        entry = conc[thread_key]
        total_wall = entry["generation"]["wall_time_sec"] + entry["verification"]["wall_time_sec"]
        lines.append(
            f"    {entry['threads']} & "
            f"{entry['generation']['ops_per_sec']:,.0f} & "
            f"{entry['verification']['ops_per_sec']:,.0f} & "
            f"{total_wall:.3f} \\\\"
        )

    lines.append("    \\bottomrule")
    lines.append("  \\end{tabular}")
    lines.append("\\end{table}")
    lines.append("")

    # Table 6: Memory Footprint
    lines.append("% Table 6: Memory Footprint")
    lines.append("\\begin{table}[htbp]")
    lines.append("  \\centering")
    lines.append("  \\caption{Memory footprint per token at different storage scales}")
    lines.append("  \\label{tab:memory}")
    lines.append("  \\begin{tabular}{rrrr}")
    lines.append("    \\toprule")
    lines.append("    Tokens & Shallow (B) & Traced (B) & JSON (B) \\\\")
    lines.append("    \\midrule")

    mem = all_results["memory_footprint"]
    for count_key in sorted(mem.keys(), key=lambda k: int(k)):
        entry = mem[count_key]
        lines.append(
            f"    {entry['token_count']:,} & "
            f"{entry['shallow_size_bytes_per_token']:.0f} & "
            f"{entry['traced_bytes_per_token']:.0f} & "
            f"{entry['json_serialized_avg_bytes']:.0f} \\\\"
        )

    lines.append("    \\bottomrule")
    lines.append("  \\end{tabular}")
    lines.append("\\end{table}")
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Summary printing
# ---------------------------------------------------------------------------

def print_summary(all_results: Dict[str, Any]) -> None:
    """Print a clean summary table to stdout."""
    print("\n")
    print("=" * 135)
    print("  CRYPTBOND PERFORMANCE BENCHMARK - SUMMARY REPORT")
    print("=" * 135)

    # Section 1: Latency
    print("\n  SECTION 1: TOKEN OPERATION LATENCY (microseconds)")
    print("  " + "-" * 131)
    header = f"  {'Operation':<40s} | {'Mean +/- 95% CI':>25s} | {'Median':>10s} | {'Std Dev':>10s} | {'Min':>10s} | {'Max':>10s} | {'P95':>10s} | {'P99':>10s}"
    print(header)
    print("  " + "-" * 131)

    gen = all_results["token_generation_latency"]
    print(format_stats_table("Token Generation", gen))

    ver_s = all_results["verification_success_latency"]
    print(format_stats_table("Verification (Success)", ver_s))

    ver_f = all_results["verification_failure_latency"]["wrong_resource"]
    print(format_stats_table("Verification (Wrong Resource)", ver_f))

    ver_f2 = all_results["verification_failure_latency"]["wrong_operation"]
    print(format_stats_table("Verification (Wrong Operation)", ver_f2))

    ver_fc = all_results["verification_failure_latency"]["combined"]
    print(format_stats_table("Verification (Any Failure)", ver_fc))

    # Section 2: Throughput
    print("\n  SECTION 2: THROUGHPUT")
    print("  " + "-" * 70)
    tp = all_results["throughput"]
    print(format_ops_table("Token Generation (sequential)", tp["generation"]["ops_per_sec"]))
    print(format_ops_table("Token Verification (sequential)", tp["verification"]["ops_per_sec"]))

    # Section 3: Overhead
    print("\n  SECTION 3: OVERHEAD ANALYSIS")
    print("  " + "-" * 70)
    oh = all_results["overhead_analysis"]
    print(f"  {'Baseline (simple if-check)':<40s} | {oh['baseline']['mean_us']:>10.3f} us (mean)")
    print(f"  {'CryptBond Token Verification':<40s} | {oh['cryptbond_verify']['mean_us']:>10.3f} us (mean)")
    print(f"  {'Absolute Overhead':<40s} | {oh['overhead_abs_us']:>10.3f} us")
    print(f"  {'Relative Overhead':<40s} | {oh['overhead_pct']:>10.2f}%  ({oh['overhead_factor']:.1f}x)")

    # Section 4: TTL Impact
    print("\n  SECTION 4: TTL IMPACT ON PERFORMANCE")
    print("  " + "-" * 70)
    header_ttl = f"  {'TTL (seconds)':<15s} | {'Gen Mean (us)':>14s} | {'Gen P99 (us)':>14s} | {'Ver Mean (us)':>14s} | {'Ver P99 (us)':>14s}"
    print(header_ttl)
    print("  " + "-" * 70)
    for ttl_key in sorted(all_results["ttl_impact"].keys(), key=lambda k: int(k)):
        entry = all_results["ttl_impact"][ttl_key]
        print(
            f"  {entry['ttl_seconds']:<15d} | "
            f"{entry['generation']['mean_us']:>14.3f} | "
            f"{entry['generation']['p99_us']:>14.3f} | "
            f"{entry['verification']['mean_us']:>14.3f} | "
            f"{entry['verification']['p99_us']:>14.3f}"
        )

    # Section 5: Concurrency
    print("\n  SECTION 5: CONCURRENT ACCESS THROUGHPUT")
    print("  " + "-" * 70)
    header_conc = f"  {'Threads':<10s} | {'Gen (ops/s)':>15s} | {'Ver (ops/s)':>15s} | {'Gen Wall (s)':>13s} | {'Ver Wall (s)':>13s}"
    print(header_conc)
    print("  " + "-" * 70)
    for thread_key in sorted(all_results["concurrency"].keys(), key=lambda k: int(k)):
        entry = all_results["concurrency"][thread_key]
        print(
            f"  {entry['threads']:<10d} | "
            f"{entry['generation']['ops_per_sec']:>15,.0f} | "
            f"{entry['verification']['ops_per_sec']:>15,.0f} | "
            f"{entry['generation']['wall_time_sec']:>13.3f} | "
            f"{entry['verification']['wall_time_sec']:>13.3f}"
        )

    # Section 6: Memory
    print("\n  SECTION 6: MEMORY FOOTPRINT")
    print("  " + "-" * 80)
    header_mem = f"  {'Token Count':<15s} | {'Shallow (B/tok)':>16s} | {'Traced (B/tok)':>16s} | {'JSON (B/tok)':>16s}"
    print(header_mem)
    print("  " + "-" * 80)
    for count_key in sorted(all_results["memory_footprint"].keys(), key=lambda k: int(k)):
        entry = all_results["memory_footprint"][count_key]
        print(
            f"  {entry['token_count']:<15,} | "
            f"{entry['shallow_size_bytes_per_token']:>16.1f} | "
            f"{entry['traced_bytes_per_token']:>16.1f} | "
            f"{entry['json_serialized_avg_bytes']:>16.1f}"
        )

    print("\n" + "=" * 135)
    print(f"  Results saved to: {OUTPUT_FILE}")
    print("=" * 135)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 80)
    print("  CryptBond Cryptographic Access Control - Performance Microbenchmark")
    print("=" * 80)
    print(f"  Iterations per latency test: {N_LATENCY}")
    print(f"  Throughput operations:       {N_THROUGHPUT}")
    print(f"  Warmup iterations:           {WARMUP_ITERATIONS}")
    print(f"  CI runs (for 95% CI):        {CI_RUNS}")
    print(f"  Python:                      {sys.version}")
    print(f"  Platform:                    {sys.platform}")
    print("=" * 80)

    # Initialize crypto
    master_key = secrets.token_bytes(32)
    crypto = IntentBoundCrypto(master_key)

    # ------------------------------------------------------------------
    # Run latency benchmarks CI_RUNS times and compute 95% CI
    # ------------------------------------------------------------------
    # Accumulators for run-means (in microseconds)
    ci_gen_means: List[float] = []
    ci_ver_success_means: List[float] = []
    ci_ver_fail_wr_means: List[float] = []
    ci_ver_fail_wo_means: List[float] = []
    ci_ver_fail_comb_means: List[float] = []
    ci_baseline_means: List[float] = []
    ci_cryptbond_means: List[float] = []
    ci_overhead_abs: List[float] = []

    # CI accumulators for TTL benchmarks (per TTL value)
    ci_ttl_gen_means: Dict[str, List[float]] = {}
    ci_ttl_ver_means: Dict[str, List[float]] = {}

    all_results: Dict[str, Any] = {}

    for run_idx in range(CI_RUNS):
        print(f"\n{'=' * 80}")
        print(f"  RUN {run_idx + 1}/{CI_RUNS}")
        print(f"{'=' * 80}")

        all_results["token_generation_latency"] = benchmark_token_generation(crypto)
        ci_gen_means.append(all_results["token_generation_latency"]["mean_us"])

        all_results["verification_success_latency"] = benchmark_verification_success(crypto)
        ci_ver_success_means.append(all_results["verification_success_latency"]["mean_us"])

        all_results["verification_failure_latency"] = benchmark_verification_failure(crypto)
        ci_ver_fail_wr_means.append(all_results["verification_failure_latency"]["wrong_resource"]["mean_us"])
        ci_ver_fail_wo_means.append(all_results["verification_failure_latency"]["wrong_operation"]["mean_us"])
        ci_ver_fail_comb_means.append(all_results["verification_failure_latency"]["combined"]["mean_us"])

        all_results["throughput"] = benchmark_throughput(crypto)

        all_results["overhead_analysis"] = benchmark_overhead(crypto)
        ci_baseline_means.append(all_results["overhead_analysis"]["baseline"]["mean_us"])
        ci_cryptbond_means.append(all_results["overhead_analysis"]["cryptbond_verify"]["mean_us"])
        ci_overhead_abs.append(all_results["overhead_analysis"]["overhead_abs_us"])

        all_results["ttl_impact"] = benchmark_ttl_impact(crypto)
        for ttl_key in all_results["ttl_impact"]:
            ci_ttl_gen_means.setdefault(ttl_key, []).append(
                all_results["ttl_impact"][ttl_key]["generation"]["mean_us"])
            ci_ttl_ver_means.setdefault(ttl_key, []).append(
                all_results["ttl_impact"][ttl_key]["verification"]["mean_us"])

        all_results["concurrency"] = benchmark_concurrency(crypto)
        all_results["memory_footprint"] = benchmark_memory(crypto)

    # ------------------------------------------------------------------
    # Attach CI fields to the results from the last run
    # ------------------------------------------------------------------
    add_ci_to_stats(all_results["token_generation_latency"], ci_gen_means)
    add_ci_to_stats(all_results["verification_success_latency"], ci_ver_success_means)
    add_ci_to_stats(all_results["verification_failure_latency"]["wrong_resource"], ci_ver_fail_wr_means)
    add_ci_to_stats(all_results["verification_failure_latency"]["wrong_operation"], ci_ver_fail_wo_means)
    add_ci_to_stats(all_results["verification_failure_latency"]["combined"], ci_ver_fail_comb_means)
    add_ci_to_stats(all_results["overhead_analysis"]["baseline"], ci_baseline_means)
    add_ci_to_stats(all_results["overhead_analysis"]["cryptbond_verify"], ci_cryptbond_means)

    for ttl_key in all_results["ttl_impact"]:
        add_ci_to_stats(all_results["ttl_impact"][ttl_key]["generation"], ci_ttl_gen_means[ttl_key])
        add_ci_to_stats(all_results["ttl_impact"][ttl_key]["verification"], ci_ttl_ver_means[ttl_key])

    # Recompute overhead from last run's stats (overhead_abs uses last-run means)
    # The ci_95 on overhead is computed from the 5 run overhead values
    all_results["overhead_analysis"]["overhead_abs_us"] = round(
        all_results["overhead_analysis"]["cryptbond_verify"]["mean_us"] -
        all_results["overhead_analysis"]["baseline"]["mean_us"], 3)
    all_results["overhead_analysis"]["overhead_ci_95_us"] = round(compute_ci_95(ci_overhead_abs), 3)

    # Print CI summary
    print(f"\n{'=' * 80}")
    print(f"  95% CONFIDENCE INTERVALS (computed from {CI_RUNS} independent runs)")
    print(f"{'=' * 80}")
    for label, means in [
        ("Token Generation", ci_gen_means),
        ("Verify (Success)", ci_ver_success_means),
        ("Verify (Wrong Resource)", ci_ver_fail_wr_means),
        ("Verify (Wrong Operation)", ci_ver_fail_wo_means),
        ("Verify (Any Failure)", ci_ver_fail_comb_means),
        ("Baseline (if-check)", ci_baseline_means),
        ("CryptBond Verify", ci_cryptbond_means),
        ("Overhead (abs)", ci_overhead_abs),
    ]:
        m = statistics.mean(means)
        ci = compute_ci_95(means)
        print(f"  {label:<35s}: {m:>10.3f} +/- {ci:.3f} us (95% CI)")

    # Add metadata
    all_results["metadata"] = {
        "python_version": sys.version,
        "platform": sys.platform,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "iterations_latency": N_LATENCY,
        "iterations_throughput": N_THROUGHPUT,
        "warmup_iterations": WARMUP_ITERATIONS,
        "ci_runs": CI_RUNS,
        "algorithm": "HMAC-SHA256",
    }

    # Save JSON results
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)
    print(f"\n  Results JSON saved to: {OUTPUT_FILE}")

    # Generate LaTeX
    latex_code = generate_latex_tables(all_results)
    latex_path = os.path.join(OUTPUT_DIR, "performance_tables.tex")
    with open(latex_path, "w", encoding="utf-8") as f:
        f.write(latex_code)
    print(f"  LaTeX tables saved to: {latex_path}")

    # Print summary
    print_summary(all_results)

    # Print LaTeX
    print("\n\n")
    print("=" * 80)
    print("  LaTeX TABLE CODE FOR PAPER")
    print("=" * 80)
    print(latex_code)

    return all_results


if __name__ == "__main__":
    results = main()
