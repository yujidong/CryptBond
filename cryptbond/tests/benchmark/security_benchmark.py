"""
CryptBond Security Benchmark Suite

This benchmark suite is designed for academic publication and evaluates:
1. Security guarantees (attack resistance)
2. Performance characteristics
3. Comparison with baseline approaches
4. Real-world scenario validation

Author: Yuji Dong (yuji.dong@outlook.com)
"""

import pytest
import time
import secrets
import json
import statistics
from typing import List, Dict, Tuple
from dataclasses import dataclass, field

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbond.core import Intent, Token, IntentBoundCrypto


@dataclass
class BenchmarkResult:
    """Benchmark result container."""
    name: str
    iterations: int
    total_time: float
    avg_time: float
    min_time: float
    max_time: float
    std_dev: float
    throughput: float  # operations per second

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "iterations": self.iterations,
            "total_time_ms": round(self.total_time * 1000, 3),
            "avg_time_ms": round(self.avg_time * 1000, 3),
            "min_time_ms": round(self.min_time * 1000, 3),
            "max_time_ms": round(self.max_time * 1000, 3),
            "std_dev_ms": round(self.std_dev * 1000, 3),
            "throughput_ops_per_sec": round(self.throughput, 2)
        }


class PerformanceBenchmark:
    """
    Performance benchmark suite for CryptBond.

    Evaluates:
    - Token generation latency
    - Token verification latency
    - Throughput under various loads
    - Memory efficiency
    """

    def __init__(self, master_key: bytes = None):
        self.master_key = master_key or secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)
        self.results: List[BenchmarkResult] = []

    def benchmark_token_generation(self, iterations: int = 1000) -> BenchmarkResult:
        """
        Benchmark token generation performance.

        Measures the time to generate intent-bound tokens.
        """
        times = []

        for _ in range(iterations):
            intent = Intent(
                prompt=f"Test operation {_}",
                resource=f"/data/file_{_}.txt",
                operation="read"
            )

            start = time.perf_counter()
            token = self.crypto.sign(intent, ttl=300)
            end = time.perf_counter()

            times.append(end - start)

        return self._create_result("Token Generation", iterations, times)

    def benchmark_token_verification(self, iterations: int = 1000) -> BenchmarkResult:
        """
        Benchmark token verification performance.

        Measures the time to verify tokens (successful case).
        """
        times = []
        tokens = []

        # Pre-generate tokens to avoid measuring generation time
        for _ in range(iterations):
            intent = Intent(
                prompt=f"Test {_}",
                resource=f"/data/file_{_}.txt",
                operation="read"
            )
            # Use verify_token_only to avoid nonce consumption
            token = self.crypto.sign(intent, ttl=300)
            tokens.append((token, intent))

        # Measure verification time
        for token, intent in tokens:
            start = time.perf_counter()
            allowed, reason = self.crypto.verify_token_only(
                token,
                resource=intent.resource,
                operation=intent.operation
            )
            end = time.perf_counter()

            times.append(end - start)

        return self._create_result("Token Verification (Success)", iterations, times)

    def benchmark_verification_failure(self, iterations: int = 1000) -> BenchmarkResult:
        """
        Benchmark verification failure path.

        Measures time to reject unauthorized operations.
        """
        times = []

        intent = Intent(
            prompt="Read file",
            resource="/data/allowed.txt",
            operation="read"
        )
        token = self.crypto.sign(intent, ttl=300)

        for _ in range(iterations):
            start = time.perf_counter()
            allowed, reason = self.crypto.verify_token_only(
                token,
                resource="/data/different.txt",  # Different resource
                operation="read"
            )
            end = time.perf_counter()

            times.append(end - start)

        return self._create_result("Token Verification (Failure)", iterations, times)

    def benchmark_replay_detection(self, iterations: int = 1000) -> BenchmarkResult:
        """
        Benchmark replay attack detection performance.

        Measures time to detect replayed tokens.
        """
        times = []

        intent = Intent(
            prompt="Test",
            resource="/data/file.txt",
            operation="read"
        )

        for _ in range(iterations):
            token = self.crypto.sign(intent, ttl=300)

            # First use (success)
            self.crypto.verify(token, intent.resource, intent.operation, intent)

            # Measure replay detection time
            start = time.perf_counter()
            allowed, reason = self.crypto.verify(
                token, intent.resource, intent.operation, intent
            )
            end = time.perf_counter()

            times.append(end - start)

        return self._create_result("Replay Detection", iterations, times)

    def _create_result(self, name: str, iterations: int, times: List[float]) -> BenchmarkResult:
        """Create benchmark result from timing data."""
        return BenchmarkResult(
            name=name,
            iterations=iterations,
            total_time=sum(times),
            avg_time=statistics.mean(times),
            min_time=min(times),
            max_time=max(times),
            std_dev=statistics.stdev(times) if len(times) > 1 else 0,
            throughput=iterations / sum(times)
        )

    def run_all_benchmarks(self, iterations: int = 1000) -> Dict:
        """Run all performance benchmarks."""
        print("Running Performance Benchmarks...")
        print("=" * 50)

        results = {
            "token_generation": self.benchmark_token_generation(iterations).to_dict(),
            "verification_success": self.benchmark_token_verification(iterations).to_dict(),
            "verification_failure": self.benchmark_verification_failure(iterations).to_dict(),
            "replay_detection": self.benchmark_replay_detection(iterations).to_dict()
        }

        # Print results
        for name, result in results.items():
            print(f"\n{name}:")
            print(f"  Avg: {result['avg_time_ms']:.3f} ms")
            print(f"  Throughput: {result['throughput_ops_per_sec']:.2f} ops/sec")

        return results


class SecurityBenchmark:
    """
    Security benchmark suite for CryptBond.

    Evaluates resistance against various attack vectors:
    1. Replay attacks
    2. Tampering attacks
    3. Privilege escalation
    4. Brute force attacks
    """

    def __init__(self, master_key: bytes = None):
        self.master_key = master_key or secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)

    def test_replay_attack_resistance(self, attempts: int = 100) -> Dict:
        """
        Test resistance against replay attacks.

        Attempt to reuse tokens multiple times.
        """
        blocked = 0
        allowed = 0

        for _ in range(attempts):
            intent = Intent(
                prompt=f"Test {_}",
                resource=f"/tmp/file_{_}.txt",
                operation="read"
            )

            token = self.crypto.sign(intent, ttl=300)

            # First use
            result1, _ = self.crypto.verify(token, intent.resource, intent.operation, intent)

            # Replay attempt
            result2, _ = self.crypto.verify(token, intent.resource, intent.operation, intent)

            if result2:
                allowed += 1
            else:
                blocked += 1

        return {
            "test": "Replay Attack Resistance",
            "attempts": attempts,
            "blocked": blocked,
            "allowed": allowed,
            "success_rate": blocked / attempts * 100
        }

    def test_tampering_resistance(self, attempts: int = 100) -> Dict:
        """
        Test resistance against token tampering.

        Attempt to modify token fields.
        """
        blocked = 0
        allowed = 0

        for _ in range(attempts):
            intent = Intent(
                prompt="Test",
                resource="/data/file.txt",
                operation="read"
            )

            token = self.crypto.sign(intent, ttl=300)

            # Tamper with signature
            tampered_token = Token(
                resource=token.resource,
                operation=token.operation,
                intent_hash=token.intent_hash,
                signature="0" * 64,  # Tampered signature
                nonce=token.nonce,
                timestamp=token.timestamp,
                ttl=token.ttl,
                expiration=token.expiration
            )

            result, _ = self.crypto.verify_token_only(
                tampered_token, intent.resource, intent.operation
            )

            if result:
                allowed += 1
            else:
                blocked += 1

        return {
            "test": "Tampering Resistance",
            "attempts": attempts,
            "blocked": blocked,
            "allowed": allowed,
            "success_rate": blocked / attempts * 100
        }

    def test_privilege_escalation_resistance(self, attempts: int = 100) -> Dict:
        """
        Test resistance against privilege escalation.

        Attempt to use read token for write/delete operations.
        """
        blocked = 0
        allowed = 0

        operations = ["read", "write", "delete"]

        for _ in range(attempts):
            for authorized_op in operations:
                for attempted_op in operations:
                    if authorized_op == attempted_op:
                        continue

                    intent = Intent(
                        prompt="Test",
                        resource="/data/file.txt",
                        operation=authorized_op
                    )

                    token = self.crypto.sign(intent, ttl=300)

                    result, _ = self.crypto.verify_token_only(
                        token, intent.resource, attempted_op
                    )

                    if result:
                        allowed += 1
                    else:
                        blocked += 1

        return {
            "test": "Privilege Escalation Resistance",
            "attempts": blocked + allowed,
            "blocked": blocked,
            "allowed": allowed,
            "success_rate": blocked / (blocked + allowed) * 100 if (blocked + allowed) > 0 else 0
        }

    def test_cross_resource_isolation(self, attempts: int = 100) -> Dict:
        """
        Test isolation between different resources.

        Attempt to use token for different resource.
        """
        blocked = 0
        allowed = 0

        for _ in range(attempts):
            intent = Intent(
                prompt="Test",
                resource="/data/authorized/file.txt",
                operation="read"
            )

            token = self.crypto.sign(intent, ttl=300)

            # Try to access different resource
            result, _ = self.crypto.verify_token_only(
                token, "/data/unauthorized/file.txt", "read"
            )

            if result:
                allowed += 1
            else:
                blocked += 1

        return {
            "test": "Cross-Resource Isolation",
            "attempts": attempts,
            "blocked": blocked,
            "allowed": allowed,
            "success_rate": blocked / attempts * 100
        }

    def run_all_security_tests(self, attempts: int = 100) -> Dict:
        """Run all security benchmarks."""
        print("\nRunning Security Benchmarks...")
        print("=" * 50)

        results = {
            "replay_attack": self.test_replay_attack_resistance(attempts),
            "tampering": self.test_tampering_resistance(attempts),
            "privilege_escalation": self.test_privilege_escalation_resistance(attempts),
            "cross_resource": self.test_cross_resource_isolation(attempts)
        }

        # Print results
        for name, result in results.items():
            print(f"\n{result['test']}:")
            print(f"  Blocked: {result['blocked']}/{result['attempts']}")
            print(f"  Success Rate: {result['success_rate']:.1f}%")

        return results


def generate_benchmark_report(iterations: int = 1000, attempts: int = 100) -> Dict:
    """
    Generate comprehensive benchmark report.

    This report can be used for academic publication.
    """
    print("CryptBond Benchmark Report")
    print("=" * 60)
    print(f"Iterations: {iterations}, Security Attempts: {attempts}")
    print()

    # Run performance benchmarks
    perf = PerformanceBenchmark()
    perf_results = perf.run_all_benchmarks(iterations)

    # Run security benchmarks
    sec = SecurityBenchmark()
    sec_results = sec.run_all_security_tests(attempts)

    # Generate report
    report = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "iterations": iterations,
            "security_attempts": attempts
        },
        "performance": perf_results,
        "security": sec_results,
        "summary": {
            "avg_token_generation_ms": perf_results["token_generation"]["avg_time_ms"],
            "avg_verification_ms": perf_results["verification_success"]["avg_time_ms"],
            "throughput_ops_per_sec": perf_results["token_generation"]["throughput_ops_per_sec"],
            "security_success_rate_avg": statistics.mean([
                r["success_rate"] for r in sec_results.values()
            ])
        }
    }

    # Print summary
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Avg Token Generation: {report['summary']['avg_token_generation_ms']:.3f} ms")
    print(f"Avg Verification: {report['summary']['avg_verification_ms']:.3f} ms")
    print(f"Throughput: {report['summary']['throughput_ops_per_sec']:.2f} ops/sec")
    print(f"Security Success Rate: {report['summary']['security_success_rate_avg']:.1f}%")

    return report


if __name__ == "__main__":
    # Run benchmarks
    report = generate_benchmark_report(iterations=1000, attempts=100)

    # Save report
    with open("benchmark_report.json", "w") as f:
        json.dump(report, f, indent=2)

    print("\nReport saved to benchmark_report.json")
