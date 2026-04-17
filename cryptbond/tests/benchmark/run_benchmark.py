#!/usr/bin/env python3
"""
CryptBond Benchmark Suite

For academic publication, we benchmark:
1. Security: Attack resistance (replay, tampering, escalation)
2. Performance: Latency and throughput
3. Comparison: CryptBond vs No Protection (baseline risk)

Traditional ACL/RBAC are NOT applicable to AI agent scenarios,
as they assume static identities and pre-configured permissions.

Author: Yuji Dong (yuji.dong@outlook.com)
"""

import time
import secrets
import json
import statistics
from typing import List, Dict, Tuple

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbond.core import Intent, Token, IntentBoundCrypto


class CryptBondBenchmark:
    """
    Benchmark suite for CryptBond Intent-Bound Token system.
    """

    def __init__(self):
        self.master_key = secrets.token_bytes(32)
        self.crypto = IntentBoundCrypto(self.master_key)

    # =========================================================================
    # Security Benchmarks
    # =========================================================================

    def test_replay_attack_prevention(self, attempts: int = 100) -> Dict:
        """
        Test: Tokens cannot be reused after verification.

        This is critical for preventing replay attacks where an attacker
        captures a valid token and tries to use it again.
        """
        blocked = 0

        for i in range(attempts):
            intent = Intent(
                prompt=f"Operation {i}",
                resource=f"/data/file_{i}.txt",
                operation="read"
            )

            token = self.crypto.sign(intent, ttl=300)

            # First use - should succeed
            allowed1, _ = self.crypto.verify(
                token, intent.resource, intent.operation, intent
            )

            # Replay attack - second use with same nonce
            allowed2, _ = self.crypto.verify(
                token, intent.resource, intent.operation, intent
            )

            if not allowed2:
                blocked += 1

        return {
            "test": "Replay Attack Prevention",
            "attempts": attempts,
            "blocked": blocked,
            "success_rate": blocked / attempts * 100
        }

    def test_tampering_detection(self, attempts: int = 100) -> Dict:
        """
        Test: Tampered tokens are detected and rejected.

        This verifies HMAC signature integrity - any modification
        to the token invalidates it.
        """
        blocked = 0

        for i in range(attempts):
            intent = Intent(
                prompt=f"Test {i}",
                resource="/data/file.txt",
                operation="read"
            )

            token = self.crypto.sign(intent, ttl=300)

            # Tamper with signature
            tampered = Token(
                resource=token.resource,
                operation=token.operation,
                intent_hash=token.intent_hash,
                signature="0" * 64,  # Tampered!
                session_id=token.session_id,
                timestamp=token.timestamp,
                ttl=token.ttl,
                expiration=token.expiration
            )

            allowed, _ = self.crypto.verify(
                tampered, intent.resource, intent.operation
            )

            if not allowed:
                blocked += 1

        return {
            "test": "Tampering Detection",
            "attempts": attempts,
            "blocked": blocked,
            "success_rate": blocked / attempts * 100
        }

    def test_privilege_escalation_prevention(self, attempts: int = 100) -> Dict:
        """
        Test: Tokens are scoped to specific operations.

        This is the CORE security guarantee - a token for 'read'
        cannot be used for 'write' or 'delete'.
        """
        blocked = 0
        total = 0

        operations = ["read", "write", "delete"]

        for authorized_op in operations:
            for attempted_op in operations:
                if authorized_op == attempted_op:
                    continue

                for i in range(attempts // 6):
                    intent = Intent(
                        prompt=f"Test",
                        resource="/data/file.txt",
                        operation=authorized_op
                    )

                    token = self.crypto.sign(intent, ttl=300)

                    # Try to use for different operation
                    allowed, _ = self.crypto.verify(
                        token, intent.resource, attempted_op
                    )

                    total += 1
                    if not allowed:
                        blocked += 1

        return {
            "test": "Privilege Escalation Prevention",
            "attempts": total,
            "blocked": blocked,
            "success_rate": blocked / total * 100 if total > 0 else 0
        }

    def test_resource_isolation(self, attempts: int = 100) -> Dict:
        """
        Test: Tokens are scoped to specific resources.

        A token for one resource cannot be used for another.
        """
        blocked = 0

        for i in range(attempts):
            intent = Intent(
                prompt="Read authorized file",
                resource="/data/authorized/file.txt",
                operation="read"
            )

            token = self.crypto.sign(intent, ttl=300)

            # Try to access different resource
            allowed, _ = self.crypto.verify(
                token, "/data/unauthorized/file.txt", "read"
            )

            if not allowed:
                blocked += 1

        return {
            "test": "Resource Isolation",
            "attempts": attempts,
            "blocked": blocked,
            "success_rate": blocked / attempts * 100
        }

    # =========================================================================
    # Performance Benchmarks
    # =========================================================================

    def benchmark_token_generation(self, iterations: int = 1000) -> Dict:
        """
        Benchmark: Token generation latency.
        """
        times = []

        for i in range(iterations):
            intent = Intent(
                prompt=f"Test {i}",
                resource=f"/data/file_{i}.txt",
                operation="read"
            )

            start = time.perf_counter()
            token = self.crypto.sign(intent, ttl=300)
            end = time.perf_counter()

            times.append(end - start)

        return self._compute_stats("Token Generation", times)

    def benchmark_token_verification(self, iterations: int = 1000) -> Dict:
        """
        Benchmark: Token verification latency.
        """
        times = []
        tokens_intents = []

        # Pre-generate tokens
        for i in range(iterations):
            intent = Intent(
                prompt=f"Test {i}",
                resource=f"/data/file_{i}.txt",
                operation="read"
            )
            token = self.crypto.sign(intent, ttl=300)
            tokens_intents.append((token, intent))

        # Use fresh crypto to avoid nonce conflicts
        fresh_crypto = IntentBoundCrypto(self.master_key)

        # Measure verification
        for token, intent in tokens_intents:
            # Create fresh token for each verification
            new_token = fresh_crypto.sign(intent, ttl=300)

            start = time.perf_counter()
            allowed, _ = fresh_crypto.verify(
                new_token, intent.resource, intent.operation, intent
            )
            end = time.perf_counter()

            times.append(end - start)

        return self._compute_stats("Token Verification", times)

    def benchmark_verification_failure(self, iterations: int = 1000) -> Dict:
        """
        Benchmark: Verification failure path latency.
        """
        times = []

        intent = Intent(
            prompt="Test",
            resource="/data/file.txt",
            operation="read"
        )

        for i in range(iterations):
            fresh_crypto = IntentBoundCrypto(self.master_key)
            token = fresh_crypto.sign(intent, ttl=300)

            start = time.perf_counter()
            allowed, _ = fresh_crypto.verify(
                token, "/data/different.txt", "read"  # Different resource
            )
            end = time.perf_counter()

            times.append(end - start)

        return self._compute_stats("Verification Failure", times)

    def _compute_stats(self, name: str, times: List[float]) -> Dict:
        """Compute statistics from timing data."""
        return {
            "test": name,
            "iterations": len(times),
            "total_ms": round(sum(times) * 1000, 3),
            "avg_ms": round(statistics.mean(times) * 1000, 4),
            "min_ms": round(min(times) * 1000, 4),
            "max_ms": round(max(times) * 1000, 4),
            "std_ms": round(statistics.stdev(times) * 1000, 4) if len(times) > 1 else 0,
            "throughput_ops": round(len(times) / sum(times), 2)
        }

    # =========================================================================
    # Run All Benchmarks
    # =========================================================================

    def run_full_benchmark(
        self,
        security_attempts: int = 100,
        perf_iterations: int = 1000
    ) -> Dict:
        """Run complete benchmark suite."""
        print("=" * 60)
        print("CRYPTBOND BENCHMARK SUITE")
        print("=" * 60)

        # Security tests
        print("\n[1] Security Tests")
        print("-" * 40)

        security = {
            "replay": self.test_replay_attack_prevention(security_attempts),
            "tampering": self.test_tampering_detection(security_attempts),
            "escalation": self.test_privilege_escalation_prevention(security_attempts),
            "isolation": self.test_resource_isolation(security_attempts)
        }

        for name, result in security.items():
            status = "[PASS]" if result["success_rate"] == 100 else "[FAIL]"
            print(f"  {result['test']}: {result['success_rate']:.0f}% {status}")

        # Performance tests
        print("\n[2] Performance Tests")
        print("-" * 40)

        performance = {
            "generation": self.benchmark_token_generation(perf_iterations),
            "verification": self.benchmark_token_verification(perf_iterations),
            "failure": self.benchmark_verification_failure(perf_iterations)
        }

        for name, result in performance.items():
            print(f"  {result['test']}:")
            print(f"    Avg: {result['avg_ms']:.4f} ms")
            print(f"    Throughput: {result['throughput_ops']} ops/s")

        # Summary
        print("\n[3] Summary")
        print("-" * 40)

        avg_security = statistics.mean([r["success_rate"] for r in security.values()])
        avg_latency = statistics.mean([r["avg_ms"] for r in performance.values()])

        print(f"  Security Score: {avg_security:.1f}%")
        print(f"  Avg Latency: {avg_latency:.4f} ms")

        return {
            "security": security,
            "performance": performance,
            "summary": {
                "security_score": avg_security,
                "avg_latency_ms": avg_latency
            }
        }


def main():
    """Run benchmarks and save report."""
    benchmark = CryptBondBenchmark()

    report = benchmark.run_full_benchmark(
        security_attempts=100,
        perf_iterations=1000
    )

    # Save report
    with open("cryptbond_benchmark_report.json", "w") as f:
        json.dump(report, f, indent=2)

    print("\n" + "=" * 60)
    print("Report saved to: cryptbond_benchmark_report.json")
    print("=" * 60)


if __name__ == "__main__":
    main()
