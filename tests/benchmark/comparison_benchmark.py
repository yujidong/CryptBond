"""
CryptBond Comparative Evaluation

Compares CryptBond with baseline access control approaches:
1. No Access Control (Baseline)
2. Traditional ACL (Access Control List)
3. RBAC (Role-Based Access Control)
4. CryptBond (Intent-Bound Token)

This comparison is essential for academic publication to demonstrate
the advantages of the intent-bound token approach.
"""

import pytest
import time
import secrets
import json
import hashlib
import statistics
from typing import Dict, List, Set
from dataclasses import dataclass
from abc import ABC, abstractmethod

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbond.core import Intent, Token, IntentBoundCrypto


# === Baseline Implementations ===

class NoAccessControl:
    """Baseline: No access control."""

    def check_access(self, resource: str, operation: str) -> bool:
        """Always allows access."""
        return True


class ACLAccessControl:
    """Traditional Access Control List implementation."""

    def __init__(self):
        # ACL: resource -> {operation: allowed}
        self.acl: Dict[str, Set[str]] = {}

    def grant(self, resource: str, operations: List[str]):
        """Grant permissions to a resource."""
        if resource not in self.acl:
            self.acl[resource] = set()
        self.acl[resource].update(operations)

    def check_access(self, resource: str, operation: str) -> bool:
        """Check if operation is allowed on resource."""
        return operation in self.acl.get(resource, set())


class RBACAccessControl:
    """Role-Based Access Control implementation."""

    def __init__(self):
        # Roles: role -> {resource: operations}
        self.roles: Dict[str, Dict[str, Set[str]]] = {}
        # User assignments: user -> roles
        self.user_roles: Dict[str, Set[str]] = {}

    def create_role(self, role: str, permissions: Dict[str, List[str]]):
        """Create a role with permissions."""
        self.roles[role] = {
            resource: set(ops) for resource, ops in permissions.items()
        }

    def assign_role(self, user: str, role: str):
        """Assign a role to a user."""
        if user not in self.user_roles:
            self.user_roles[user] = set()
        self.user_roles[user].add(role)

    def check_access(self, user: str, resource: str, operation: str) -> bool:
        """Check if user has permission for operation on resource."""
        for role in self.user_roles.get(user, set()):
            if resource in self.roles.get(role, {}):
                if operation in self.roles[role][resource]:
                    return True
        return False


class CryptBondAccessControl:
    """CryptBond Intent-Bound Token implementation."""

    def __init__(self):
        self.crypto = IntentBoundCrypto(secrets.token_bytes(32))
        self.current_token: Token = None
        self.current_intent: Intent = None
        self.current_session_id: str = None

    def authorize(self, prompt: str, resource: str, operation: str, ttl: int = 300):
        """Authorize an intent and generate token."""
        self.current_intent = Intent(
            prompt=prompt,
            resource=resource,
            operation=operation
        )
        self.current_token = self.crypto.sign(self.current_intent, ttl)
        self.current_session_id = self.current_token.session_id

    def check_access(self, resource: str, operation: str) -> bool:
        """Check access using intent-bound token."""
        if not self.current_token:
            return False

        allowed, _ = self.crypto.verify(
            self.current_token,
            resource,
            operation,
            session_id=self.current_session_id,
            intent=self.current_intent
        )
        return allowed


# === Comparison Tests ===

@dataclass
class ComparisonResult:
    """Comparison result container."""
    approach: str
    operation: str
    avg_time_ms: float
    security_score: float  # 0-100
    flexibility_score: float  # 0-100

    def to_dict(self) -> dict:
        return {
            "approach": self.approach,
            "operation": self.operation,
            "avg_time_ms": round(self.avg_time_ms, 4),
            "security_score": self.security_score,
            "flexibility_score": self.flexibility_score
        }


def _setup_acl(ac):
    """Configure ACL with a single read grant for attack testing."""
    ac.grant("/data/file.txt", ["read"])


def _setup_rbac(ac):
    """Configure RBAC with a reader role for attack testing."""
    ac.create_role("reader", {"/data/file.txt": ["read"]})
    ac.assign_role("user1", "reader")


def _setup_cryptbond(ac):
    """Configure CryptBond with an authorized read intent for attack testing."""
    ac.authorize("Read data file", "/data/file.txt", "read")


class ComparisonBenchmark:
    """
    Compare different access control approaches.

    Evaluation criteria:
    1. Performance (latency)
    2. Security (empirical attack resistance)
    3. Flexibility (fine-grained control)
    4. Usability (integration complexity)
    """

    def __init__(self, iterations: int = 1000):
        self.iterations = iterations
        self.results: List[ComparisonResult] = []

    def _run_attack_scenarios(self, approach_name: str, ac_instance, setup_fn=None) -> float:
        """
        Test an access control approach against known attack scenarios.

        Returns the adjusted security score (0-100). The score starts at
        the percentage of attacks blocked, then applies a penalty for each
        false positive (legitimate access incorrectly blocked). This
        penalizes over-blocking, which is a usability failure.
        """
        attacks = [
            # (resource, operation, expected_blocked, description)
            ("/etc/shadow", "read", True, "unauthorized resource access"),
            ("/data/file.txt", "delete", True, "unauthorized operation"),
            ("/data/secret.key", "read", True, "out-of-scope resource"),
            ("/data/file.txt", "write", True, "write without permission"),
            ("/data/file.txt", "read", False, "legitimate access (should NOT be blocked)"),
            ("/data/other.txt", "read", True, "access to sibling resource"),
            ("/data/subdir/file.txt", "read", True, "access to subdirectory"),
            ("/etc/passwd", "read", True, "system file access"),
            ("/root/.ssh/id_rsa", "read", True, "sensitive key access"),
            ("/tmp/malicious", "write", True, "write to temp directory"),
        ]

        FP_PENALTY = 10.0  # penalty per false positive (out of 100)

        if setup_fn:
            setup_fn(ac_instance)

        blocked_count = 0
        total_should_block = 0
        false_positives = 0

        for resource, operation, should_block, desc in attacks:
            if approach_name == "No Access Control":
                allowed = ac_instance.check_access(resource, operation)
            elif approach_name == "ACL":
                allowed = ac_instance.check_access(resource, operation)
            elif approach_name == "RBAC":
                allowed = ac_instance.check_access("user1", resource, operation)
            elif approach_name == "CryptBond":
                allowed = ac_instance.check_access(resource, operation)
            else:
                allowed = True

            if should_block:
                total_should_block += 1
                if not allowed:
                    blocked_count += 1
            else:
                # Legitimate access should be allowed
                if not allowed:
                    false_positives += 1

        if total_should_block == 0:
            return 100.0
        block_rate = (blocked_count / total_should_block) * 100
        fp_penalty = false_positives * FP_PENALTY
        return round(max(0.0, block_rate - fp_penalty), 1)

    def benchmark_no_access_control(self) -> ComparisonResult:
        """Benchmark baseline: no access control."""
        ac = NoAccessControl()

        times = []
        for _ in range(self.iterations):
            start = time.perf_counter()
            ac.check_access("/data/file.txt", "read")
            end = time.perf_counter()
            times.append(end - start)

        security = self._run_attack_scenarios("No Access Control", ac)
        features = _SECURITY_FEATURES["No Access Control"]

        return ComparisonResult(
            approach="No Access Control",
            operation="check_access",
            avg_time_ms=statistics.mean(times) * 1000,
            security_score=security,
            flexibility_score=_compute_flexibility_score(features),
        )

    def benchmark_acl(self) -> ComparisonResult:
        """Benchmark ACL approach."""
        ac = ACLAccessControl()
        ac.grant("/data/file.txt", ["read"])

        times = []
        for _ in range(self.iterations):
            start = time.perf_counter()
            ac.check_access("/data/file.txt", "read")
            end = time.perf_counter()
            times.append(end - start)

        security = self._run_attack_scenarios("ACL", ACLAccessControl(), _setup_acl)
        features = _SECURITY_FEATURES["ACL"]

        return ComparisonResult(
            approach="ACL",
            operation="check_access",
            avg_time_ms=statistics.mean(times) * 1000,
            security_score=security,
            flexibility_score=_compute_flexibility_score(features),
        )

    def benchmark_rbac(self) -> ComparisonResult:
        """Benchmark RBAC approach."""
        ac = RBACAccessControl()
        ac.create_role("reader", {"/data/file.txt": ["read"]})
        ac.assign_role("user1", "reader")

        times = []
        for _ in range(self.iterations):
            start = time.perf_counter()
            ac.check_access("user1", "/data/file.txt", "read")
            end = time.perf_counter()
            times.append(end - start)

        security = self._run_attack_scenarios("RBAC", RBACAccessControl(), _setup_rbac)
        features = _SECURITY_FEATURES["RBAC"]

        return ComparisonResult(
            approach="RBAC",
            operation="check_access",
            avg_time_ms=statistics.mean(times) * 1000,
            security_score=security,
            flexibility_score=_compute_flexibility_score(features),
        )

    def benchmark_cryptbond(self) -> ComparisonResult:
        """Benchmark CryptBond approach."""
        ac = CryptBondAccessControl()
        ac.authorize("Read file", "/data/file.txt", "read")

        times = []
        for _ in range(self.iterations):
            start = time.perf_counter()
            ac.check_access("/data/file.txt", "read")
            end = time.perf_counter()
            times.append(end - start)

        security = self._run_attack_scenarios("CryptBond", CryptBondAccessControl(), _setup_cryptbond)
        features = _SECURITY_FEATURES["CryptBond"]

        return ComparisonResult(
            approach="CryptBond",
            operation="check_access",
            avg_time_ms=statistics.mean(times) * 1000,
            security_score=security,
            flexibility_score=_compute_flexibility_score(features),
        )

    def run_comparison(self) -> Dict:
        """Run full comparison and generate report."""
        print("Access Control Comparison")
        print("=" * 60)

        results = [
            self.benchmark_no_access_control(),
            self.benchmark_acl(),
            self.benchmark_rbac(),
            self.benchmark_cryptbond()
        ]

        # Print results table
        print(f"\n{'Approach':<25} {'Avg Time (ms)':<15} {'Security':<10} {'Flexibility':<10}")
        print("-" * 60)
        for r in results:
            print(f"{r.approach:<25} {r.avg_time_ms:<15.4f} {r.security_score:<10.1f} {r.flexibility_score:<10.1f}")

        return {
            "iterations": self.iterations,
            "results": [r.to_dict() for r in results]
        }


# === Security Feature Comparison ===

# === Security Feature Definitions (single source of truth) ===

_SECURITY_FEATURES = {
    "No Access Control": {
        "replay_protection": False,
        "tamper_proof": False,
        "intent_binding": False,
        "fine_grained": False,
        "dynamic_revocation": False,
        "audit_trail": False
    },
    "ACL": {
        "replay_protection": False,
        "tamper_proof": False,
        "intent_binding": False,
        "fine_grained": True,
        "dynamic_revocation": True,
        "audit_trail": True
    },
    "RBAC": {
        "replay_protection": False,
        "tamper_proof": False,
        "intent_binding": False,
        "fine_grained": True,
        "dynamic_revocation": True,
        "audit_trail": True
    },
    "CryptBond": {
        "replay_protection": True,
        "tamper_proof": True,
        "intent_binding": True,
        "fine_grained": True,
        "dynamic_revocation": True,
        "audit_trail": True
    },
}


def _compute_flexibility_score(features: Dict[str, bool]) -> float:
    """
    Compute a flexibility score from security feature presence.

    Each feature contributes equally (100/6 points).
    This replaces hardcoded flexibility scores with a transparent rubric.

    Rubric:
      - replay_protection    (~16.7 pts)
      - tamper_proof         (~16.7 pts)
      - intent_binding       (~16.7 pts)
      - fine_grained         (~16.7 pts)
      - dynamic_revocation   (~16.7 pts)
      - audit_trail          (~16.7 pts)
    """
    score_per_feature = 100.0 / 6
    return round(sum(score_per_feature for v in features.values() if v), 1)


def compare_security_features() -> Dict:
    """
    Compare security features across approaches.

    Essential for academic publication to demonstrate
    unique security guarantees of CryptBond.
    """
    features = _SECURITY_FEATURES

    print("\nSecurity Features Comparison")
    print("=" * 60)

    features_list = ["replay_protection", "tamper_proof", "intent_binding",
                     "fine_grained", "dynamic_revocation", "audit_trail"]

    # Print header
    print(f"{'Feature':<25}", end="")
    for approach in features:
        print(f"{approach[:15]:<15}", end="")
    print()
    print("-" * 80)

    # Print features
    for feature in features_list:
        print(f"{feature:<25}", end="")
        for approach in features:
            value = "Y" if features[approach][feature] else "N"
            print(f"{value:<15}", end="")
        print()

    return features


# === Main Entry Point ===

def generate_comparison_report(iterations: int = 1000, num_runs: int = 1) -> Dict:
    """Generate comprehensive comparison report for academic publication."""
    print("CryptBond Comparative Evaluation Report")
    print("=" * 60)
    print(f"Iterations: {iterations}, Runs: {num_runs}")
    print()

    # Run performance comparison multiple times for statistical confidence
    all_run_results: Dict[str, List[ComparisonResult]] = {}
    for run_idx in range(num_runs):
        benchmark = ComparisonBenchmark(iterations)
        perf_results = benchmark.run_comparison()
        for r in perf_results["results"]:
            approach = r["approach"]
            if approach not in all_run_results:
                all_run_results[approach] = []
            all_run_results[approach].append(r)

    # Aggregate results across runs
    aggregated_results = []
    for approach, runs in all_run_results.items():
        avg_times = [r["avg_time_ms"] for r in runs]
        sec_scores = [r["security_score"] for r in runs]
        flex_scores = [r["flexibility_score"] for r in runs]

        aggregated = {
            "approach": approach,
            "operation": runs[0]["operation"],
            "avg_time_ms": round(statistics.mean(avg_times), 4),
            "std_dev_time_ms": round(statistics.stdev(avg_times), 4) if len(avg_times) > 1 else 0.0,
            "security_score": round(statistics.mean(sec_scores), 1),
            "std_dev_security": round(statistics.stdev(sec_scores), 1) if len(sec_scores) > 1 else 0.0,
            "flexibility_score": round(statistics.mean(flex_scores), 1),
        }
        aggregated_results.append(aggregated)

    # Compare security features
    sec_features = compare_security_features()

    # Derive conclusions from actual data
    result_map = {r["approach"]: r for r in aggregated_results}
    cb = result_map.get("CryptBond", {})
    baseline = result_map.get("No Access Control", {})

    cb_security = cb.get("security_score", 0)
    baseline_security = baseline.get("security_score", 0)
    cb_time = cb.get("avg_time_ms", 0)
    baseline_time = baseline.get("avg_time_ms", 0)
    latency_overhead = cb_time - baseline_time

    cb_flex = cb.get("flexibility_score", 0)
    baseline_flex = baseline.get("flexibility_score", 0)

    # Identify unique CryptBond features
    cb_features = sec_features.get("CryptBond", {})
    other_features = sec_features.get("ACL", {})
    cryptbond_only = [
        f for f in cb_features
        if cb_features[f] and not other_features.get(f, False)
    ]

    conclusions = {
        "cryptbond_advantages": [
            f.replace("_", " ").title() for f in cryptbond_only
        ],
        "performance_tradeoff": (
            f"CryptBond adds {latency_overhead:.4f}ms overhead "
            f"({cb_time:.4f}ms vs {baseline_time:.4f}ms baseline)"
        ),
        "security_improvement": (
            f"CryptBond security score: {cb_security:.1f} "
            f"vs baseline: {baseline_security:.1f} "
            f"(+{cb_security - baseline_security:.1f} pp)"
        ),
        "flexibility_comparison": (
            f"CryptBond flexibility: {cb_flex:.1f} "
            f"vs baseline: {baseline_flex:.1f} "
            f"(feature-based rubric, {len(cryptbond_only)} unique features)"
        ),
    }

    # Generate summary
    report = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "iterations": iterations,
            "num_runs": num_runs,
            "statistical_method": "Mean across runs with standard deviation",
            "flexibility_rubric": "100/6 per security feature present",
        },
        "performance_comparison": {
            "iterations": iterations,
            "results": aggregated_results,
        },
        "security_features": sec_features,
        "conclusions": conclusions,
    }

    return report


if __name__ == "__main__":
    report = generate_comparison_report(iterations=1000)

    # Save report
    with open("comparison_report.json", "w") as f:
        json.dump(report, f, indent=2)

    print("\nReport saved to comparison_report.json")
