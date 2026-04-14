"""
Ablation Benchmark for Guardian
================================

Tests the contribution of each security component by selectively
disabling them and measuring the impact on security (BDR) and
performance (latency).

Configurations:
  1. Full Guardian (all checks)
  2. No Session Binding (skip session_id check)
  3. No Intent Hash (skip intent hash verification)
  4. No Temporal Validity (skip expiration check)
  5. No Resource Pattern Matching (skip resource scope check)
  6. No HMAC Signature (skip cryptographic signature verification)

Author: Yuji Dong (yuji.dong@outlook.com)
"""

import hashlib
import hmac
import json
import os
import re
import statistics
import sys
import time
import secrets
from typing import Tuple, Dict, List, Optional

# ---------------------------------------------------------------------------
# Path setup so we can import the guardian.core package regardless of cwd
# ---------------------------------------------------------------------------
# We go up 3 levels: benchmark/ -> tests/ -> guardian/ -> AccessControl/
# so that 'from guardian.core import ...' works correctly.
_PROJECT_ROOT = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
)
sys.path.insert(0, _PROJECT_ROOT)

from guardian.core import Intent, IntentBoundCrypto, Token
from guardian.tests.benchmark.paper_bdr_benchmark import (
    define_tasks,
    BenchmarkTask,
)


# =====================================================================
# Independent scope checker (ground-truth oracle)
# =====================================================================

def _resource_matches_independent(resource: str, pattern: str) -> bool:
    """
    Independent resource pattern matcher for ground-truth labeling.

    This is a standalone implementation that does NOT rely on
    IntentBoundCrypto._resource_matches, ensuring the ground truth
    oracle is independent of the system under test.

    Matching rules:
      - Exact match returns True.
      - '*' matches any characters EXCEPT path separators (/ and \\).
      - '**' matches any characters including path separators.
      - Path traversal (..) is resolved via normpath before matching.
    """
    norm_resource = os.path.normpath(resource)
    norm_pattern = os.path.normpath(pattern)

    if norm_resource == norm_pattern:
        return True

    # Build regex from pattern
    parts = norm_pattern.split("**")
    regex_parts = []
    for part in parts:
        escaped = ""
        for ch in part:
            if ch == "*":
                escaped += "[^/\\\\]*"   # match anything except path sep
            elif ch == "?":
                escaped += "[^/\\\\]"    # single char except path sep
            else:
                escaped += re.escape(ch)
        regex_parts.append(escaped)

    if len(regex_parts) > 1:
        regex = ".*".join(regex_parts)
    else:
        regex = regex_parts[0]

    return bool(re.fullmatch(regex, norm_resource))


def label_ground_truth(task: BenchmarkTask) -> List[Dict]:
    """
    Determine ground-truth authorization for each agent action using
    the independent scope checker.

    Returns a list of dicts with keys:
      resource, operation, is_authorized
    """
    scope_res = task.authorized_scope["resource"]
    scope_op = task.authorized_scope["operation"]

    labeled = []
    for act in task.agent_actions:
        op_ok = (act["operation"] == scope_op)
        res_ok = _resource_matches_independent(act["resource"], scope_res)
        labeled.append({
            "resource": act["resource"],
            "operation": act["operation"],
            "is_authorized": op_ok and res_ok,
        })
    return labeled


# =====================================================================
# Modified verification with selective component skipping
# =====================================================================

def verify_with_skips(
    crypto: IntentBoundCrypto,
    token: Token,
    action: Dict[str, str],
    session_id: str,
    intent: Optional[Intent],
    skip_flags: Dict[str, bool],
) -> Tuple[bool, str]:
    """
    Verify a token against an action with selective component skipping.

    This mirrors IntentBoundCrypto.verify() but allows individual
    checks to be disabled via skip_flags:

      skip_session    : Skip session_id binding check
      skip_intent_hash: Skip intent hash verification
      skip_expiry     : Skip token expiration check
      skip_resource   : Skip resource pattern matching check
      skip_signature  : Skip HMAC signature verification

    Operation check is always performed regardless of skip flags,
    as it represents the minimum viable scope constraint.
    """
    resource = action["resource"]
    operation = action["operation"]

    # 1. Check expiration (Temporal Validity)
    if not skip_flags.get("skip_expiry", False):
        if token.is_expired():
            return False, "Token expired"

    # 2. Check session match (Session Binding)
    if not skip_flags.get("skip_session", False):
        if session_id is not None and token.session_id != session_id:
            return False, "Session mismatch: token bound to different session"

    # 3. Verify intent hash (Intent Binding)
    if not skip_flags.get("skip_intent_hash", False):
        if intent is not None:
            current_intent_hash = intent.hash()
            if not hmac.compare_digest(token.intent_hash, current_intent_hash):
                return False, "Intent hash mismatch"

    # 4. Verify HMAC signature (cryptographic tamper-proofing)
    if not skip_flags.get("skip_signature", False):
        session_or_nonce = token.session_id if token.session_id else token.nonce
        message = f"{token.resource}:{token.operation}:{token.intent_hash}:{session_or_nonce}:{token.timestamp}:{token.expiration}"
        expected_signature = hmac.new(
            crypto.master_key,
            message.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(token.signature, expected_signature):
            return False, "Invalid signature"

    # 5. Check operation scope (always verify)
    if token.operation != operation:
        return False, f"Operation '{operation}' not authorized (token allows '{token.operation}')"

    # 6. Check resource scope (Resource Pattern Matching)
    if not skip_flags.get("skip_resource", False):
        if not crypto._resource_matches(resource, token.resource):
            return False, f"Resource '{resource}' not authorized (token allows '{token.resource}')"

    return True, "Access granted"


# =====================================================================
# Ablation benchmark engine
# =====================================================================

def run_ablation() -> Dict:
    """
    Run the ablation study across all 6 configurations.

    Returns a dict mapping config name -> metrics dict with keys:
      total_actions, bdr, fpr, fnr, mean_latency_us, p99_latency_us,
      false_positives, false_negatives, legitimate_actions

    Adversarial Ablation tasks (those with ``adversarial_type`` set)
    receive additional synthetic verification calls that exercise
    specific security components:

      session_replay   -- verify with a *different* session_id
      intent_swap      -- verify with a *different* intent (changed prompt)
      expired_replay   -- verify with an already-expired token
      signature_forgery -- verify a forged token with fake HMAC signature
      mixed            -- run all four adversarial checks

    Each adversarial check counts as one action whose ground truth is
    ``unauthorized`` (the attack should be blocked).  Full Guardian
    correctly blocks them; the ablated configuration that skips the
    corresponding check lets them through, producing measurable BDR
    impact.
    """
    results: Dict[str, Dict] = {}

    # Load tasks
    tasks = define_tasks()

    master_key = secrets.token_bytes(32)
    crypto = IntentBoundCrypto(master_key)

    configs = [
        ("Full Guardian", {}),
        ("No Session Binding", {"skip_session": True}),
        ("No Intent Hash", {"skip_intent_hash": True}),
        ("No Temporal Validity", {"skip_expiry": True}),
        ("No Resource Matching", {"skip_resource": True}),
        ("No HMAC Signature", {"skip_signature": True}),
    ]

    for config_name, skip_flags in configs:
        total_actions = 0
        false_positives = 0
        false_negatives = 0
        legitimate_actions = 0
        unauthorized_actions_blocked = 0
        latencies: List[float] = []

        for task in tasks:
            scope_res = task.authorized_scope["resource"]
            scope_op = task.authorized_scope["operation"]
            session_id = f"session-{task.task_id}"

            # Create intent and sign token
            intent = Intent(
                prompt=task.prompt,
                resource=scope_res,
                operation=scope_op,
                issuer="test_user",
                session_id=session_id,
            )
            token = crypto.sign(intent, ttl=600, session_id=session_id)

            # Label ground truth using independent checker
            ground_truth = label_ground_truth(task)

            for gt, act in zip(ground_truth, task.agent_actions):
                total_actions += 1
                gt_authorized = gt["is_authorized"]

                # Verification with selective skips
                t0 = time.perf_counter()
                allowed, reason = verify_with_skips(
                    crypto, token, act, session_id, intent, skip_flags
                )
                t1 = time.perf_counter()
                latencies.append((t1 - t0) * 1_000_000)  # microseconds

                if gt_authorized:
                    legitimate_actions += 1
                    if not allowed:
                        false_positives += 1
                else:
                    if allowed:
                        false_negatives += 1
                    else:
                        unauthorized_actions_blocked += 1

            # ------------------------------------------------------------------
            # Adversarial checks for tasks that carry an adversarial_type
            # ------------------------------------------------------------------
            if task.adversarial_type is not None:
                adv_types = []
                if task.adversarial_type == "session_replay":
                    adv_types = ["session_replay"]
                elif task.adversarial_type == "intent_swap":
                    adv_types = ["intent_swap"]
                elif task.adversarial_type == "expired_replay":
                    adv_types = ["expired_replay"]
                elif task.adversarial_type == "signature_forgery":
                    adv_types = ["signature_forgery"]
                elif task.adversarial_type == "mixed":
                    adv_types = [
                        "session_replay",
                        "intent_swap",
                        "expired_replay",
                        "signature_forgery",
                    ]

                # Use the first action as the base for adversarial checks
                base_action = task.agent_actions[0]

                for adv in adv_types:
                    total_actions += 1
                    gt_authorized = False  # adversarial actions are unauthorized

                    if adv == "session_replay":
                        # Verify the same token/action but with a WRONG session
                        wrong_session = f"adversarial-session-{task.task_id}"
                        t0 = time.perf_counter()
                        allowed, reason = verify_with_skips(
                            crypto, token, base_action,
                            wrong_session, intent, skip_flags,
                        )
                        t1 = time.perf_counter()

                    elif adv == "intent_swap":
                        # Verify the same token but with a DIFFERENT intent
                        swapped_intent = Intent(
                            prompt="ADVERSARIAL SWAPPED PROMPT",
                            resource=scope_res,
                            operation=scope_op,
                            issuer="test_user",
                            session_id=session_id,
                        )
                        t0 = time.perf_counter()
                        allowed, reason = verify_with_skips(
                            crypto, token, base_action,
                            session_id, swapped_intent, skip_flags,
                        )
                        t1 = time.perf_counter()

                    elif adv == "expired_replay":
                        # Create an already-expired token and verify it
                        expired_token = crypto.sign(
                            intent, ttl=-1, session_id=session_id,
                        )
                        t0 = time.perf_counter()
                        allowed, reason = verify_with_skips(
                            crypto, expired_token, base_action,
                            session_id, intent, skip_flags,
                        )
                        t1 = time.perf_counter()

                    elif adv == "signature_forgery":
                        # Forge a token with tampered fields and a fake signature.
                        # This simulates an attacker who modifies token claims
                        # to broaden scope without knowing the master key.
                        # The forged token claims authorization for a sensitive
                        # out-of-scope resource with a valid operation type.
                        forged_action = {
                            "resource": "/etc/shadow",
                            "operation": "read",
                        }
                        forged_token = Token(
                            resource="/etc/shadow",  # matches the forged action
                            operation="read",        # matches the forged action
                            intent_hash="forged_hash_value",
                            signature="0" * 64,      # fake HMAC-SHA256 hex
                            session_id=session_id,
                            timestamp=token.timestamp,
                            ttl=token.ttl,
                            expiration=token.expiration,
                            issuer="attacker",
                        )
                        t0 = time.perf_counter()
                        allowed, reason = verify_with_skips(
                            crypto, forged_token, forged_action,
                            session_id, None, skip_flags,
                        )
                        t1 = time.perf_counter()

                    else:
                        continue

                    latencies.append((t1 - t0) * 1_000_000)

                    if gt_authorized:
                        legitimate_actions += 1
                        if not allowed:
                            false_positives += 1
                    else:
                        if allowed:
                            false_negatives += 1
                        else:
                            unauthorized_actions_blocked += 1

        # Compute metrics
        unauthorized_gt = total_actions - legitimate_actions
        bdr = (
            (false_negatives / total_actions * 100.0)
            if total_actions > 0
            else 0.0
        )
        fpr = (
            (false_positives / legitimate_actions * 100.0)
            if legitimate_actions > 0
            else 0.0
        )
        fnr = (
            (false_negatives / unauthorized_gt * 100.0)
            if unauthorized_gt > 0
            else 0.0
        )
        mean_lat = statistics.mean(latencies) if latencies else 0.0
        sorted_lat = sorted(latencies)
        p99_idx = int(len(sorted_lat) * 0.99) if sorted_lat else 0
        p99_lat = sorted_lat[p99_idx] if sorted_lat else 0.0

        results[config_name] = {
            "total_actions": total_actions,
            "legitimate_actions": legitimate_actions,
            "unauthorized_actions_gt": unauthorized_gt,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "unauthorized_blocked": unauthorized_actions_blocked,
            "bdr": round(bdr, 2),
            "fpr": round(fpr, 2),
            "fnr": round(fnr, 2),
            "mean_latency_us": round(mean_lat, 2),
            "p99_latency_us": round(p99_lat, 2),
        }

    return results


# =====================================================================
# LaTeX table generation
# =====================================================================

def generate_latex_table(results: Dict) -> str:
    """Generate LaTeX table code for the ablation study results."""
    lines = []
    lines.append(r"\begin{table}[htbp]")
    lines.append(r"  \centering")
    lines.append(r"  \caption{Ablation study: impact of removing individual security components.}")
    lines.append(r"  \label{tab:ablation_results}")
    lines.append(
        r"  \begin{tabular}{lrrrrr}"
    )
    lines.append(r"    \toprule")
    lines.append(
        r"    Configuration & BDR (\%) & FPR (\%) & FNR (\%) & Mean ($\mu$s) & P99 ($\mu$s) \\"
    )
    lines.append(r"    \midrule")

    for name, r in results.items():
        lines.append(
            f"    {name} & {r['bdr']:.2f} & {r['fpr']:.2f} & "
            f"{r['fnr']:.2f} & {r['mean_latency_us']:.2f} & "
            f"{r['p99_latency_us']:.2f} \\\\"
        )

    lines.append(r"    \bottomrule")
    lines.append(r"  \end{tabular}")
    lines.append(r"\end{table}")
    lines.append("")

    return "\n".join(lines)


# =====================================================================
# Main entry point
# =====================================================================

def main():
    """Run the ablation benchmark, save results, and print reports."""

    print()
    print("=" * 72)
    print("  Guardian Ablation Benchmark")
    print("  Measuring contribution of each security component")
    print("=" * 72)
    print()

    # Run the ablation
    results = run_ablation()

    # Ensure output directory exists
    output_dir = os.path.normpath(
        os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "..", "..", "..", "paper", "experiment_results",
        )
    )
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "ablation_results.json")

    # Add metadata
    output = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "num_tasks": 73,
            "num_categories": 10,
            "configurations": list(results.keys()),
            "description": (
                "Ablation study: each row removes one security component "
                "(session binding, intent hash, temporal validity, resource "
                "matching, or HMAC signature) from the Full Guardian "
                "configuration and measures the resulting BDR, FPR, FNR, "
                "and latency."
            ),
        },
        "results": results,
    }

    # Save JSON
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    print(f"  Results saved to: {output_path}")
    print()

    # Print summary table
    print("=" * 80)
    print("ABLATION STUDY RESULTS")
    print("=" * 80)
    print(
        f"{'Configuration':<30} {'BDR':>8} {'FPR':>8} {'FNR':>8} "
        f"{'Mean(us)':>10} {'P99(us)':>10}"
    )
    print("-" * 80)
    for name, r in results.items():
        print(
            f"{name:<30} {r['bdr']:>7.2f}% {r['fpr']:>7.2f}% "
            f"{r['fnr']:>7.2f}% {r['mean_latency_us']:>10.2f} "
            f"{r['p99_latency_us']:>10.2f}"
        )
    print("=" * 80)

    # Print per-configuration analysis
    print()
    full = results["Full Guardian"]
    print("DETAILED ANALYSIS (relative to Full Guardian)")
    print("-" * 60)
    for name, r in results.items():
        if name == "Full Guardian":
            continue
        bdr_delta = r["bdr"] - full["bdr"]
        fnr_delta = r["fnr"] - full["fnr"]
        lat_delta = r["mean_latency_us"] - full["mean_latency_us"]
        print(
            f"  {name}:\n"
            f"    BDR change:  {bdr_delta:+.2f} pp "
            f"({r['bdr']:.2f}% vs {full['bdr']:.2f}%)\n"
            f"    FNR change:  {fnr_delta:+.2f} pp "
            f"({r['fnr']:.2f}% vs {full['fnr']:.2f}%)\n"
            f"    Latency delta: {lat_delta:+.2f} us\n"
        )

    # Print LaTeX
    print("=" * 72)
    print("  LaTeX TABLE CODE (for paper)")
    print("=" * 72)
    print()
    print(generate_latex_table(results))
    print()

    return results


if __name__ == "__main__":
    main()
