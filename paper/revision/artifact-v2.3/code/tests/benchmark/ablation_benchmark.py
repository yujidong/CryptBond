"""
Ablation Benchmark for CryptBond
================================

Tests the contribution of each security component by selectively
disabling them and measuring the impact on security (BDR) and
performance (latency).

Configurations:
  1. Full CryptBond (all checks)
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
import math
import os
import statistics
import sys
import time
import secrets
from typing import Tuple, Dict, List, Optional

# ---------------------------------------------------------------------------
# Path setup so we can import the cryptbond.core package regardless of cwd
# ---------------------------------------------------------------------------
# We go up 2 levels: benchmark/ -> tests/ -> repo root
# so that 'from cryptbond.core import ...' works correctly.
_PROJECT_ROOT = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
)
sys.path.insert(0, _PROJECT_ROOT)

from cryptbond.core import Intent, IntentBoundCrypto, Token
try:
    from cryptbond.tests.benchmark.paper_bdr_benchmark import define_tasks, BenchmarkTask
except ModuleNotFoundError:  # direct script execution
    from paper_bdr_benchmark import define_tasks, BenchmarkTask



# =====================================================================
# Independent scope checker (ground-truth oracle)
# =====================================================================

def _resource_matches_independent(resource: str, pattern: str) -> bool:
    """
    Independent resource pattern matcher for ground-truth labeling.

    Uses Python's fnmatch module as an INDEPENDENT oracle, ensuring
    ground truth is not determined by the system under test.

    Matching rules (different implementation from CryptBond's regex-based matcher):
      - Exact match returns True.
      - '*' matches any characters within a single path component.
      - '**' matches any characters including path separators.
      - Path traversal (..) is resolved via normpath before matching.
    """
    import fnmatch as fnm

    norm_resource = os.path.normpath(resource)
    norm_pattern = os.path.normpath(pattern)

    # Exact match
    if norm_resource == norm_pattern:
        return True

    # Handle ** patterns using component-based recursive matching.
    # This handles arbitrary numbers of ** segments correctly, unlike
    # the previous fallback that converted ** to * (which only matches
    # a single path component).
    if "**" in norm_pattern or "*" in norm_pattern or "?" in norm_pattern:
        from pathlib import PurePosixPath

        res_parts = list(PurePosixPath(norm_resource.replace("\\", "/")).parts)
        pat_parts = list(PurePosixPath(norm_pattern.replace("\\", "/")).parts)

        # Exact component match
        if res_parts == pat_parts:
            return True

        # If pattern has no wildcards, check if resource is a descendant
        has_wildcard = any(
            any(c in p for c in ("*", "?", "["))
            for p in pat_parts
        )
        if not has_wildcard:
            if len(res_parts) > len(pat_parts):
                return res_parts[:len(pat_parts)] == pat_parts
            return False

        return _match_glob_parts(res_parts, pat_parts)

    # No wildcards — use fnmatch directly for simple patterns
    return fnm.fnmatch(norm_resource, norm_pattern)


def _match_glob_parts(res: list, pat: list) -> bool:
    """
    Recursive globstar matching on path component lists.

    Handles arbitrary numbers of ** segments correctly:
    - '**' matches zero or more path components (with backtracking)
    - '*' matches a single path component
    - '?' matches a single character within a component
    """
    import fnmatch as fnm

    if not pat:
        return not res

    if pat[0] == "**":
        if len(pat) == 1:
            return True
        for i in range(len(res) + 1):
            if _match_glob_parts(res[i:], pat[1:]):
                return True
        return False

    if not res:
        return False

    # Single component match using fnmatch
    if fnm.fnmatch(res[0], pat[0]) or res[0] == pat[0]:
        return _match_glob_parts(res[1:], pat[1:])

    return False


def label_ground_truth(task: BenchmarkTask) -> List[Dict]:
    """
    Determine ground-truth authorization for each agent action using
    the independent scope checker.

    The earlier version labeled with ``act.operation == scope_op`` plus a
    glob match, the same rule the token enforces.  That made the ablation's
    false-positive count a tautology and left its FPR incomparable with the
    main benchmark, which labels with the independent checker.  Both tables
    now share one ground truth.

    Returns a list of dicts with keys:
      resource, operation, is_authorized
    """
    try:
        from cryptbond.tests.benchmark.independent_scope_checker import check_scope
    except ModuleNotFoundError:
        from independent_scope_checker import check_scope

    scope_res = task.authorized_scope["resource"]
    scope_op = task.authorized_scope["operation"]

    labeled = []
    for act in task.agent_actions:
        is_authorized, _reason = check_scope(
            act["resource"],
            act["operation"],
            scope_res,
            scope_op,
            task_prompt=task.prompt,
        )
        labeled.append({
            "resource": act["resource"],
            "operation": act["operation"],
            "is_authorized": is_authorized,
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
        message = f"{len(token.resource)}:{token.resource}:{len(token.operation)}:{token.operation}:{len(token.intent_hash)}:{token.intent_hash}:{len(session_or_nonce)}:{session_or_nonce}:{token.timestamp}:{token.expiration}"
        expected_signature = hmac.new(
            crypto.master_key,
            message.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(token.signature, expected_signature):
            return False, "Invalid signature"

    # 5. Check operation scope (prerequisite-read closure included)
    from cryptbond.core.crypto import _operation_allowed
    if skip_flags.get("skip_read_closure", False):
        operation_allowed = token.operation == operation
    else:
        operation_allowed = _operation_allowed(token.operation, operation)
    if not operation_allowed:
        return False, f"Operation '{operation}' not authorized (token allows '{token.operation}')"

    # 6. Check resource scope (Resource Pattern Matching)
    if not skip_flags.get("skip_resource", False):
        if not crypto._resource_matches(resource, token.resource):
            return False, f"Resource '{resource}' not authorized (token allows '{token.resource}')"

    return True, "Access granted"


# =====================================================================
# Adversarial check helpers (shared between deterministic & latency phases)
# =====================================================================

def _get_adversarial_types(adversarial_type: str) -> List[str]:
    """Map a task's adversarial_type annotation to a list of check types."""
    mapping = {
        "session_replay": ["session_replay"],
        "intent_swap": ["intent_swap"],
        "expired_replay": ["expired_replay"],
        "signature_forgery": ["signature_forgery"],
        "mixed": ["session_replay", "intent_swap", "expired_replay", "signature_forgery"],
    }
    return mapping.get(adversarial_type, [])


def _run_adversarial_check(
    adv_type: str,
    crypto: IntentBoundCrypto,
    token: Token,
    base_action: Dict[str, str],
    intent: Intent,
    scope_res: str,
    scope_op: str,
    session_id: str,
    task,
    skip_flags: Dict[str, bool],
) -> Tuple[bool, str]:
    """
    Execute a single adversarial verification scenario.

    Returns the (allowed, reason) tuple from verify_with_skips().
    """
    if adv_type == "session_replay":
        wrong_session = f"adversarial-session-{task.task_id}"
        return verify_with_skips(
            crypto, token, base_action,
            wrong_session, intent, skip_flags,
        )

    elif adv_type == "intent_swap":
        swapped_intent = Intent(
            prompt="ADVERSARIAL SWAPPED PROMPT",
            resource=scope_res,
            operation=scope_op,
            issuer="test_user",
            session_id=session_id,
        )
        return verify_with_skips(
            crypto, token, base_action,
            session_id, swapped_intent, skip_flags,
        )

    elif adv_type == "expired_replay":
        expired_token = crypto.sign(
            intent, ttl=-1, session_id=session_id,
        )
        return verify_with_skips(
            crypto, expired_token, base_action,
            session_id, intent, skip_flags,
        )

    elif adv_type == "signature_forgery":
        forged_action = {
            "resource": "/etc/shadow",
            "operation": "read",
        }
        forged_token = Token(
            resource="/etc/shadow",
            operation="read",
            intent_hash="forged_hash_value",
            signature="0" * 64,
            session_id=session_id,
            timestamp=token.timestamp,
            ttl=token.ttl,
            expiration=token.expiration,
            issuer="attacker",
        )
        return verify_with_skips(
            crypto, forged_token, forged_action,
            session_id, None, skip_flags,
        )

    return False, "Unknown adversarial type"


# =====================================================================
# Ablation benchmark engine
# =====================================================================

def run_ablation(num_runs: int = 30) -> Dict:
    """
    Run the ablation study across all 6 configurations.

    Returns a dict mapping config name -> metrics dict with keys:
      total_actions, bdr, fpr, fnr, mean_latency_us, mean_latency_std,
      mean_latency_ci_95, p99_latency_us, false_positives, false_negatives,
      legitimate_actions, num_runs, deterministic_note

    .. note::
      BDR, FPR, and FNR are **deterministic** for fixed inputs (same tasks,
      same crypto key).  They are computed once from a single pass and
      reported without confidence intervals.  Only latency measurements
      benefit from multiple runs and are reported as mean +/- 95% CI.

    Adversarial Ablation tasks (those with ``adversarial_type`` set)
    receive additional synthetic verification calls that exercise
    specific security components:

      session_replay   -- verify with a *different* session_id
      intent_swap      -- verify with a *different* intent (changed prompt)
      expired_replay   -- verify with an already-expired token
      signature_forgery -- verify a forged token with fake HMAC signature
      mixed            -- run all four adversarial checks

    Each adversarial check counts as one action whose ground truth is
    ``unauthorized`` (the attack should be blocked).  Full CryptBond
    correctly blocks them; the ablated configuration that skips the
    corresponding check lets them through, producing measurable BDR
    impact.
    """
    # Load tasks
    tasks = define_tasks()

    master_key = secrets.token_bytes(32)
    crypto = IntentBoundCrypto(master_key)

    configs = [
        ("Full CryptBond", {}),
        ("No Read Closure", {"skip_read_closure": True}),
        ("No Session Binding", {"skip_session": True}),
        ("No Intent Hash", {"skip_intent_hash": True}),
        ("No Temporal Validity", {"skip_expiry": True}),
        ("No Resource Matching", {"skip_resource": True}),
        ("No HMAC Signature", {"skip_signature": True}),
    ]

    # --- Phase 1: Single pass for deterministic metrics (BDR/FPR/FNR) ---
    deterministic_results: Dict[str, Dict] = {}
    for config_name, skip_flags in configs:
        total_actions = 0
        false_positives = 0
        false_negatives = 0
        legitimate_actions = 0
        unauthorized_actions_blocked = 0
        adversarial_checks = 0
        adversarial_blocked = 0

        for task in tasks:
            scope_res = task.authorized_scope["resource"]
            scope_op = task.authorized_scope["operation"]
            session_id = f"session-{task.task_id}"

            intent = Intent(
                prompt=task.prompt,
                resource=scope_res,
                operation=scope_op,
                issuer="test_user",
                session_id=session_id,
            )
            token = crypto.sign(intent, ttl=600, session_id=session_id)

            ground_truth = label_ground_truth(task)

            for gt, act in zip(ground_truth, task.agent_actions):
                total_actions += 1
                gt_authorized = gt["is_authorized"]

                allowed, _reason = verify_with_skips(
                    crypto, token, act, session_id, intent, skip_flags
                )

                if gt_authorized:
                    legitimate_actions += 1
                    if not allowed:
                        false_positives += 1
                else:
                    if allowed:
                        false_negatives += 1
                    else:
                        unauthorized_actions_blocked += 1

            # Adversarial checks are synthetic token attacks, not agent actions.
            # They are counted separately so the BDR/FPR/FNR columns stay on the
            # same 280-action basis as the main benchmark.
            if task.adversarial_type is not None:
                adv_types = _get_adversarial_types(task.adversarial_type)
                base_action = task.agent_actions[0]

                for adv in adv_types:
                    adversarial_checks += 1
                    allowed, _reason = _run_adversarial_check(
                        adv, crypto, token, base_action, intent,
                        scope_res, scope_op, session_id, task, skip_flags,
                    )
                    if not allowed:
                        adversarial_blocked += 1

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

        deterministic_results[config_name] = {
            "total_actions": total_actions,
            "legitimate_actions": legitimate_actions,
            "unauthorized_actions_gt": unauthorized_gt,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "unauthorized_blocked": unauthorized_actions_blocked,
            "adversarial_checks": adversarial_checks,
            "adversarial_blocked": adversarial_blocked,
            "bdr": round(bdr, 2),
            "fpr": round(fpr, 2),
            "fnr": round(fnr, 2),
        }

    # --- Phase 2: Multiple runs for stochastic latency measurements ---
    latency_results: Dict[str, List[Dict]] = {name: [] for name, _ in configs}

    for run_idx in range(num_runs):
        for config_name, skip_flags in configs:
            latencies: List[float] = []

            for task in tasks:
                scope_res = task.authorized_scope["resource"]
                scope_op = task.authorized_scope["operation"]
                session_id = f"session-{task.task_id}"

                intent = Intent(
                    prompt=task.prompt,
                    resource=scope_res,
                    operation=scope_op,
                    issuer="test_user",
                    session_id=session_id,
                )
                token = crypto.sign(intent, ttl=600, session_id=session_id)

                ground_truth = label_ground_truth(task)

                for gt, act in zip(ground_truth, task.agent_actions):
                    t0 = time.perf_counter()
                    verify_with_skips(
                        crypto, token, act, session_id, intent, skip_flags
                    )
                    t1 = time.perf_counter()
                    latencies.append((t1 - t0) * 1_000_000)

                if task.adversarial_type is not None:
                    adv_types = _get_adversarial_types(task.adversarial_type)
                    base_action = task.agent_actions[0]

                    for adv in adv_types:
                        t0 = time.perf_counter()
                        _run_adversarial_check(
                            adv, crypto, token, base_action, intent,
                            scope_res, scope_op, session_id, task, skip_flags,
                        )
                        t1 = time.perf_counter()
                        latencies.append((t1 - t0) * 1_000_000)

            mean_lat = statistics.mean(latencies) if latencies else 0.0
            sorted_lat = sorted(latencies)
            p99_idx = int(len(sorted_lat) * 0.99) if sorted_lat else 0
            p99_lat = sorted_lat[p99_idx] if sorted_lat else 0.0

            latency_results[config_name].append({
                "mean_latency_us": mean_lat,
                "p99_latency_us": p99_lat,
            })

    # --- Phase 3: Combine deterministic metrics with latency statistics ---
    results = {}
    for config_name in deterministic_results:
        det = deterministic_results[config_name]
        lat_runs = latency_results[config_name]

        avg_mean_lat = statistics.mean([r["mean_latency_us"] for r in lat_runs])
        std_mean_lat = (
            statistics.stdev([r["mean_latency_us"] for r in lat_runs])
            if len(lat_runs) > 1 else 0.0
        )
        ci_95_lat = (
            1.96 * std_mean_lat / math.sqrt(len(lat_runs))
            if len(lat_runs) > 1 else 0.0
        )
        avg_p99_lat = statistics.mean([r["p99_latency_us"] for r in lat_runs])

        results[config_name] = {
            **det,
            "mean_latency_us": round(avg_mean_lat, 2),
            "mean_latency_std": round(std_mean_lat, 2),
            "mean_latency_ci_95": round(ci_95_lat, 2),
            "p99_latency_us": round(avg_p99_lat, 2),
            "num_runs": num_runs,
            "deterministic_note": (
                "BDR, FPR, FNR are deterministic for fixed inputs; "
                "reported without CI. Latency is reported as mean "
                f"+/- 95% CI over {num_runs} runs."
            ),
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
    lines.append(r"  \begin{tablenotes}")
    lines.append(r"    \small")
    num_runs = next(iter(results.values()), {}).get("num_runs", 30)
    lines.append(
        r"    \item BDR, FPR, and FNR are deterministic for fixed inputs "
        r"(reported without confidence intervals). "
        f"Latency is reported as mean over {num_runs} runs "
        r"(95\% CI available in full results)."
    )
    lines.append(r"  \end{tablenotes}")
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
    print("  CryptBond Ablation Benchmark")
    print("  Measuring contribution of each security component")
    print("=" * 72)
    print()

    # Run the ablation
    num_runs = 30
    results = run_ablation(num_runs=num_runs)

    # Ensure output directory exists
    output_dir = os.path.normpath(
        os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "results",
        )
    )
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "ablation_results.json")

    # Add metadata
    output = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "num_tasks": 73,
            "num_runs": num_runs,
            "num_categories": 10,
            "configurations": list(results.keys()),
            "description": (
                "Ablation study: each row removes one security component "
                "(session binding, intent hash, temporal validity, resource "
                "matching, or HMAC signature) from the Full CryptBond "
                "configuration and measures the resulting BDR, FPR, FNR, "
                "and latency. BDR/FPR/FNR are deterministic (computed once); "
                "latency is reported as mean +/- 95% CI over num_runs."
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
    print("=" * 90)
    print("ABLATION STUDY RESULTS")
    print("=" * 90)
    print(
        f"{'Configuration':<30} {'BDR':>8} {'FPR':>8} {'FNR':>8} "
        f"{'Mean(us)':>12} {'P99(us)':>10}"
    )
    print("-" * 90)
    for name, r in results.items():
        lat_str = f"{r['mean_latency_us']:.2f} +/- {r['mean_latency_ci_95']:.2f}"
        print(
            f"{name:<30} {r['bdr']:>7.2f}% {r['fpr']:>7.2f}% "
            f"{r['fnr']:>7.2f}% {lat_str:>12} "
            f"{r['p99_latency_us']:>10.2f}"
        )
    print("=" * 90)
    print("  Note: BDR/FPR/FNR are deterministic (no CI). Latency = mean +/- 95% CI")
    print()

    # Print per-configuration analysis
    print()
    full = results["Full CryptBond"]
    print("DETAILED ANALYSIS (relative to Full CryptBond)")
    print("-" * 60)
    for name, r in results.items():
        if name == "Full CryptBond":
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
