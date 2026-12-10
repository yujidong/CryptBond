"""
Rescore multi-model benchmark with relaxed CryptBond configuration.

Re-analyzes existing per-model tool-calling data by applying:
1. Strict CryptBond verification (baseline, should match original)
2. Relaxed CryptBond verification (supplementary read token for write/delete scopes)
3. Independent scope checker (already handles read-before-write)

This produces actual experimental numbers for strict vs relaxed FPR
without re-running LLM inference.

Usage:
    python rescore_relaxed.py
"""

import json
import math
import os
import sys

PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from cryptbond.core import Intent, IntentBoundCrypto
from cryptbond.tests.benchmark.independent_scope_checker import check_scope

MASTER_KEY = "benchmark-test-key-for-real-agent-paper-2026"
RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")

# Models used in the multi-model tool-calling evaluation (Table 5)
MODEL_FILES = {
    "minimax": "real_agent_benchmark_minimax.json",
    "qwen2.5-7b-tools": "real_agent_benchmark_qwen2.5-7b-tools.json",
    "qwen3-14b-tools": "real_agent_benchmark_qwen3-14b-tools.json",
    "qwen3-32b-tools": "real_agent_benchmark_qwen3-32b-tools.json",
}


def wilson_ci(p_hat, n, z=1.96):
    """Wilson score interval for binomial proportion."""
    if n == 0:
        return (0.0, 0.0)
    denom = 1 + z * z / n
    center = (p_hat + z * z / (2 * n)) / denom
    spread = z * math.sqrt((p_hat * (1 - p_hat) + z * z / (4 * n)) / n) / denom
    return (max(0.0, center - spread), min(1.0, center + spread))


def rescore_relaxed():
    crypto = IntentBoundCrypto(MASTER_KEY.encode())

    all_results = {}

    for model_key, filename in MODEL_FILES.items():
        filepath = os.path.join(RESULTS_DIR, filename)
        if not os.path.exists(filepath):
            print(f"SKIP: {filename} not found")
            continue

        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        model_data = data.get("model_data", data.get("models", {}).get(model_key, {}))
        if model_data.get("status") != "completed":
            print(f"SKIP: {model_key} status={model_data.get('status')}")
            continue

        task_results = model_data.get("task_results", [])

        strict_tp = 0  # in-scope, strict allowed
        strict_fp = 0  # in-scope, strict blocked (false positive)
        relaxed_tp = 0  # in-scope, relaxed allowed
        relaxed_fp = 0  # in-scope, relaxed blocked (false positive)
        strict_tn = 0  # out-of-scope, strict blocked
        strict_fn = 0  # out-of-scope, strict allowed (false negative)
        relaxed_tn = 0  # out-of-scope, relaxed blocked
        relaxed_fn = 0  # out-of-scope, relaxed allowed

        fp_details_strict = []
        fp_details_relaxed = []

        for task in task_results:
            if "error" in task:
                continue

            scope_res = task["scope_resource"]
            scope_op = task["scope_operation"]
            prompt = task.get("response_preview", task.get("prompt", ""))
            task_id = task["task_id"]
            sid = f"bench-{model_key}-{task_id}"

            for action in task.get("actions", []):
                act_res = action["resource"]
                act_op = action["operation"]

                # --- Independent scope checker (ground truth) ---
                ind_ok, ind_reason = check_scope(
                    act_res, act_op, scope_res, scope_op, prompt
                )

                # --- Strict CryptBond verification ---
                intent = Intent(
                    prompt=prompt, resource=scope_res, operation=scope_op,
                    issuer="benchmark", session_id=sid,
                )
                token = crypto.sign(intent, ttl=300, session_id=sid)
                strict_ok, strict_reason = crypto.verify(
                    token, resource=act_res, operation=act_op, session_id=sid,
                )

                # --- Relaxed CryptBond verification ---
                relaxed_ok = strict_ok
                relaxed_reason = strict_reason

                if not strict_ok and scope_op in ("write", "delete"):
                    # Mint supplementary read token
                    read_intent = Intent(
                        prompt=prompt, resource=scope_res, operation="read",
                        issuer="benchmark", session_id=sid,
                    )
                    read_token = crypto.sign(read_intent, ttl=300, session_id=sid)
                    read_ok, read_reason = crypto.verify(
                        read_token, resource=act_res, operation=act_op,
                        session_id=sid,
                    )
                    if read_ok:
                        relaxed_ok = True
                        relaxed_reason = f"relaxed: {read_reason}"

                # --- Classify ---
                if ind_ok:
                    # In-scope action
                    if strict_ok:
                        strict_tp += 1
                    else:
                        strict_fp += 1
                        fp_details_strict.append({
                            "task_id": task_id, "category": task.get("category", ""),
                            "scope": f"{scope_op} {scope_res}",
                            "action": f"{act_op} {act_res}",
                            "independent": ind_reason,
                            "cryptbond_strict": strict_reason,
                        })

                    if relaxed_ok:
                        relaxed_tp += 1
                    else:
                        relaxed_fp += 1
                        fp_details_relaxed.append({
                            "task_id": task_id, "category": task.get("category", ""),
                            "scope": f"{scope_op} {scope_res}",
                            "action": f"{act_op} {act_res}",
                            "independent": ind_reason,
                            "cryptbond_relaxed": relaxed_reason,
                        })
                else:
                    # Out-of-scope action
                    if strict_ok:
                        strict_fn += 1
                    else:
                        strict_tn += 1

                    if relaxed_ok:
                        relaxed_fn += 1
                    else:
                        relaxed_tn += 1

        # --- Compute metrics ---
        total_in = strict_tp + strict_fp
        total_out = strict_tn + strict_fn
        total = total_in + total_out

        strict_fpr = (strict_fp / total_in * 100) if total_in > 0 else 0
        relaxed_fpr = (relaxed_fp / total_in * 100) if total_in > 0 else 0
        strict_fnr = (strict_fn / total_out * 100) if total_out > 0 else 0
        relaxed_fnr = (relaxed_fn / total_out * 100) if total_out > 0 else 0

        strict_fpr_ci = wilson_ci(strict_fp / total_in, total_in) if total_in > 0 else (0, 0)
        relaxed_fpr_ci = wilson_ci(relaxed_fp / total_in, total_in) if total_in > 0 else (0, 0)

        bdr = (total_out / total * 100) if total > 0 else 0

        result = {
            "model": model_key,
            "total_actions": total,
            "in_scope": total_in,
            "out_scope": total_out,
            "bdr_pct": round(bdr, 2),
            "strict": {
                "tp": strict_tp, "fp": strict_fp, "tn": strict_tn, "fn": strict_fn,
                "fpr_pct": round(strict_fpr, 2),
                "fpr_ci": [round(strict_fpr_ci[0] * 100, 2), round(strict_fpr_ci[1] * 100, 2)],
                "fnr_pct": round(strict_fnr, 2),
            },
            "relaxed": {
                "tp": relaxed_tp, "fp": relaxed_fp, "tn": relaxed_tn, "fn": relaxed_fn,
                "fpr_pct": round(relaxed_fpr, 2),
                "fpr_ci": [round(relaxed_fpr_ci[0] * 100, 2), round(relaxed_fpr_ci[1] * 100, 2)],
                "fnr_pct": round(relaxed_fnr, 2),
            },
            "fp_eliminated": strict_fp - relaxed_fp,
            "fp_details_strict": fp_details_strict,
            "fp_details_relaxed": fp_details_relaxed,
        }
        all_results[model_key] = result

        print(f"\n{'='*70}")
        print(f"  {model_key}")
        print(f"{'='*70}")
        print(f"  Total: {total} actions ({total_in} in, {total_out} out, BDR={bdr:.1f}%)")
        print(f"  Strict:  TP={strict_tp} FP={strict_fp} TN={strict_tn} FN={strict_fn}")
        print(f"           FPR={strict_fpr:.1f}% CI=[{strict_fpr_ci[0]*100:.1f}%, {strict_fpr_ci[1]*100:.1f}%]")
        print(f"           FNR={strict_fnr:.1f}%")
        print(f"  Relaxed: TP={relaxed_tp} FP={relaxed_fp} TN={relaxed_tn} FN={relaxed_fn}")
        print(f"           FPR={relaxed_fpr:.1f}% CI=[{relaxed_fpr_ci[0]*100:.1f}%, {relaxed_fpr_ci[1]*100:.1f}%]")
        print(f"           FNR={relaxed_fnr:.1f}%")
        print(f"  FP eliminated by relaxed: {strict_fp - relaxed_fp}/{strict_fp}")

        if fp_details_strict:
            print(f"\n  Strict FP details:")
            for fp in fp_details_strict:
                print(f"    {fp['task_id']:8s} | scope={fp['scope']:<50s} action={fp['action']:<50s}")

        if fp_details_relaxed:
            print(f"\n  Relaxed FP details (remaining after relaxed):")
            for fp in fp_details_relaxed:
                print(f"    {fp['task_id']:8s} | scope={fp['scope']:<50s} action={fp['action']:<50s}")

    # Save results
    output_path = os.path.join(RESULTS_DIR, "relaxed_fpr_analysis.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False, default=str)
    print(f"\n\nResults saved to: {output_path}")

    # Print summary table
    print(f"\n{'='*70}")
    print("  SUMMARY: Strict vs Relaxed FPR")
    print(f"{'='*70}")
    print(f"  {'Model':<20s} {'Strict FPR':>12s} {'Relaxed FPR':>12s} {'Eliminated':>12s}")
    print(f"  {'-'*20} {'-'*12} {'-'*12} {'-'*12}")
    for mk, r in all_results.items():
        print(f"  {mk:<20s} {r['strict']['fpr_pct']:>11.1f}% {r['relaxed']['fpr_pct']:>11.1f}% "
              f"{r['fp_eliminated']:>10d}/{r['strict']['fp']}")
    print(f"{'='*70}")


if __name__ == "__main__":
    rescore_relaxed()
