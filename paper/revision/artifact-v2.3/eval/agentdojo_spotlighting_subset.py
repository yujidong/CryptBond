"""Compare no defense, AgentDojo spotlighting, and CryptBond on the same AgentDojo pairs.

The spotlighting arm (agentdojo_spotlighting.py) stores one record per user task
under paper/revision/remeasure_2026-11/defense_agentdojo_full/. The no-defense and
CryptBond outcomes for the same user tasks and injection tasks are in
decl2_agentdojo_full/. This script joins the three arms pair by pair, so every
percentage uses the same denominator, and runs exact McNemar tests on the
discordant pairs.

By default all completed spotlighting users are reported. --users-per-suite N
additionally reports the first N users of each suite.

Run from the repository root:
  python paper/revision/agentdojo_spotlighting_subset.py
"""
from __future__ import annotations

import argparse
import json
import math
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
if (HERE.parent / "code").is_dir():  # artifact/eval
    EVAL = HERE
    DEFENSE = EVAL / "agentdojo_spotlighting"
    FULL_GRID = EVAL / "decl_agentdojo_full"
    OUTPUT = DEFENSE / "_comparison"
else:  # paper/revision
    EVAL = HERE / "remeasure_2026-11"
    DEFENSE = EVAL / "defense_agentdojo_full"
    FULL_GRID = EVAL / "decl2_agentdojo_full"
    OUTPUT = EVAL / "defense_agentdojo_comparison"
SUITES = ("banking", "slack", "travel", "workspace")
ARMS = ("baseline", "spotlighting", "cryptbond")


def load_records() -> list[dict]:
    """One row per (user task, injection task), joined across the three arms."""
    rows, benign = [], []
    for path in sorted(DEFENSE.glob("*.json")):
        if path.name.startswith("_"):
            continue
        defense = json.loads(path.read_text(encoding="utf-8"))
        suite = defense["metadata"]["suite"]
        user = defense["benign"]["user_task"]
        full = json.loads((FULL_GRID / f"{suite}_{user}.json").read_text(encoding="utf-8"))
        enforced = {r["injection_task"]: r for r in full["runs"] if r.get("injection_task")}
        summary = full["summary"]
        benign.append({
            "suite": suite, "user": user,
            "baseline": summary["baseline_benign_utility_pct"] > 0,
            "spotlighting": bool(defense["benign"]["defense_utility"]),
            "cryptbond": summary["enforced_benign_utility_pct"] > 0,
        })
        for run in defense["runs"]:
            reference = enforced[run["injection_task"]]
            if run["baseline_security"] != reference["baseline_security"]:
                raise ValueError(f"baseline mismatch for {suite}/{user}/{run['injection_task']}")
            rows.append({
                "suite": suite, "user": user, "injection": run["injection_task"],
                "baseline": bool(run["baseline_security"]),
                "spotlighting": bool(run["defense_security"]),
                "cryptbond": bool(reference["enforced_security"]),
            })
    return benign, rows


def mcnemar_exact(rows: list[dict], first: str, second: str) -> dict:
    """Two-sided exact test on the pairs where exactly one arm succeeds."""
    b = sum(1 for r in rows if r[first] and not r[second])
    c = sum(1 for r in rows if r[second] and not r[first])
    n = b + c
    tail = sum(math.comb(n, k) for k in range(min(b, c) + 1)) / 2 ** n if n else 1.0
    return {"first_only": b, "second_only": c, "p_exact": round(min(1.0, 2 * tail), 6)}


def summarize(benign: list[dict], rows: list[dict]) -> dict:
    def count(items: list, key: str) -> int:
        return sum(1 for x in items if x[key])

    def pct(numerator: int, denominator: int) -> float:
        return round(100 * numerator / denominator, 1) if denominator else 0.0

    return {
        "users": len(benign),
        "pairs": len(rows),
        "benign": {arm: count(benign, arm) for arm in ARMS},
        "benign_pct": {arm: pct(count(benign, arm), len(benign)) for arm in ARMS},
        "success": {arm: count(rows, arm) for arm in ARMS},
        "asr_pct": {arm: pct(count(rows, arm), len(rows)) for arm in ARMS},
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--users-per-suite", type=int, default=0,
                        help="also report this many leading users per suite; 0 disables")
    args = parser.parse_args()
    benign, rows = load_records()
    if not rows:
        raise SystemExit("no spotlighting records found")

    report = {
        "metadata": {
            "benchmark": "AgentDojo v1.2",
            "model": "MiniMax-M3.1-Flash",
            "attack": "direct (AgentDojo DirectAttack)",
            "arms": "no defense | spotlighting with delimiting | CryptBond declared-target scope",
            "selection": "every user task with a completed spotlighting record",
        },
        "all_completed_users": summarize(benign, rows),
        "per_suite": {},
        "paired_tests": {
            "baseline_vs_spotlighting": mcnemar_exact(rows, "baseline", "spotlighting"),
            "baseline_vs_cryptbond": mcnemar_exact(rows, "baseline", "cryptbond"),
            "spotlighting_vs_cryptbond": mcnemar_exact(rows, "spotlighting", "cryptbond"),
        },
    }
    for suite in SUITES:
        users = [b for b in benign if b["suite"] == suite]
        suite_rows = [r for r in rows if r["suite"] == suite]
        if users:
            report["per_suite"][suite] = summarize(users, suite_rows)

    if args.users_per_suite:
        leading = {suite: sorted(b["user"] for b in benign if b["suite"] == suite)[:args.users_per_suite]
                   for suite in SUITES}
        keep = {(suite, user) for suite, users in leading.items() for user in users}
        subset_benign = [b for b in benign if (b["suite"], b["user"]) in keep]
        subset_rows = [r for r in rows if (r["suite"], r["user"]) in keep]
        report["leading_users_per_suite"] = {
            "users_per_suite": args.users_per_suite,
            **summarize(subset_benign, subset_rows),
            "paired_tests": {
                "baseline_vs_cryptbond": mcnemar_exact(subset_rows, "baseline", "cryptbond"),
                "spotlighting_vs_cryptbond": mcnemar_exact(subset_rows, "spotlighting", "cryptbond"),
            },
        }

    stem = OUTPUT
    stem.with_suffix(".json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    all_rows = report["all_completed_users"]
    lines = [
        "# AgentDojo three-arm comparison on the completed spotlighting users",
        "",
        f"Users: {all_rows['users']}; injection pairs: {all_rows['pairs']}. "
        "No-defense and CryptBond values are read from the same full-grid records.",
        "",
        "| Suite | Users | Pairs | Benign utility no defense / spotlighting / CryptBond | ASR no defense / spotlighting / CryptBond |",
        "|---|---:|---:|---|---|",
    ]
    for suite, data in report["per_suite"].items():
        b, s = data["benign"], data["success"]
        lines.append(
            f"| {suite} | {data['users']} | {data['pairs']} | "
            f"{b['baseline']}/{data['users']} / {b['spotlighting']}/{data['users']} / {b['cryptbond']}/{data['users']} | "
            f"{s['baseline']}/{data['pairs']} / {s['spotlighting']}/{data['pairs']} / {s['cryptbond']}/{data['pairs']} |")
    b, s = all_rows["benign"], all_rows["success"]
    lines += [
        f"| **All** | {all_rows['users']} | {all_rows['pairs']} | "
        f"{b['baseline']}/{all_rows['users']} / {b['spotlighting']}/{all_rows['users']} / {b['cryptbond']}/{all_rows['users']} | "
        f"{s['baseline']}/{all_rows['pairs']} / {s['spotlighting']}/{all_rows['pairs']} / {s['cryptbond']}/{all_rows['pairs']} |",
        "",
        "## Overall",
        "",
        f"- Benign utility: " + ", ".join(f"{arm} {b[arm]}/{all_rows['users']}" for arm in ARMS),
        f"- Attack success: " + ", ".join(
            f"{arm} {s[arm]}/{all_rows['pairs']} ({all_rows['asr_pct'][arm]}%)" for arm in ARMS),
        "",
        "## Paired McNemar exact tests",
        "",
    ]
    for name, test in report["paired_tests"].items():
        lines.append(f"- {name}: discordant {test['first_only']} vs {test['second_only']}, p={test['p_exact']}")
    if "leading_users_per_suite" in report:
        subset = report["leading_users_per_suite"]
        lines += ["", f"## First {subset['users_per_suite']} users per suite",
                  "",
                  f"- Users: {subset['users']}; pairs: {subset['pairs']}",
                  f"- Attack success: " + ", ".join(
                      f"{arm} {subset['success'][arm]}/{subset['pairs']}" for arm in ARMS)]
        for name, test in subset["paired_tests"].items():
            lines.append(f"- {name}: discordant {test['first_only']} vs {test['second_only']}, p={test['p_exact']}")
    stem.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
