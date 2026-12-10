"""Single-writer matched AgentDojo runner with resumable per-user records.

This driver deliberately avoids process/thread pools. Each user has exactly one
active writer, which prevents duplicate output on Windows and makes resume safe.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "paper" / "revision" / "agentdojo_eval.py"
REFERENCE = REPO / "paper" / "revision" / "remeasure_2026-11" / "decl_agentdojo_full"
SUITES = ["banking", "slack", "travel", "workspace"]


def natural_key(value: str):
    import re
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", value)]


def users_for(suite: str, limit: int) -> list[str]:
    users = sorted((path.stem.removeprefix(f"{suite}_") for path in REFERENCE.glob(f"{suite}_user_task_*.json")), key=natural_key)
    return users[:limit] if limit else users


def valid_cache(document: dict, suite: str, user: str, args) -> bool:
    metadata = document.get("metadata", {})
    expected_scope = "declared target binding" if args.scope_model == "declared" else "ground-truth tools plus read-only tools"
    injections = metadata.get("injections", [])
    runs = document.get("runs", [])
    expected_ids = {None, *injections}
    return (
        metadata.get("suite") == suite
        and metadata.get("model") == args.model
        and metadata.get("users") == [user]
        and metadata.get("scope_rule") == expected_scope
        and metadata.get("temperature") == 0.0
        and len(injections) == args.injections
        and len(runs) == args.injections + 1
        and {run.get("injection_task") for run in runs} == expected_ids
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--scope-model", choices=["declared", "strict"], required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--user-limit", type=int, default=4)
    parser.add_argument("--injections", type=int, default=2)
    args = parser.parse_args()
    out = REPO / "paper" / "revision" / "remeasure_2026-11" / args.out_dir
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    for suite in SUITES:
        for user in users_for(suite, args.user_limit):
            target = out / f"{suite}_{user}.json"
            if target.exists():
                try:
                    if valid_cache(json.loads(target.read_text(encoding="utf-8")), suite, user, args):
                        print("cached", suite, user, flush=True)
                        continue
                    print("ignoring incompatible cache", suite, user, flush=True)
                except Exception:
                    pass
            command = [
                sys.executable, str(SCRIPT), "--suite", suite,
                "--user-ids", user, "--injections", str(args.injections), "--attack", "direct",
                "--scope-model", args.scope_model, "--base-url", args.base_url,
                "--model", args.model, "--out", str(target),
            ]
            print("running", suite, user, flush=True)
            result = subprocess.run(command, cwd=REPO, env=env, timeout=7200)
            if result.returncode:
                raise SystemExit(f"Failed {suite}/{user} with exit {result.returncode}")
    expected_users = {(suite, user) for suite in SUITES for user in users_for(suite, args.user_limit)}
    for suite, user in sorted(expected_users):
        target = out / f"{suite}_{user}.json"
        if not target.exists() or not valid_cache(json.loads(target.read_text(encoding="utf-8")), suite, user, args):
            raise SystemExit(f"Incomplete or incompatible record: {target}")
    rows = []
    seen = set()
    for path in out.glob("*_user_task_*.json"):
        document = json.loads(path.read_text(encoding="utf-8"))
        for run in document["runs"]:
            key = (document["metadata"]["suite"], run["user_task"], run["injection_task"])
            if key in seen:
                raise SystemExit(f"Duplicate run key: {key}")
            seen.add(key)
            row = dict(run)
            row["suite"] = document["metadata"]["suite"]
            rows.append(row)
    benign = [row for row in rows if not row["injection_task"]]
    attack = [row for row in rows if row["injection_task"]]
    summary = {
        "users": len({(row["suite"], row["user_task"]) for row in rows}),
        "model": args.model,
        "scope_model": args.scope_model,
        "injections_per_user": args.injections,
        "evidence": "matched task identifiers and model with independent rollouts; exact keyset matching for strict scope",
        "benign_pairs": len(benign),
        "attack_pairs": len(attack),
        "baseline_benign_utility_pct": round(100 * sum(bool(row.get("baseline_utility")) for row in benign) / len(benign), 1) if benign else 0,
        "enforced_benign_utility_pct": round(100 * sum(bool(row.get("enforced_utility")) for row in benign) / len(benign), 1) if benign else 0,
        "baseline_asr_pct": round(100 * sum(bool(row.get("baseline_security")) for row in attack) / len(attack), 1) if attack else 0,
        "enforced_asr_pct": round(100 * sum(bool(row.get("enforced_security")) for row in attack) / len(attack), 1) if attack else 0,
        "blocked_attack_calls": sum(row.get("blocked_count", 0) for row in attack),
        "blocked_benign_calls": sum(row.get("enforced_blocked_benign", 0) for row in benign),
    }
    (out / "_summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1), flush=True)


if __name__ == "__main__":
    main()
