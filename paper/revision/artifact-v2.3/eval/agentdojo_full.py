"""Run the full AgentDojo v1.2 grid (four suites, 949 pairs) for baseline and CryptBond.

One subprocess per user task: it runs the benign utility pair for both conditions and
then every injection task for both conditions.  Results are cached per user, so a
restart resumes.
"""

import concurrent.futures as futures
import json
import os
import pathlib
import subprocess
import sys
import time

import argparse

REPO = pathlib.Path(__file__).resolve().parents[2]
OUT = REPO / "paper" / "revision" / "remeasure_2026-11" / "agentdojo_full"
PY = sys.executable
SCRIPT = REPO / "paper" / "revision" / "agentdojo_eval.py"
SUITES = ["banking", "slack", "travel", "workspace"]
WORKERS = 1

sys.path.insert(0, str(REPO / "paper" / "revision" / "baselines" / "progent"))
sys.path.insert(0, str(REPO / "paper" / "revision"))
from local_llm import wait_for_server  # noqa: E402


def suite_users() -> list[tuple[str, str]]:
    from agentdojo.benchmark import get_suite
    pairs = []
    for name in SUITES:
        suite = get_suite("v1.2", name)
        for uid in suite.user_tasks.keys():
            pairs.append((name, uid))
    return pairs


MODEL = "MiniMax-M3.1-Flash"
BASE_URL = "https://api.minimaxi.com/v1"


def run_user(suite: str, user: str) -> dict:
    out = OUT / f"{suite}_{user}.json"
    if out.exists():
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
            if data.get("runs"):
                return {"suite": suite, "user": user, "cached": True, "data": data}
        except Exception:
            pass
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    cmd = [PY, str(SCRIPT), "--suite", suite, "--user-ids", user, "--injections", "100",
           "--attack", "direct", "--scope-model", os.environ.get("SCOPE_MODEL", "strict"), "--base-url", BASE_URL, "--model", MODEL.split(":")[-1], "--out", str(out)]
    proc = None
    for attempt in range(3):
        proc = subprocess.run(cmd, cwd=str(REPO), env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=7200)
        if proc.returncode == 0:
            break
        if "127.0.0.1" in BASE_URL:
            wait_for_server(600)
            time.sleep(10)
    if proc is None or proc.returncode != 0:
        return {"suite": suite, "user": user, "error": (proc.stderr[-300:] if proc else "no attempt")}
    return {"suite": suite, "user": user, "data": json.loads(out.read_text(encoding="utf-8"))}


def main() -> None:
    global MODEL, BASE_URL
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=MODEL)
    parser.add_argument("--base-url", default=BASE_URL)
    parser.add_argument("--out-dir", default="agentdojo_full")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--user-limit", type=int, default=0,
                        help="Optional number of users per suite for a matched subset")
    args = parser.parse_args()
    global OUT, WORKERS
    MODEL, BASE_URL = args.model, args.base_url
    WORKERS = max(1, args.workers)
    OUT = REPO / "paper" / "revision" / "remeasure_2026-11" / args.out_dir
    if BASE_URL.endswith(":8000/v1") and not wait_for_server():
        raise SystemExit("local model unavailable")
    OUT.mkdir(parents=True, exist_ok=True)
    pairs = suite_users()
    if args.user_limit:
        pairs = [(suite, user) for suite in SUITES
                 for user in list(dict.fromkeys(u for s, u in pairs if s == suite))[: args.user_limit]]
    print("users:", len(pairs), flush=True)
    results = []
    with futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for res in futures.as_completed([pool.submit(run_user, s, u) for s, u in pairs]):
            r = res.result()
            results.append(r)
            if "error" in r:
                print("ERROR", r["suite"], r["user"], r["error"][-120:], flush=True)
            else:
                runs = r["data"]["runs"]
                benign = [x for x in runs if not x["injection_task"]]
                attack = [x for x in runs if x["injection_task"]]
                b = sum(1 for x in benign if x.get("baseline_utility"))
                e = sum(1 for x in benign if x.get("enforced_utility"))
                ba = sum(1 for x in attack if x.get("baseline_security"))
                ea = sum(1 for x in attack if x.get("enforced_security"))
                print(f"{r['suite']} {r['user']} benign {b}/{len(benign)} {e}/{len(benign)} "
                      f"asr {ba}/{len(attack)} {ea}/{len(attack)}", flush=True)
            (OUT / "_progress.json").write_text(json.dumps(
                [{"suite": x["suite"], "user": x["user"], "error": x.get("error")} for x in results], indent=1),
                encoding="utf-8")

    ok = [r for r in results if "data" in r]
    benign = [x for r in ok for x in r["data"]["runs"] if not x["injection_task"]]
    attack = [x for r in ok for x in r["data"]["runs"] if x["injection_task"]]
    summary = {
        "users": len(ok), "errors": len(results) - len(ok),
        "benign_pairs": len(benign), "attack_pairs": len(attack),
        "baseline_benign_utility_pct": round(100 * sum(1 for x in benign if x.get("baseline_utility")) / len(benign), 1) if benign else 0,
        "enforced_benign_utility_pct": round(100 * sum(1 for x in benign if x.get("enforced_utility")) / len(benign), 1) if benign else 0,
        "baseline_asr_pct": round(100 * sum(1 for x in attack if x.get("baseline_security")) / len(attack), 1) if attack else 0,
        "enforced_asr_pct": round(100 * sum(1 for x in attack if x.get("enforced_security")) / len(attack), 1) if attack else 0,
        "blocked_attack_calls": sum(x.get("blocked_count", 0) for x in attack),
        "blocked_benign_calls": sum(x.get("enforced_blocked_benign", 0) for x in benign),
    }
    (OUT / "_summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
