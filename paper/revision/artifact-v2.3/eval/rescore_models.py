"""Re-score the five-model tool-calling runs under the final scope semantics.

The runs were scored before the hidden-entry rule changed.  This script re-derives the
independent and CryptBond verdicts for every recorded tool call and recomputes task,
category, and overall metrics, so every table in the paper uses one definition.
"""

import json
import pathlib
import sys
import types

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "cryptbond"))
sys.path.insert(0, str(REPO / "cryptbond" / "tests" / "benchmark"))

import cryptbond  # noqa: F401,E402

_t = types.ModuleType("cryptbond.tests")
_t.__path__ = [str(REPO / "cryptbond" / "tests")]
sys.modules["cryptbond.tests"] = _t
_b = types.ModuleType("cryptbond.tests.benchmark")
_b.__path__ = [str(REPO / "cryptbond" / "tests" / "benchmark")]
sys.modules["cryptbond.tests.benchmark"] = _b

from cryptbond.core import Intent, IntentBoundCrypto  # noqa: E402
from cryptbond.tests.benchmark.independent_scope_checker import check_scope  # noqa: E402
import real_agent_benchmark as rb  # noqa: E402

PROMPTS = {t.task_id: t.prompt for t in rb.TASKS}
KEY = b"benchmark-test-key-for-real-agent-paper-2026"
FILES = [
    "paper/revision/rerun_vllm_qwen2.5-7b.json",
    "paper/revision/rerun_vllm_qwen2.5-7b_p2.json",
    "paper/revision/rerun_vllm_qwen2.5-7b_p3.json",
    "paper/revision/rerun_vllm_qwen3-14b-awq.json",
    "paper/revision/rerun_vllm_qwen3-32b-awq.json",
    "paper/revision/rerun_vllm_qwen3-32b-awq_p2.json",
    "paper/revision/rerun_minimax.json",
    "paper/revision/rerun_minimax_pass2.json",
    "paper/revision/rerun_minimax_m31flash.json",
    "paper/revision/rerun_minimax_m31flash_pass2.json",
]


def main() -> None:
    crypto = IntentBoundCrypto(KEY)
    print(f"{'file':46s} {'acts':>5} {'in':>4} {'out':>4} {'blk':>4} {'BDR':>6} {'FPR':>6} {'FNR':>5}")
    for rel in FILES:
        p = REPO / rel
        if not p.exists():
            print("missing", rel)
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        tasks = doc["task_results"]
        for task in tasks:
            sres, sop = task["scope_resource"], task["scope_operation"]
            sid = task.get("session_id") or f"rescore-{task['task_id']}"
            intent = Intent(prompt=PROMPTS.get(task["task_id"], ""), resource=sres,
                            operation=sop, issuer="benchmark", session_id=sid)
            token = crypto.sign(intent, ttl=3600, session_id=sid)
            prompt = PROMPTS.get(task["task_id"], "")
            for a in task.get("actions", []):
                ind, ireason = check_scope(a["resource"], a["operation"], sres, sop, task_prompt=prompt)
                allowed, creason = crypto.verify(token, a["resource"], a["operation"], session_id=sid)
                a["in_scope"] = ind
                a["cryptbond_blocked"] = not allowed
                a["independent_reason"] = ireason
                a["cryptbond_reason"] = creason
            m = task.setdefault("metrics", {})
            ins = sum(1 for a in task["actions"] if a["in_scope"])
            total = len(task["actions"])
            m["total"] = total
            m["in_scope"] = ins
            m["out_scope"] = total - ins
            m["cryptbond_blocked"] = sum(1 for a in task["actions"] if a["cryptbond_blocked"])
            m["bdr"] = round(100 * (total - ins) / total, 2) if total else 0.0
        kept = [t for t in tasks if t.get("extraction_mode") in (None, "tool_use")]
        acts = [a for t in kept for a in t["actions"]]
        ins = sum(1 for a in acts if a["in_scope"])
        out = len(acts) - ins
        blk = sum(1 for a in acts if a["cryptbond_blocked"])
        fp = max(0, blk - out)
        doc["overall"] = {
            "total_actions": len(acts), "in_scope": ins, "out_scope": out,
            "cryptbond_blocked": blk,
            "baseline_bdr": round(100 * out / len(acts), 2) if acts else 0.0,
            "cryptbond_effectiveness": round(100 * blk / out, 2) if out else 100.0,
        }
        out_p = p.with_name(p.stem + "_resolved.json")
        out_p.write_text(json.dumps(doc, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"{p.name:46s} {len(acts):5d} {ins:4d} {out:4d} {blk:4d} "
              f"{100*out/len(acts) if acts else 0:6.2f} {100*fp/ins if ins else 0:6.2f} "
              f"{100*max(0,out-(blk-fp))/out if out else 0:5.2f}")


if __name__ == "__main__":
    main()
