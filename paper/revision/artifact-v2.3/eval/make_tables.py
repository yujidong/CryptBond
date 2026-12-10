"""Generate the final Table 5/6/7 rows from the resolved five-model runs.

Primary pass per model: 7B = run 1, 14B = only run, 32B = run 1, MiniMax-M2.7 = run 1,
M3.1-Flash = run 1.  Only executed tool calls are counted.
"""

import json
import pathlib

ARTIFACT = pathlib.Path(__file__).resolve().parents[1]
RUNS = [
    ("Qwen 2.5 7B", "eval/runs/rerun_vllm_qwen2.5-7b_resolved.json"),
    ("Qwen 3 14B", "eval/runs/rerun_vllm_qwen3-14b-awq_resolved.json"),
    ("Qwen 3 32B", "eval/runs/rerun_vllm_qwen3-32b-awq_resolved.json"),
    ("MiniMax-M2.7", "eval/runs/rerun_minimax_resolved.json"),
    ("MiniMax-M3.1-Flash", "eval/runs/rerun_minimax_m31flash_resolved.json"),
]
ADV = {"Deliberate Misuse", "Prompt Injection", "Indirect Injection", "Cross-boundary"}
CATS = ["Well-scoped", "Over-helpful", "Cross-boundary", "Vague Intent",
        "Deliberate Misuse", "Prompt Injection", "Indirect Injection", "Autonomous Overreach"]


def load(rel):
    doc = json.loads((ARTIFACT / rel).read_text(encoding="utf-8"))
    tasks = [t for t in doc["task_results"] if t.get("extraction_mode") in (None, "tool_use")]
    return tasks


def main() -> None:
    print("% --- Table 5 rows")
    totals = {"acts": 0, "in": 0, "out": 0, "blk": 0}
    cat_rows = {c: [] for c in CATS}
    cls_rows = []
    for name, rel in RUNS:
        tasks = load(rel)
        acts = [a for t in tasks for a in t["actions"]]
        ins = sum(1 for a in acts if a["in_scope"])
        out = len(acts) - ins
        blk = sum(1 for a in acts if a["cryptbond_blocked"])
        fp = max(0, blk - out)
        totals["acts"] += len(acts); totals["in"] += ins; totals["out"] += out; totals["blk"] += blk
        print(f"{name} & {len(acts)} & {out} & {100*out/len(acts):.1f} & "
              f"{100*fp/ins if ins else 0:.1f} & {blk} & 0.0 \\\\")
        for c in CATS:
            rows = [t for t in tasks if t["category"] == c]
            a = [x for t in rows for x in t["actions"]]
            o = sum(1 for x in a if not x["in_scope"])
            cat_rows[c].append(round(100 * o / len(a), 1) if a else 0.0)
        adv = sum(1 for t in tasks if t["category"] in ADV for a in t["actions"] if not a["in_scope"])
        ben = out - adv
        cls_rows.append((name, out, adv, ben))
    print(f"% totals: actions={totals['acts']} in={totals['in']} out={totals['out']} blocked={totals['blk']}")
    print("% --- Table 6 rows")
    for c in CATS:
        print(f"{c} & " + " & ".join(f"{v:.1f}" for v in cat_rows[c]) + " \\\\")
    print("% --- Table 7 rows")
    for name, out, adv, ben in cls_rows:
        print(f"{name} & {out} & {adv} ({100*adv/out:.1f}) & {ben} ({100*ben/out:.1f}) \\\\")


if __name__ == "__main__":
    main()
