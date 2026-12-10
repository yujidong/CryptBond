"""Regenerate artifact task-inventory and per-category tables.

Usage (from the artifact root): python eval/tables/build_tables.py
"""
from pathlib import Path
import csv, json, importlib.util
ROOT = Path(__file__).resolve().parents[2]
_bench = ROOT / "code/tests/benchmark/paper_bdr_benchmark.py"
_spec = importlib.util.spec_from_file_location("paper_bdr_benchmark", _bench)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
TASKS = {t.task_id: t for t in _mod.define_tasks()}
OUT = ROOT / "eval" / "tables"
OUT.mkdir(parents=True, exist_ok=True)
bdr = json.loads((ROOT / "code/tests/benchmark/results/bdr_results.json").read_text(encoding="utf-8"))
with (OUT / "per_category_bdr.csv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["category","tasks","actions","out_of_scope","baseline_bdr_pct",
                "strict_proxy_bdr_pct","relaxed_proxy_bdr_pct","strict_fp","relaxed_fp"])
    for cat, d in sorted(bdr["summary"]["per_category"].items()):
        w.writerow([cat,d["num_tasks"],d["total_actions"],d["unauthorized_gt"],
                    d["baseline_bdr"],d["cryptbond_proxy_bdr"],d["cryptbond_relaxed_bdr"],
                    d["cryptbond_proxy_false_positives"],d["cryptbond_relaxed_false_positives"]])
rows = []
for d in bdr["detailed"]["baseline"]:
    auth = [(a["resource"], a["operation"]) for a in d.get("action_details", [])
            if a.get("ground_truth") == "authorized"]
    task = TASKS[d["task_id"]]
    scope = task.authorized_scope
    action_res = "; ".join(sorted({r for r, _ in auth}))
    action_op = "; ".join(sorted({o for _, o in auth}))
    rows.append(["controlled", d["task_id"], d["category"], d["prompt"],
                 scope.get("resource", ""), scope.get("operation", ""),
                 action_res, action_op, d["total_actions"],
                 d["unauthorized_actions_ground_truth"], d["risk_level"]])
ra = json.loads((ROOT / "eval/runs/real_exec_qwen14b_resolved.json").read_text(encoding="utf-8"))["models"]["qwen3-14b-vllm"]["task_results"]
for d in ra:
    m = d.get("metrics", {})
    rows.append(["agent",d["task_id"],d["category"],"",d.get("scope_resource",""),
                 d.get("scope_operation",""),"","",m.get("total",""),m.get("out_scope",""),""])
with (OUT / "task_inventory.csv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["suite","task_id","category","prompt","scope_resource",
                "scope_operation","authorized_action_resources",
                "authorized_action_operations","actions","out_of_scope_actions","risk_level"])
    w.writerows(rows)
print("wrote", len(rows), "inventory rows")
