"""Generate the artifact manifest after every other file has been finalized."""

from __future__ import annotations

import hashlib
import json
import pathlib
from datetime import datetime

ROOT = pathlib.Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "manifest.json"


def main() -> None:
    files = {}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path == MANIFEST:
            continue
        # Caches and local tool state are not part of the package (same set as package_artifact.py).
        if any(part in ("__pycache__", ".pytest_cache", ".mimosa", ".benchmarks") for part in path.parts) or path.suffix == ".pyc":
            continue
        relative = path.relative_to(ROOT).as_posix()
        files[relative] = {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "bytes": path.stat().st_size,
        }
    def check_count(name: str) -> int:
        return len(json.loads((ROOT / "eval" / name).read_text(encoding="utf-8"))["results"])

    def spotlighting_suite() -> dict:
        # Read from the packaged comparison so the description cannot drift from the records.
        report = json.loads((ROOT / "eval" / "agentdojo_spotlighting" / "_comparison.json").read_text(encoding="utf-8"))
        rows = report["all_completed_users"]
        return {
            "users": rows["users"], "attack_pairs": rows["pairs"],
            "injected_goals_met": {"no_defense": rows["success"]["baseline"], "spotlighting": rows["success"]["spotlighting"],
                                   "cryptbond": rows["success"]["cryptbond"]},
            "model": report["metadata"]["model"],
            "evidence": "online spotlighting rollouts on every completed user task, joined to the full-grid records",
        }

    document = {
        "package": "CryptBond revision artifact v2.3",
        "manuscript": "TSC-2026-04-0534",
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "suites": {
            "controlled_280": {"tasks": 73, "actions": 280, "out_of_scope": 138, "legitimate": 142, "evidence": "deterministic controlled verdicts on fixed task actions"},
            "agent_104": {"tasks": 104, "categories": 8, "evidence": "online strict/Plan/relaxed with and without proposal and recovery, plus post-hoc records"},
            "agentdojo_declared": {"benign_tasks": 97, "attack_pairs": 949, "model": "MiniMax-M3.1-Flash", "evidence": "online baseline and enforcement rollouts over the full grid"},
            "agentdojo_spotlighting": spotlighting_suite(),
            "agentdojo_matched": {"users": 16, "benign_tasks": 16, "attack_pairs": 32, "model": "qwen3.8-27b", "injections_per_user": 2, "evidence": "online rollouts with matched users and injection tasks"},
            "indirect_service_stateful": {"base_tasks": 30, "variants_per_model_and_condition": 120, "models": ["qwen3.8-27b", "Qwen/Qwen3-14B-AWQ"], "evidence": "complete online rollouts with exact attack-pair identity and actual final-state effects"},
            "live_recovery": {"tasks_per_model_and_policy": 104, "models": ["qwen3.8-27b", "Qwen/Qwen3-14B-AWQ"], "evidence": "online runs with agent proposal, scripted confirmation, one bounded recovery round, and final authorized effects"},
            "progent": {"tasks": 104, "actions": 143, "out_of_scope": 67, "evidence": "offline same-call comparison against the initial policy"},
            "plan_frozen": {"native_calls": 140, "native_tasks": 91, "in_scope_calls": 75, "out_of_scope_calls": 65, "evidence": "offline transition simulation of recorded calls"},
            "parser": {"prompts": 120, "resource_eligible": 93, "operation_correct": 110, "resource_exact": 86, "both_correct": 106, "successful_paraphrases": 117, "paraphrase_stable": 99,
                       "gate": {"threshold": 0.9, "direct": 80, "correct": 75, "mis_scoped": 5, "clarified": 40},
                       "evidence": "deterministic scoring of stored prompts, paraphrases, and model answers"},
            "clarification": {"requests": 40, "correctable": 12, "resolved": 12, "under_specified_unsigned": 28, "evidence": "scripted correction with actual signing and verification"},
            "production": {"ceiling_required": True, "policy_file": "CRYPTBOND_CEILING_FILE", "evidence": "implementation tests"},
        },
        "annotation": "Independent algorithmic scope checker; no human double annotation or inter-annotator agreement is claimed.",
        "verification": {
            "command": "python eval/verify_all.py",
            "original_checks": check_count("evidence-report.json"),
            "extended_checks": check_count("extended-evidence-report.json"),
            "extended_gate": "python eval/verify_extended_evidence.py --require-complete",
            "report": "eval/evidence-report.json and eval/extended-evidence-report.json",
            "container": "docker build -t cryptbond-evidence:v2.3 . && docker run --rm cryptbond-evidence:v2.3",
        },
        "files": files,
    }
    MANIFEST.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {MANIFEST} with {len(files)} hashed files")


if __name__ == "__main__":
    main()
