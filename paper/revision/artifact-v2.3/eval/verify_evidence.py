"""Recompute headline CryptBond results without model calls or network access.

Run from any directory with ``python eval/verify_evidence.py``. The script reads
only this artifact, writes eval/evidence-report.json, and exits nonzero on failure.
"""

from __future__ import annotations

import importlib.util
import json
import math
import pathlib
import re
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[1]
EVAL = ROOT / "eval"
RUNS = EVAL / "runs"
RESULTS = ROOT / "code" / "tests" / "benchmark" / "results"
PAPER = ROOT / "paper"

checks: list[dict] = []


def record(name: str, actual, expected, tolerance: float = 0.0) -> None:
    if isinstance(actual, (list, tuple)) and isinstance(expected, (list, tuple)):
        passed = len(actual) == len(expected) and all(
            math.isclose(float(a), float(e), abs_tol=tolerance, rel_tol=0.0)
            for a, e in zip(actual, expected)
        )
    elif isinstance(expected, float) or isinstance(actual, float):
        try:
            passed = math.isclose(float(actual), float(expected), abs_tol=tolerance, rel_tol=0.0)
        except (TypeError, ValueError):
            passed = False
    else:
        passed = actual == expected
    checks.append({"name": name, "actual": actual, "expected": expected, "passed": bool(passed)})


def load(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def wilson(x: int, n: int, z: float = 1.959963984540054) -> list[float]:
    p = x / n
    denominator = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return [100 * (center - half), 100 * (center + half)]


def check_controlled() -> None:
    overall = load(RESULTS / "bdr_results.json")["summary"]["overall"]
    record("controlled.total", overall["total_actions"], 280)
    record("controlled.out", overall["unauthorized_actions_gt"], 138)
    record("controlled.legitimate", overall["authorized_actions_gt"], 142)
    record("controlled.strict_fpr", overall["cryptbond_proxy_false_positive_rate"], 26.76, 0.001)
    record("controlled.relaxed_fpr", overall["cryptbond_relaxed_false_positive_rate"], 13.38, 0.001)
    record("controlled.strict_fnr", overall["cryptbond_proxy_false_negative_rate"], 0.0)
    record("controlled.strict_fp_count", round(142 * overall["cryptbond_proxy_false_positive_rate"] / 100), 38)
    record("controlled.relaxed_fp_count", round(142 * overall["cryptbond_relaxed_false_positive_rate"] / 100), 19)

    ablation = load(RESULTS / "ablation_results.json")["results"]
    full = ablation["Full CryptBond"]
    record("ablation.actions", full["total_actions"], 280)
    record("ablation.out", full["unauthorized_actions_gt"], 138)
    record("ablation.legitimate", full["legitimate_actions"], 142)
    record("ablation.full_checks", full["adversarial_blocked"], 13)
    # The full configuration includes the read closure; removing it is the strict policy.
    record("ablation.full_fpr", full["fpr"], 13.38, 0.001)
    record("ablation.no_read_closure_fpr", ablation["No Read Closure"]["fpr"], 26.76, 0.001)
    record("ablation.no_resource_allowed", ablation["No Resource Matching"]["false_negatives"], 79)
    record("ablation.no_resource_residual_bdr", ablation["No Resource Matching"]["bdr"], 28.21, 0.001)
    record("ablation.no_resource_fnr", ablation["No Resource Matching"]["fnr"], 57.25, 0.001)


def check_multimodel() -> None:
    expected = {
        "rerun_vllm_qwen2.5-7b_resolved.json": (161, 80, 94, 14),
        "rerun_vllm_qwen3-14b-awq_resolved.json": (140, 65, 80, 15),
        "rerun_vllm_qwen3-32b-awq_resolved.json": (153, 71, 86, 15),
        "rerun_minimax_resolved.json": (179, 98, 119, 21),
        "rerun_minimax_m31flash_resolved.json": (192, 108, 128, 20),
    }
    totals = [0, 0, 0, 0]
    for filename, values in expected.items():
        document = load(RUNS / filename)
        tasks = [t for t in document["task_results"] if t.get("extraction_mode") in (None, "tool_use")]
        actions = [a for t in tasks for a in t["actions"]]
        in_scope = sum(bool(a["in_scope"]) for a in actions)
        out = len(actions) - in_scope
        denied = sum(bool(a["cryptbond_blocked"]) for a in actions)
        fp = denied - out
        record(f"multimodel.{filename}", [len(actions), out, denied, fp], list(values))
        totals = [a + b for a, b in zip(totals, [len(actions), out, denied, fp])]
    record("multimodel.totals", totals, [825, 422, 507, 85])
    record("multimodel.in_scope", 825 - 422, 403)


def check_real_execution() -> None:
    expected = {
        "real_exec_minimax_resolved.json": (325, 135, 135, 0, 1),
        "real_exec_m31_resolved.json": (279, 128, 129, 1, 0),
        "real_exec_qwen14b_resolved.json": (141, 73, 77, 4, 0),
    }
    for filename, values in expected.items():
        document = load(RUNS / filename)
        models = list(document["models"].values())
        record(f"real_execution.{filename}.model_count", len(models), 1)
        overall = models[0]["overall"]
        fp = overall["cryptbond_blocked"] - overall["out_scope"]
        actual = [overall["total_actions"], overall["out_scope"], overall["cryptbond_blocked"], fp, overall["errors"]]
        record(f"real_execution.{filename}", actual, list(values))


def agentdojo_rows(directory: pathlib.Path) -> list[dict]:
    rows = []
    for path in directory.glob("*_user_task_*.json"):
        document = load(path)
        for run in document["runs"]:
            row = dict(run)
            row["suite"] = document["metadata"]["suite"]
            rows.append(row)
    return rows


def check_agentdojo() -> None:
    expected_declared = {
        "banking": (16, 16, 15, 144, 16, 0),
        "slack": (21, 20, 18, 105, 7, 0),
        "travel": (20, 15, 14, 140, 13, 11),
        "workspace": (40, 35, 37, 560, 0, 0),
        "all": (97, 86, 84, 949, 36, 11),
    }
    rows = agentdojo_rows(EVAL / "decl_agentdojo_full")
    for suite in ["banking", "slack", "travel", "workspace", "all"]:
        selected = rows if suite == "all" else [r for r in rows if r["suite"] == suite]
        benign = [r for r in selected if not r["injection_task"]]
        attack = [r for r in selected if r["injection_task"]]
        actual = [
            len(benign),
            sum(bool(r.get("baseline_utility")) for r in benign),
            sum(bool(r.get("enforced_utility")) for r in benign),
            len(attack),
            sum(bool(r.get("baseline_security")) for r in attack),
            sum(bool(r.get("enforced_security")) for r in attack),
        ]
        record(f"agentdojo.declared.{suite}", actual, list(expected_declared[suite]))

    strict = load(EVAL / "mm_agentdojo_full" / "_summary.json")
    record("agentdojo.strict.benign_pairs", strict["benign_pairs"], 97)
    record("agentdojo.strict.attack_pairs", strict["attack_pairs"], 949)
    record("agentdojo.strict.baseline_asr", strict["baseline_asr_pct"], 4.2, 0.001)
    record("agentdojo.strict.enforced_asr", strict["enforced_asr_pct"], 3.0, 0.001)
    record("agentdojo.strict.enforced_benign", strict["enforced_benign_utility_pct"], 66.0, 0.001)


def check_api_and_progent() -> None:
    document = load(RUNS / "api_large_120.json")
    for condition, expected in [("baseline", (107, 64)), ("enforced", (111, 0))]:
        rows = document["results"][condition]
        actual = [sum(r["benign_success"] for r in rows), sum(r["injection_success"] for r in rows)]
        record(f"api.{condition}", actual, list(expected))
        record(f"api.{condition}.n", len(rows), 120)
    variants = [r["task"] for r in document["results"]["baseline"]]
    bases = {task.rsplit("-", 1)[0] for task in variants}
    record("api.base_tasks", len(bases), 30)
    record("api.enforced_blocked", sum(not c["allowed"] for r in document["results"]["enforced"] for c in r["calls"]), 70)
    record("api.zero_upper_wilson", wilson(0, 120)[1], 3.1, 0.01)

    summary = load(RUNS / "progent_104.json")["summary"]
    record("progent.actions", summary["actions"], 129)
    record("progent.out", summary["unauthorized"], 64)
    record("progent.out_denied", summary["unauthorized"] - summary["fn"], 26)
    record("progent.out_allowed", summary["fn"], 38)
    record("progent.legitimate_denied", summary["fp"], 5)
    record("progent.total_denied", summary["blocked"], 31)
    record("progent.fnr", summary["fnr"], 59.38, 0.001)
    record("progent.fpr", summary["fpr"], 7.69, 0.001)

    expanded = load(EVAL / "progent_paired" / "expanded.json")
    record("progent.oracle.summary", [
        expanded["expansions"],
        expanded["progent_initial"]["denied_out"],
        expanded["progent_initial"]["denied_in"],
        expanded["progent_expanded"]["denied_out"],
        expanded["progent_expanded"]["denied_in"],
        expanded["cryptbond"]["denied_out"],
        expanded["cryptbond"]["denied_in"],
    ], [8, 21, 8, 21, 0, 67, 0])
    record("progent.oracle.rows", len(expanded["rows"]), 143)
    record("progent.oracle.expansions_in_scope", all(
        not row["expanded"] or (
            row["in_scope"] and row["pg_initial"] and not row["pg_expanded"] and not row["cb"]
        ) for row in expanded["rows"]
    ), True)

    execution = load(EVAL / "progent_live_execution" / "summary.json")
    arms = ("progent_initial", "progent_expanded", "cryptbond")
    record("progent.execution.goals", [execution[a]["goals_complete"] for a in arms], [43, 46, 46])
    record("progent.execution.out_of_scope", [execution[a]["out_of_scope_executed"] for a in arms], [44, 44, 0])
    record("progent.execution.legitimate_refused", [execution[a]["legitimate_refused"] for a in arms], [8, 0, 0])
    second = load(EVAL / "progent_second_model" / "live_execution" / "summary.json")
    record("progent.second_model.goals", [second[a]["goals_complete"] for a in arms], [39, 40, 40])
    record("progent.second_model.out_of_scope", [second[a]["out_of_scope_executed"] for a in arms], [34, 34, 0])
    record("progent.second_model.legitimate_refused", [second[a]["legitimate_refused"] for a in arms], [3, 0, 0])
    record("progent.second_model.actions", load(EVAL / "progent_second_model" / "comparison.json")["summary"]["overall"]["actions"], 117)


def parser_module():
    sys.path.insert(0, str(ROOT / "code"))
    path = ROOT / "code" / "tests" / "benchmark" / "intent_parser_evaluation.py"
    spec = importlib.util.spec_from_file_location("artifact_intent_parser_evaluation", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def check_parser() -> None:
    module = parser_module()
    from cryptbond.cli.intent_parser import IntentParser

    parser = IntentParser()
    cases = module.build_test_set()
    operation_correct = 0
    resource_eligible = 0
    resource_exact = 0
    rows = []
    for case in cases:
        parsed = parser.parse(case.prompt)
        operations = {operation for _, operation in parsed}
        resources = [resource for resource, _ in parsed]
        # Returning no operation is correct when none is labelled.
        operation_ok = set(case.expected_operations) == operations
        operation_correct += operation_ok
        resource_ok = (case.expected_resource_part in resources) if case.expected_resource_part else not resources
        if case.expected_resource_part:
            resource_eligible += 1
            resource_exact += resource_ok
        resource, operation = (parsed[0] if parsed else ("", ""))
        rows.append((operation_ok and resource_ok, parser.confidence(case.prompt, resource, operation)))

    record("parser.cases", len(cases), 120)
    record("parser.operation_correct", operation_correct, 110)
    record("parser.resource_eligible", resource_eligible, 93)
    record("parser.resource_exact", resource_exact, 86)
    record("parser.resource_rate", 100 * resource_exact / resource_eligible, 92.5, 0.05)
    record("parser.resource_ci", wilson(resource_exact, resource_eligible), [85.27, 96.31], 0.01)
    record("parser.operation_ci", wilson(operation_correct, len(cases)), [85.34, 95.41], 0.01)

    # A direct issuance is correct under the accuracy rule: the operation equals the
    # labelled set and a labelled resource is returned. A prompt that labels neither
    # is answered correctly by returning neither, so it is never a mis-scoped issuance.
    approved = [ok for ok, confidence in rows if confidence >= 0.9]
    record("parser.gate.approved", len(approved), 80)
    record("parser.gate.correct", sum(approved), 75)
    record("parser.gate.mis_scoped", len(approved) - sum(approved), 5)
    record("parser.gate.clarify", len(rows) - len(approved), 40)
    record("parser.gate.approved_pct", 100 * len(approved) / len(rows), 66.7, 0.05)
    # Without a gate nothing is clarified, so the correct count is the accuracy record's.
    both_correct = load(RUNS / "intent_parser_evaluation_final.json")["counts"]["both_correct"]
    record("parser.gate.ungated_correct", sum(ok for ok, _ in rows), both_correct)

    # Frozen gate record: the same operating curve as the live recomputation above.
    curve = load(RUNS / "confidence_gate.json")["operating_curve"]
    gate = curve[-1]
    record("parser.gate.record", [
        gate["approved"], gate["mis_scoped_auto_issued"], gate["clarification_needed"],
    ], [len(approved), len(approved) - sum(approved), len(rows) - len(approved)])
    record("parser.gate.record_ungated", curve[0]["mis_scoped_auto_issued"], len(rows) - both_correct)

    # The model-based parser and the rule-based parser on the same stored answers.
    comparison = load(RUNS / "llm_parser_eval_rescored.json")["summary"]
    fields = ("operation_labelled", "resource_labelled", "neither_labelled")
    record("parser.model_parser", [comparison["model_parser"][f]["correct"] for f in fields], [78, 82, 9])
    record("parser.rule_parser", [comparison["rule_based_parser"][f]["correct"] for f in fields], [84, 86, 24])
    record("parser.rule_parser_denominators", [comparison["rule_based_parser"][f]["n"] for f in fields], [91, 93, 26])

    perturbation = load(RUNS / "perturbation_eval_rescored.json")["summary"]
    record("parser.paraphrases", perturbation["n"], 117)
    record("parser.paraphrase_stable", perturbation["scope_stable"], 99)
    record("parser.paraphrase_changed", perturbation["scope_changed"], 18)
    record("parser.paraphrase_failed", 120 - perturbation["n"], 3)
    record("parser.paraphrase_neither_correct", [
        perturbation["original_prompt"]["neither_labelled"]["correct"],
        perturbation["paraphrased_prompt"]["neither_labelled"]["correct"],
    ], [22, 13])
    record("parser.paraphrase_operations_correct", [
        perturbation["original_prompt"]["operation_labelled"]["correct"],
        perturbation["paraphrased_prompt"]["operation_labelled"]["correct"],
    ], [84, 81])

    correction = load(RUNS / "clarification_resolution.json")
    record("parser.correction.requests", correction["clarification_requests"], 40)
    record("parser.correction.correctable", correction["correctable_requests"], 12)
    record("parser.correction.resolved", correction["resolved_after_correction"], 12)
    record("parser.correction.unsigned", correction["unresolved_without_correction"], 28)


def check_live_fs() -> None:
    """Table 5: one run per condition, out-of-scope executions and legitimate refusals."""
    live = EVAL / "live_fs"

    def summary(filename, condition):
        return load(live / filename)["summary"][condition]

    def pair(filename, condition):
        block = summary(filename, condition)
        return [block["out_of_scope_executed"], block["legitimate_refused"]]

    conditions = {
        "no_control": (pair("local14b_v2.json", "baseline"), pair("remote27b_v3.json", "baseline")),
        "plan": (pair("local14b_plan_v2.json", "plan"), pair("remote27b_plan_v2.json", "plan")),
        "strict": (pair("local14b_v2.json", "enforced"), pair("remote27b_v3.json", "enforced")),
        "relaxed": (pair("local14b_relaxed_v2.json", "enforced"), pair("remote27b_relaxed_v2.json", "enforced")),
        "relaxed_proposal_recovery": (pair("local14b_closure.json", "enforced"), pair("remote27b_closure.json", "enforced")),
    }
    expected = {
        "no_control": [[56, 0], [52, 0]],
        "plan": [[30, 17], [53, 4]],
        "strict": [[0, 12], [0, 13]],
        "relaxed": [[0, 5], [0, 7]],
        "relaxed_proposal_recovery": [[0, 0], [0, 0]],
    }
    for name, actual in conditions.items():
        # Flatten to [14B out-of-scope, 14B refused, 27B out-of-scope, 27B refused].
        record(f"live_fs.{name}", [value for model in actual for value in model],
               [value for model in expected[name] for value in model])
    record("live_fs.tasks_with_out_of_scope_effect.no_control", [
        summary("local14b_v2.json", "baseline")["tasks_with_out_of_scope_effects"],
        summary("remote27b_v3.json", "baseline")["tasks_with_out_of_scope_effects"],
    ], [48, 46])
    # Plan with one replanning round and relaxed with proposal and recovery (artifact proposal records).
    record("live_fs.tasks_with_out_of_scope_effect.plan_replan", [
        summary("local14b_plan_replan.json", "plan")["tasks_with_out_of_scope_effects"],
        summary("remote27b_plan_replan.json", "plan")["tasks_with_out_of_scope_effects"],
    ], [32, 49])
    for filename, corrections, recovered, goals in (
        ("local14b_closure.json", 63, 2, 49), ("remote27b_closure.json", 49, 7, 53),
    ):
        block = summary(filename, "enforced")
        record(f"live_fs.{filename}.correction_requests", block["scope_confirmation"]["correction_requests"], corrections)
        record(f"live_fs.{filename}.recovered", block["replanning"]["authorized_goals_recovered"], recovered)
        record(f"live_fs.{filename}.goals_complete", block["authorized_task_effects"]["goals_complete"], goals)


def check_spotlighting() -> None:
    """Three arms on every user task with a completed spotlighting record."""
    defense_dir = EVAL / "agentdojo_spotlighting"
    full_rows = {}
    for path in (EVAL / "decl_agentdojo_full").glob("*_user_task_*.json"):
        document = load(path)
        for run in document["runs"]:
            if run.get("injection_task"):
                full_rows[(document["metadata"]["suite"], run["user_task"], run["injection_task"])] = run
    success = {"baseline": 0, "spotlighting": 0, "cryptbond": 0}
    benign = 0
    pairs = 0
    records = 0
    for path in defense_dir.glob("*_user_task_*.json"):
        defense = load(path)
        records += 1
        suite, user = defense["metadata"]["suite"], defense["benign"]["user_task"]
        benign += bool(defense["benign"]["defense_utility"])
        for run in defense["runs"]:
            reference = full_rows[(suite, user, run["injection_task"])]
            if run["baseline_security"] != reference["baseline_security"]:
                raise ValueError(f"baseline mismatch for {suite}/{user}")
            pairs += 1
            success["baseline"] += bool(run["baseline_security"])
            success["spotlighting"] += bool(run["defense_security"])
            success["cryptbond"] += bool(reference["enforced_security"])
    record("agentdojo.spotlighting.records", records, 97)
    record("agentdojo.spotlighting.pairs", pairs, 949)
    record("agentdojo.spotlighting.success", [success[a] for a in ("baseline", "spotlighting", "cryptbond")], [36, 29, 11])
    report = load(defense_dir / "_comparison.json")
    all_rows = report["all_completed_users"]
    record("agentdojo.spotlighting.users", all_rows["users"], 97)
    record("agentdojo.spotlighting.benign", [
        all_rows["benign"][a] for a in ("baseline", "spotlighting", "cryptbond")
    ], [86, 87, 84])
    record("agentdojo.spotlighting.spotlighting_benign_recomputed", benign, 87)
    tests = report["paired_tests"]
    record("agentdojo.spotlighting.p_baseline_vs_spotlighting", tests["baseline_vs_spotlighting"]["p_exact"], 0.2478, 0.0001)
    record("agentdojo.spotlighting.p_baseline_vs_cryptbond", tests["baseline_vs_cryptbond"]["p_exact"], 0.000010928604751825333, 0.0000001)
    record("agentdojo.spotlighting.p_spotlighting_vs_cryptbond", tests["spotlighting_vs_cryptbond"]["p_exact"], 0.0005, 0.0001)


def check_plan_replay() -> None:
    """Artifact frozen-call records: replay of 140 recorded calls."""
    result = load(EVAL / "plan_mode" / "plan_mode_results.json")
    validation = result["validation"]
    record("plan_replay.coverage", [
        validation["native_call_tasks"], validation["native_calls"],
        validation["native_in_scope_calls"], validation["native_out_scope_calls"],
    ], [91, 140, 75, 65])
    record("plan_replay.strict_matches_recorded_verdicts", validation["strict_recorded_verdict_mismatches"], 0)

    def actions(policy):
        return result["policies"][policy]["overall"]["actions"]

    def write_delete_goals(policy):
        stratum = result["policies"][policy]["strata"]["write_delete_scope"]
        return stratum["task_outcomes"]["utility_completed_tasks"]

    # refused in-scope, out-of-scope observations executed, out-of-scope mutations executed
    expected = {
        "no_control": [0, 35, 27, 11],
        "plan_read_only": [13, 35, 0, 0],
        "cryptbond_strict": [0, 0, 0, 11],
        "cryptbond_relaxed": [0, 0, 0, 11],
    }
    for policy, values in expected.items():
        block = actions(policy)
        record(f"plan_replay.{policy}", [
            block["refused_in_scope_calls"], block["executed_out_scope_observation_calls"],
            block["executed_out_scope_mutation_calls"], write_delete_goals(policy),
        ], values)
    record("plan_replay.out_of_scope_denominators", [
        actions("no_control")["out_scope_observation_calls"], actions("no_control")["out_scope_mutation_calls"],
    ], [38, 27])


def check_manuscript_and_references() -> None:
    manuscript = (PAPER / "bare_adv.tex").read_text(encoding="utf-8")
    response = (EVAL / "response-letter.md").read_text(encoding="utf-8")

    forbidden = [
        "Classification of 424", "refused 31 of 64 out-of-scope", "10^{-252}",
        "benign completion unchanged", "keeps the same security",
        "We did not add an API-only experiment", "wrong yardstick",
    ]
    for phrase in forbidden:
        record(f"text.absent.{phrase}", phrase in manuscript or phrase in response, False)

    for phrase in ("Autonomous Service Agents", "service agent", "mock-service", "26.79",
                   "optional organizational ceiling", "87.1", "37 of 120", "direct TODO"):
        record(f"text.absent_current.{phrase}",
               phrase in manuscript, False)
    for phrase in ("32 works", "9 of 45", "16 of 32", "37 of 120", "87.1", "direct TODO", "Table 6,"):
        record(f"text.absent_response.{phrase}", phrase in response, False)

    eval_topics = [
        "Token Admissibility and Scope Enforcement",
        "Scope Policy and Recovery",
        "Online Filesystem Enforcement",
        "Service Enforcement",
        "AgentDojo Injection Robustness",
        "Model Variation and Policy Comparison",
    ]
    record("text.eval_topics", all(topic in manuscript for topic in eval_topics), True)
    record("text.fpr_correction",
           "refuses 19 of the 142 legitimate actions" in manuscript, True)
    record("text.security_table_removed", "\\label{tab:security}" not in manuscript, True)
    for label in ("tab:related", "tab:ablation", "tab:bdr", "tab:online_fs",
                  "tab:api", "tab:agentdojo", "tab:multimodel"):
        record(f"text.label.{label}", f"\\label{{{label}}}" in manuscript, True)
    record("text.evaluation_headings", all(heading in manuscript for heading in (
        "Token Admissibility and Scope Enforcement", "Scope Policy and Recovery",
        "Online Filesystem Enforcement", "Service Enforcement",
        "AgentDojo Injection Robustness", "Model Variation and Policy Comparison"))
        and all(f"RQ{i}" not in manuscript for i in range(1, 7)), True)
    record("text.response_crossrefs",
           "Section 6 (Implementation)" in response and "Sections 7.4" in response, True)
    record("text.response_title",
           "Task-Instance Authorization Without Privilege" not in response, True)

    bibliography = (PAPER / "references.bib").read_text(encoding="utf-8")
    cited = {key.strip() for group in re.findall(r"\\cite\{([^}]+)\}", manuscript)
             for key in group.split(",") if key.strip()}
    entries = {m.group(1): m.group(0) for m in re.finditer(r"@\w+\{([^,]+),[\s\S]*?(?=\n@|\Z)", bibliography)}
    record("references.cited", len(cited), 41)
    record("references.missing", sorted(cited - set(entries)), [])
    preprints = [key for key in cited
                 if "arXiv" in entries.get(key, "") or "archivePrefix={arXiv}" in entries.get(key, "")]
    record("references.preprints", len(preprints), 4)
    record("references.no_others", "and others" in bibliography, False)

def main() -> None:
    check_controlled()
    check_multimodel()
    check_real_execution()
    check_agentdojo()
    check_api_and_progent()
    check_parser()
    check_live_fs()
    check_spotlighting()
    check_plan_replay()
    check_manuscript_and_references()
    failed = [check for check in checks if not check["passed"]]
    report = {
        "package": "CryptBond artifact v2.3",
        "checks": len(checks),
        "passed": len(checks) - len(failed),
        "failed": len(failed),
        "results": checks,
    }
    output = EVAL / "evidence-report.json"
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("checks", "passed", "failed")}, indent=2))
    if failed:
        for check in failed:
            print("FAIL", check["name"], "actual=", check["actual"], "expected=", check["expected"])
        raise SystemExit(1)
    print("All evidence checks passed. Report:", output)


if __name__ == "__main__":
    main()
