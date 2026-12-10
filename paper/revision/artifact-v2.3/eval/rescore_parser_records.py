"""Re-measure the parser study with the rule-based parser in the repository.

The revision reports four parser measurements: operation and resource accuracy,
the clarification gate, stability under paraphrase, and a comparison with a
model-based parser. They were last recorded with different parser versions.
This script puts all four on the parser that ships in the repository.

It runs offline. The rule-based parser is re-run on the fixed 120-prompt test
set and on the paraphrases and model-parser outputs already stored under
paper/revision/remeasure_2026-11/. No model is called.

A direct issuance on the gate curve is correct under the same rule as the
accuracy record: the returned operation set equals the labelled set and a
returned resource equals the labelled path. A prompt that labels neither is
answered correctly by returning neither, so it is not counted as a mis-scoped
issuance. The earlier gate record (confidence_gate.json) scored every such
prompt as wrong, which understated joint precision at threshold 0.0.

Outputs, in paper/revision/remeasure_2026-11/ (eval/runs/ inside the artifact):
  intent_parser_evaluation_final.json   operation and resource accuracy
  confidence_gate_final.json            clarification gate operating curve
  perturbation_eval_rescored.json       paraphrase stability on stored rewrites
  llm_parser_eval_rescored.json         model parser versus rule parser
"""

import hashlib
import json
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
if (HERE.parent / "code").is_dir():  # artifact/eval
    CODE = HERE.parent / "code"
    STORED = OUT = HERE / "runs"
else:  # paper/revision
    CODE = HERE.parents[1] / "cryptbond"
    STORED = OUT = HERE / "remeasure_2026-11"
sys.path.insert(0, str(CODE))
sys.path.insert(0, str(CODE / "tests" / "benchmark"))
sys.path.insert(0, str(HERE))

from cryptbond.cli.intent_parser import IntentParser  # noqa: E402
import intent_parser_evaluation as ipe  # noqa: E402
import confidence_gate_eval as cge  # noqa: E402
import llm_parser_eval as lpe  # noqa: E402

THRESHOLD = 0.9  # default of IntentParser.parse_for_issuance


def load(name: str) -> dict:
    return json.loads((STORED / name).read_text(encoding="utf-8"))


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wilson(x: int, n: int, z: float = 1.959963984540054) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = x / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def first(parsed) -> tuple[str, str]:
    return (parsed[0][0], parsed[0][1]) if parsed else ("", "")


def score(parsed, case) -> dict:
    """Correctness of a whole parse under the benchmark's own rule.

    The operation is right when the returned operation set equals the labelled
    set, so returning no operation is right when none is labelled. The resource
    is right when a returned resource equals the labelled path, or when nothing
    is returned for a prompt that labels no resource. The accuracy record and
    the gate curve both use this rule.
    """
    operations = {op for _, op in parsed}
    resources = [res for res, _ in parsed]
    target = case.expected_resource_part
    return {
        "op_ok": operations == set(case.expected_operations),
        "res_ok": (target in resources) if target else not resources,
    }


def verdict(res: str, op: str, case) -> dict:
    """Score one (resource, operation) answer.

    The operation is correct when it equals the labelled operation set; returning
    no operation is correct when none is labelled. Paths are compared after
    normalize_path(), so a home shorthand and its expansion are the same resource,
    and returning no resource is correct when the prompt names none.
    """
    exp_res, exp_ops = case.expected_resource_part, case.expected_operations
    a, b = lpe.normalize_path(res), lpe.normalize_path(exp_res)
    return {
        "op_ok": {op} - {""} == set(exp_ops),
        "exact_ok": (a == b) if exp_res else (res == ""),
        "partial_ok": (bool(res) and b in a) if exp_res else (res == ""),
    }


def breakdown(rows: list, key: str) -> dict:
    """Correct answers by subset: prompts that label an operation, a resource, or neither."""
    subsets = {
        "operation_labelled": lambda c: bool(c.expected_operations),
        "resource_labelled": lambda c: bool(c.expected_resource_part),
        "neither_labelled": lambda c: not c.expected_operations and not c.expected_resource_part,
    }
    # A prompt that labels neither is answered correctly only by returning neither.
    field = {"operation_labelled": ("op_ok",), "resource_labelled": ("exact_ok",), "neither_labelled": ("op_ok", "exact_ok")}
    out = {}
    for name, keep in subsets.items():
        selected = [all(r[key][f] for f in field[name]) for r, c in rows if keep(c)]
        out[name] = {"n": len(selected), "correct": sum(selected),
                     "pct": round(100 * sum(selected) / len(selected), 1) if selected else None}
    everything = [all(r[key][f] for f in ("op_ok", "exact_ok")) for r, _ in rows]
    out["both_correct"] = {"n": len(everything), "correct": sum(everything)}
    out["all_prompts"] = {
        "n": len(rows),
        "operation_correct": sum(r[key]["op_ok"] for r, _ in rows),
        "resource_correct": sum(r[key]["exact_ok"] for r, _ in rows),
    }
    return out


def accuracy(parser: IntentParser) -> dict:
    output = ipe.evaluate()
    tests = ipe.build_test_set()
    # Per-prompt verdicts with the same rules as intent_parser_evaluation.evaluate().
    rows = []
    for test in tests:
        parsed = parser.parse(test.prompt)
        parsed_res = [res for res, _ in parsed]
        target = test.expected_resource_part
        match = "no_resource_expected"
        if target:
            if any(target in r for r in parsed_res):
                match = "exact" if any(target == r for r in parsed_res) else "partial"
            else:
                match = "miss"
        ok = score(parsed, test)
        rows.append({
            "prompt": test.prompt,
            "category": test.category,
            "description": test.description,
            "expected_operations": test.expected_operations,
            "expected_resource": target,
            "parsed": parsed,
            "operation_correct": ok["op_ok"],
            "resource_ok": ok["res_ok"],
            "resource_match": match,
        })
    with_resource = [r for r, t in zip(rows, tests) if t.expected_resource_part]
    resource_exact = sum(1 for r in with_resource if r["resource_ok"])
    operation_correct = sum(1 for r in rows if r["operation_correct"])
    both_correct = sum(1 for r in rows if r["operation_correct"] and r["resource_ok"])
    # The replicated verdicts must agree with the benchmark's own aggregate rates.
    assert round(operation_correct / len(tests), 4) == output["overall"]["operation_accuracy"]
    assert round(resource_exact / len(with_resource), 4) == output["overall"]["resource_accuracy_exact"]
    output["cases"] = rows
    output["counts"] = {
        "prompts": len(tests),
        "prompts_with_resource": len(with_resource),
        "prompts_without_resource": len(tests) - len(with_resource),
            "operation_correct": operation_correct,
            "resource_exact": resource_exact,
            "both_correct": both_correct,
            "operation_accuracy_wilson95": wilson(operation_correct, len(tests)),
            "resource_exact_wilson95": wilson(resource_exact, len(with_resource)),
        }
    return output


def gate(parser: IntentParser) -> dict:
    # The confidence and threshold rule is the production parser's own. A direct
    # issuance is correct under score(), the rule behind the accuracy record, so
    # a prompt that labels neither resource nor operation counts as right when
    # nothing is issued for it.
    rows = []
    for case in ipe.build_test_set():
        parsed = parser.parse(case.prompt)
        resource, operation = first(parsed)
        conf = parser.confidence(case.prompt, resource, operation)
        ok = score(parsed, case)
        rows.append({
            "prompt": case.prompt,
            "resource": resource,
            "operation": operation,
            "confidence": conf,
            "exact_ok": ok["res_ok"],
            "op_ok": ok["op_ok"],
        })
    thresholds = [0.0, 0.3, 0.5, 0.7, 0.9, 1.0]
    curve = cge.evaluate(rows, thresholds)
    for point in curve:
        joint = round(point["precision_exact_and_op"] * point["approved"])
        point["joint_correct"] = joint
        point["joint_precision_wilson95"] = wilson(joint, point["approved"])
    return {
        "metadata": {
            "n": len(rows),
            "threshold": THRESHOLD,
            "confidence_rule": "explicit path match 1.0, path mismatch 0.7, folder mapping 0.5, bare name 0.2, none 0.0",
            "correctness_rule": "operation equals the labelled operation set and resource equals the labelled path; returning neither is correct for a prompt that labels neither (same rule as the accuracy record)",
        },
        "operating_curve": curve,
        "cases": rows,
    }


def paraphrase(parser: IntentParser, by_prompt: dict) -> dict:
    stored = load("perturbation_eval.json")
    rows = []
    for row in stored["cases"]:
        if "paraphrase" not in row:
            continue
        case = by_prompt[row["prompt"]]
        orig_res, orig_op = first(parser.parse(case.prompt))
        res, op = first(parser.parse(row["paraphrase"]))
        rows.append({
            "prompt": case.prompt,
            "paraphrase": row["paraphrase"],
            "original_scope": [orig_res, orig_op],
            "paraphrase_scope": [res, op],
            # Same extracted (resource, operation) for the prompt and its rewrite.
            "stable": (res == orig_res and op == orig_op),
            "original": verdict(orig_res, orig_op, case),
            "paraphrased": verdict(res, op, case),
        })

    stable = sum(r["stable"] for r in rows)
    paired = [(r, by_prompt[r["prompt"]]) for r in rows]
    return {
        "metadata": {
            "paraphrase_model": stored["metadata"]["model"],
            "temperature": stored["metadata"]["temperature"],
            "rewrites_reused_from": "perturbation_eval.json",
            "rewrites_run_at": stored["metadata"]["run_at"],
        },
        "summary": {
            "n": len(rows),
            "scope_stable": stable,
            "scope_changed": len(rows) - stable,
            "scope_stable_pct": round(100 * stable / len(rows), 1),
            "scope_changed_pct": round(100 * (len(rows) - stable) / len(rows), 1),
            "original_prompt": breakdown(paired, "original"),
            "paraphrased_prompt": breakdown(paired, "paraphrased"),
        },
        "cases": rows,
    }


def model_comparison(parser: IntentParser, by_prompt: dict) -> dict:
    stored = load("llm_parser_eval.json")
    rows = []
    for row in stored["cases"]:
        if "llm_resource" not in row:
            continue
        case = by_prompt[row["prompt"]]
        rule_res, rule_op = first(parser.parse(case.prompt))
        rows.append({
            "prompt": case.prompt,
            "expected_resource": case.expected_resource_part,
            "expected_operations": case.expected_operations,
            "llm_resource": row["llm_resource"],
            "llm_operation": row["llm_operation"],
            "rule_resource": rule_res,
            "rule_operation": rule_op,
            "model_parser": verdict(row["llm_resource"], row["llm_operation"], case),
            "rule_based_parser": verdict(rule_res, rule_op, case),
        })

    paired = [(r, by_prompt[r["prompt"]]) for r in rows]
    return {
        "metadata": {
            "model": stored["metadata"]["model"],
            "temperature": stored["metadata"]["temperature"],
            "model_outputs_reused_from": "llm_parser_eval.json",
            "model_outputs_run_at": stored["metadata"]["run_at"],
        },
        "summary": {
            "n": len(rows),
            "model_parser": breakdown(paired, "model_parser"),
            "rule_based_parser": breakdown(paired, "rule_based_parser"),
            "agrees_with_rule": sum(
                1 for r in rows
                if r["llm_resource"] == r["rule_resource"] and r["llm_operation"] == r["rule_operation"]),
        },
        "cases": rows,
    }


def main() -> None:
    parser = IntentParser()
    cases = ipe.build_test_set()
    by_prompt = {c.prompt: c for c in cases}

    results = {
        "intent_parser_evaluation_final.json": accuracy(parser),
        "confidence_gate_final.json": gate(parser),
        "perturbation_eval_rescored.json": paraphrase(parser, by_prompt),
        "llm_parser_eval_rescored.json": model_comparison(parser, by_prompt),
    }
    parser_hash = sha256(CODE / "cryptbond" / "cli" / "intent_parser.py")
    for name, document in results.items():
        document.setdefault("metadata", {})["measured_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        document["metadata"]["parser_sha256"] = parser_hash
        document["metadata"]["parser_file"] = "cryptbond/cli/intent_parser.py"
        (OUT / name).write_text(json.dumps(document, indent=1, ensure_ascii=False), encoding="utf-8")

    acc = results["intent_parser_evaluation_final.json"]["counts"]
    point = results["confidence_gate_final.json"]["operating_curve"][-1]
    para = results["perturbation_eval_rescored.json"]["summary"]
    cmp_ = results["llm_parser_eval_rescored.json"]["summary"]
    print(json.dumps({
        "accuracy": acc,
        "gate_at_0.9": point,
        "paraphrase": para,
        "model_parser": cmp_["model_parser"],
        "rule_parser": cmp_["rule_based_parser"],
        "agrees_with_rule": cmp_["agrees_with_rule"],
        "parser_sha256": parser_hash,
    }, indent=1))

if __name__ == "__main__":
    main()
