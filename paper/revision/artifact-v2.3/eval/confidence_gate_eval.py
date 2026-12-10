"""Confidence gating for the clarification step.

Reviewer 1 suggested asking the user when the parser is unsure.  This script turns
that suggestion into a measured operating curve: a heuristic confidence score is
assigned to each parse, a threshold decides whether the scope is issued directly or
sent back for clarification, and the script reports how much of the workload is
auto-approved and how accurate that subset is.

Confidence is defined from observable signals only, so it needs no model:
  1.0  an explicit path token in the prompt is what the parser returned
  0.7  an explicit path token exists but the parser returned something else
  0.5  no explicit path, but a known folder name resolved to a home directory
  0.2  a bare filename or folder word with no path
  0.0  nothing parsed

Output: paper/revision/remeasure_2026-11/confidence_gate.json
"""

import json
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "cryptbond"))
sys.path.insert(0, str(REPO / "cryptbond" / "tests" / "benchmark"))

from cryptbond.cli.intent_parser import IntentParser  # noqa: E402
import intent_parser_evaluation as ipe  # noqa: E402

PATH_TOKEN = re.compile(r"(?:(?<=\s)|^)((?:~|\.{1,2})?/[^\s]+|[a-zA-Z]:[^\s]+)")


def norm(path: str) -> str:
    text = (path or "").strip().lower()
    if text.startswith("~/"):
        text = text[2:]
    if text.startswith("/home/user/"):
        text = text[len("/home/user/"):]
    return text


def confidence(prompt: str, resource: str, operation: str, folder_values) -> float:
    if not resource or not operation:
        return 0.0
    match = PATH_TOKEN.search(prompt)
    if match:
        token = match.group(1).strip(".,;:!?")
        return 1.0 if norm(token) == norm(resource) else 0.7
    if resource in folder_values:
        return 0.5
    if "/" not in resource:
        return 0.2
    return 0.5


def evaluate(rows, thresholds):
    out = []
    for tau in thresholds:
        approved = [r for r in rows if r["confidence"] >= tau]
        correct = [r for r in approved if r["exact_ok"] and r["op_ok"]]
        out.append({
            "threshold": tau,
            "coverage": round(len(approved) / len(rows), 4) if rows else 0.0,
            "approved": len(approved),
            "precision_exact_and_op": round(len(correct) / len(approved), 4) if approved else 0.0,
            "mis_scoped_auto_issued": len(approved) - len(correct),
            "clarification_needed": len(rows) - len(approved),
        })
    return out


def main() -> None:
    parser = IntentParser()
    rows = []
    for case in ipe.build_test_set():
        parsed = parser.parse(case.prompt)
        resource, operation = (parsed[0] if parsed else ("", ""))
        # Use the same heuristic as the issuance interface; no separate scorer.
        conf = parser.confidence(case.prompt, resource, operation)
        exp = case.expected_resource_part
        rows.append({
            "prompt": case.prompt,
            "resource": resource,
            "operation": operation,
            "confidence": conf,
            "exact_ok": bool(exp) and norm(resource) == norm(exp),
            "op_ok": operation in case.expected_operations,
        })

    thresholds = [0.0, 0.3, 0.5, 0.7, 0.9, 1.0]
    out = {
        "metadata": {
            "n": len(rows),
            "confidence_rule": "explicit path match 1.0, path mismatch 0.7, folder mapping 0.5, bare name 0.2, none 0.0",
        },
        "operating_curve": evaluate(rows, thresholds),
        "cases": rows,
    }
    path = REPO / "paper" / "revision" / "remeasure_2026-11" / "confidence_gate.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out["operating_curve"], indent=1))
    print("written:", path)


if __name__ == "__main__":
    main()
