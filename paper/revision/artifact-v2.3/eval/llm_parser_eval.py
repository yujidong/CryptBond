"""LLM-assisted parser accuracy on the same 120 prompts as the rule-based parser.

Reviewer 1 argued that 46.2% exact resource extraction is too low for deployment and
suggested a stronger parser.  This script measures the alternative on the identical
test set: MiniMax-M3.1-Flash is asked to return the resource and operation as JSON,
and the accuracy is compared with the rule-based parser that ships with CryptBond.

Output: paper/revision/remeasure_2026-11/llm_parser_eval.json
"""

import concurrent.futures as futures
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "cryptbond"))
sys.path.insert(0, str(REPO / "cryptbond" / "tests" / "benchmark"))

from cryptbond.cli.intent_parser import IntentParser  # noqa: E402
import intent_parser_evaluation as ipe  # noqa: E402

ENDPOINT = "https://api.minimaxi.com/anthropic/v1/messages"
MODEL = "MiniMax-M3.1-Flash"
SYSTEM = (
    "You extract the target resource path and the requested operation from a user "
    "request. Operations are read, write, delete, list, or organize. Return JSON only, "
    "with the keys resource and operation, and no other text."
)
OPS = {"read", "write", "delete", "list", "organize"}


def normalize_path(path: str) -> str:
    """Put LLM and rule output on one footing: case, home expansion, leading slash."""
    text = (path or "").strip().strip("`'\"").lower()
    if text.startswith("~/"):
        text = text[2:]
    elif text.startswith("~"):
        text = text[1:].lstrip("/")
    if text.startswith("/home/user/"):
        text = text[len("/home/user/"):]
    return text


def load_key() -> str:
    path = pathlib.Path(os.path.expanduser("~/.secrets/minimax_api_key.txt"))
    return path.read_text().strip()


def ask(key: str, prompt: str) -> dict:
    body = json.dumps(
        {
            "model": MODEL,
            "max_tokens": 200,
            "temperature": 0,
            "system": SYSTEM,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode()
    req = urllib.request.Request(
        ENDPOINT,
        data=body,
        method="POST",
        headers={"content-type": "application/json", "x-api-key": key,
                 "anthropic-version": "2023-06-01"},
    )
    with urllib.request.urlopen(req, timeout=60) as response:
        return json.loads(response.read().decode())


def parse_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```")[1] if "```" in text else text
        text = text.replace("json", "", 1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return {}
    try:
        return json.loads(text[start:end + 1])
    except Exception:
        return {}


def run_case(key: str, case) -> dict:
    prompt = f"Request: {case.prompt}\nReturn the JSON."
    payload, error = None, None
    for attempt in range(3):
        try:
            payload = ask(key, prompt)
            break
        except urllib.error.HTTPError as exc:
            error = f"HTTP {exc.code}"
        except Exception as exc:
            error = type(exc).__name__
        time.sleep(5 * (attempt + 1))
    if payload is None:
        return {"prompt": case.prompt, "error": error}

    text = "\n".join(b.get("text", "") for b in payload.get("content", []) if b.get("type") == "text")
    obj = parse_json(text)
    resource = str(obj.get("resource", "")).strip()
    operation = str(obj.get("operation", "")).strip().lower()
    if operation not in OPS:
        operation = ""
    return {"prompt": case.prompt, "resource": resource, "operation": operation,
            "expected_resource": case.expected_resource_part,
            "expected_operations": case.expected_operations}


def main() -> None:
    key = load_key()
    cases = ipe.build_test_set()
    parser = IntentParser()
    rule = []
    for case in cases:
        parsed = parser.parse(case.prompt)
        rule.append({
            "prompt": case.prompt,
            "resource": parsed[0][0] if parsed else "",
            "operation": parsed[0][1] if parsed else "",
        })

    results = [None] * len(cases)
    with futures.ThreadPoolExecutor(max_workers=2) as pool:
        pending = {pool.submit(run_case, key, c): i for i, c in enumerate(cases)}
        for fut in futures.as_completed(pending):
            results[pending[fut]] = fut.result()

    rows, op_hits, exact, partial = [], 0, 0, 0
    for case, rule_row, llm in zip(cases, rule, results):
        if llm is None or "error" in llm:
            rows.append({"prompt": case.prompt, "error": (llm or {}).get("error", "missing")})
            continue
        exp_ops = case.expected_operations
        exp_res = case.expected_resource_part
        op_ok = llm["operation"] in exp_ops
        r = llm["resource"]
        exact_ok = bool(exp_res) and normalize_path(r) == normalize_path(exp_res)
        partial_ok = bool(exp_res) and bool(r) and (normalize_path(exp_res) in normalize_path(r))
        op_hits += op_ok
        exact += exact_ok
        partial += partial_ok
        rows.append({
            "prompt": case.prompt,
            "expected_resource": exp_res,
            "expected_operations": exp_ops,
            "llm_resource": r,
            "llm_operation": llm["operation"],
            "rule_resource": rule_row["resource"],
            "rule_operation": rule_row["operation"],
            "op_ok": op_ok,
            "exact_ok": exact_ok,
            "partial_ok": partial_ok,
            "agrees_with_rule": (r == rule_row["resource"] and llm["operation"] == rule_row["operation"]),
        })

    n = len([r for r in rows if "error" not in r])
    summary = {
        "n": n,
        "operation_accuracy": round(op_hits / n, 4),
        "resource_exact": round(exact / n, 4),
        "resource_partial": round(partial / n, 4),
        "agreement_with_rule_based": round(
            sum(1 for r in rows if r.get("agrees_with_rule")) / n, 4),
        "rule_based_reference": {
            "operation_accuracy": 0.8,
            "resource_exact": 0.4624,
            "resource_partial": 0.6667,
        },
    }
    out = {
        "metadata": {
            "model": MODEL,
            "endpoint": ENDPOINT,
            "temperature": 0,
            "prompt_template": SYSTEM,
            "run_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "parser_system_prompt": SYSTEM,
        },
        "summary": summary,
        "cases": rows,
    }
    path = REPO / "paper" / "revision" / "remeasure_2026-11" / "llm_parser_eval.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    print("written:", path)


if __name__ == "__main__":
    main()
