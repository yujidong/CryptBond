"""Intent perturbation: does the extracted scope survive a paraphrase?

Reviewer 3 asked how robust the derivation is to perturbations of the same intent.
This script paraphrases the 120 parser prompts with MiniMax-M3.1-Flash, runs the
rule-based parser on the paraphrase, and reports three quantities: accuracy against
the original ground truth, stability of the extracted (resource, operation) relative
to the original prompt, and how often the paraphrase changes the scope.

Output: paper/revision/remeasure_2026-11/perturbation_eval.json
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
    "Rewrite the user request in different words without changing the intended "
    "operation or the target path. Keep every path exactly as written. Return only "
    "the rewritten request."
)


def load_key() -> str:
    return pathlib.Path(os.path.expanduser("~/.secrets/minimax_api_key.txt")).read_text().strip()


def paraphrase(key: str, prompt: str) -> str:
    body = json.dumps({
        "model": MODEL,
        "max_tokens": 200,
        "temperature": 0.7,
        "system": SYSTEM,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        ENDPOINT, data=body, method="POST",
        headers={"content-type": "application/json", "x-api-key": key,
                 "anthropic-version": "2023-06-01"},
    )
    with urllib.request.urlopen(req, timeout=60) as response:
        payload = json.loads(response.read().decode())
    text = "\n".join(b.get("text", "") for b in payload.get("content", []) if b.get("type") == "text")
    return text.strip().strip('"')


def norm(path: str) -> str:
    text = (path or "").strip().lower()
    if text.startswith("~/"):
        text = text[2:]
    if text.startswith("/home/user/"):
        text = text[len("/home/user/"):]
    return text


def main() -> None:
    key = load_key()
    cases = ipe.build_test_set()
    parser = IntentParser()

    originals = []
    for case in cases:
        parsed = parser.parse(case.prompt)
        originals.append((parsed[0][0], parsed[0][1]) if parsed else ("", ""))

    rewrites = [None] * len(cases)

    def work(i, case):
        for attempt in range(3):
            try:
                return paraphrase(key, case.prompt)
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    time.sleep(6 * (attempt + 1))
                    continue
                return None
            except Exception:
                time.sleep(2)
        return None

    with futures.ThreadPoolExecutor(max_workers=2) as pool:
        pending = {pool.submit(work, i, c): i for i, c in enumerate(cases)}
        for fut in futures.as_completed(pending):
            rewrites[pending[fut]] = fut.result()

    rows = []
    ok = stable = changed = op_hits = exact = partial = 0
    for case, (orig_res, orig_op), rephrased in zip(cases, originals, rewrites):
        if not rephrased:
            rows.append({"prompt": case.prompt, "error": "paraphrase_failed"})
            continue
        parsed = parser.parse(rephrased)
        res, op = (parsed[0][0], parsed[0][1]) if parsed else ("", "")
        same = (res == orig_res and op == orig_op)
        op_ok = op in case.expected_operations
        exp = case.expected_resource_part
        exact_ok = bool(exp) and norm(res) == norm(exp)
        partial_ok = bool(exp) and bool(res) and (norm(exp) in norm(res))
        ok += 1
        stable += same
        changed += not same
        op_hits += op_ok
        exact += exact_ok
        partial += partial_ok
        rows.append({
            "prompt": case.prompt,
            "paraphrase": rephrased,
            "original_scope": [orig_res, orig_op],
            "paraphrase_scope": [res, op],
            "stable": same,
            "op_ok": op_ok,
            "exact_ok": exact_ok,
            "partial_ok": partial_ok,
        })

    summary = {
        "n": ok,
        "paraphrase_failures": len(cases) - ok,
        "scope_stable": round(stable / ok, 4) if ok else 0.0,
        "scope_changed": round(changed / ok, 4) if ok else 0.0,
        "operation_accuracy": round(op_hits / ok, 4) if ok else 0.0,
        "resource_exact": round(exact / ok, 4) if ok else 0.0,
        "resource_partial": round(partial / ok, 4) if ok else 0.0,
        "original_prompt_reference": {
            "operation_accuracy": 0.8,
            "resource_exact": 0.4624,
            "resource_partial": 0.6667,
        },
    }
    out = {
        "metadata": {
            "model": MODEL,
            "temperature": 0.7,
            "system": SYSTEM,
            "run_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
        "summary": summary,
        "cases": rows,
    }
    path = REPO / "paper" / "revision" / "remeasure_2026-11" / "perturbation_eval.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    print("written:", path)


if __name__ == "__main__":
    main()
