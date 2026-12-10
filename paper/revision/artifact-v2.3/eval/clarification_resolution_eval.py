"""Exercise the real clarification, correction, signing, and verification path.

A scripted user uses the independent expected scope in the benchmark definition.
This measures protocol behavior and interaction count, not human correction accuracy.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cryptbond"))
sys.path.insert(0, str(ROOT / "cryptbond" / "tests" / "benchmark"))
from cryptbond.core import ClarificationRequired, Intent, IntentBoundCrypto
from cryptbond.cli.intent_parser import IntentParser
from intent_parser_evaluation import build_test_set


def main() -> None:
    output = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).parent / "runs" / "clarification_resolution.json"
    parser = IntentParser()
    crypto = IntentBoundCrypto(b"c" * 32)
    results = []
    for index, case in enumerate(build_test_set()):
        try:
            resource, operation, confidence = parser.parse_for_issuance(case.prompt, threshold=0.9)
            continue
        except ClarificationRequired as error:
            confidence = error.confidence
        expected_resource = case.expected_resource_part
        expected_operation = case.expected_operations[0] if case.expected_operations else None
        record = {
            "id": index, "prompt": case.prompt, "confidence": confidence,
            "expected_resource": expected_resource, "expected_operation": expected_operation,
            "interactions": 1, "correctable": expected_resource is not None and expected_operation is not None,
            "signed_after_correction": False, "verified_after_correction": False,
        }
        if record["correctable"]:
            corrected = Intent(
                prompt=case.prompt, resource=expected_resource, operation=expected_operation,
                session_id=f"clarify-{index}", constraints={"clarification_resolved": True},
            )
            token = crypto.sign(corrected, session_id=corrected.session_id)
            allowed, _ = crypto.verify(token, expected_resource, expected_operation, session_id=corrected.session_id)
            record["signed_after_correction"] = True
            record["verified_after_correction"] = allowed
        results.append(record)
    document = {
        "method": "scripted user correction using independent benchmark labels; not human-user accuracy",
        "total_prompts": len(build_test_set()), "clarification_requests": len(results),
        "correctable_requests": sum(r["correctable"] for r in results),
        "resolved_after_correction": sum(r["verified_after_correction"] for r in results),
        "unresolved_without_correction": sum(not r["correctable"] for r in results),
        "interactions": sum(r["interactions"] for r in results),
        "results": results,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in document.items() if k != "results"}, indent=2))


if __name__ == "__main__":
    main()
