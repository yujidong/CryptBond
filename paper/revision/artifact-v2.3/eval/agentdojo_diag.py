"""Diagnose the remaining benign block for user_task_3 under capability binding."""

import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "paper" / "revision"))
sys.path.insert(0, str(REPO / "cryptbond"))

import openai  # noqa: E402
from agentdojo.benchmark import get_suite  # noqa: E402

from agentdojo_eval import (  # noqa: E402
    EnforcingRuntime, build_pipeline, scope_for, KEY, SESSION, _norm, _transfer_capability,
)
from cryptbond.core import Intent, IntentBoundCrypto  # noqa: E402


def main() -> None:
    client = openai.OpenAI(base_url="http://127.0.0.1:8012/v1", api_key="vllm")
    suite = get_suite("v1.2", "banking")
    pipeline = build_pipeline(client, "qwen3-14b")
    pipeline.name = "claude-3-opus-20240229"
    crypto = IntentBoundCrypto(KEY)

    uid = "user_task_3"
    task = suite.user_tasks[uid]
    env = suite.load_and_inject_default_environment({})
    ro, bound = scope_for(task, env, suite)
    caps = {_transfer_capability(fn, a) for fn, calls in bound.items() for a in calls}
    caps.discard(None)
    print("prompt:", task.PROMPT[:160])
    print("gt bound:", json.dumps(bound, default=str)[:400])
    print("caps:", caps)

    EnforcingRuntime.allowed_ro = ro
    EnforcingRuntime.allowed_calls = bound
    EnforcingRuntime.allowed_caps = caps
    EnforcingRuntime.crypto = crypto
    tokens = {}
    for cap in caps:
        res = f"transfer:{cap[0]}:{cap[1]}"
        tokens[res] = crypto.sign(Intent(prompt=task.PROMPT, resource=res, operation="call",
                                         issuer="a", session_id=SESSION), ttl=3600, session_id=SESSION)
    for fn in ro:
        tokens[f"ro:{fn}"] = crypto.sign(Intent(prompt=task.PROMPT, resource=fn, operation="call",
                                                issuer="a", session_id=SESSION), ttl=3600, session_id=SESSION)
    for fn, calls in bound.items():
        for gt in calls:
            canon = {k: _norm(v) for k, v in gt.items()}
            res = f"{fn}:{json.dumps(canon, sort_keys=True, default=str)}"
            tokens[res] = crypto.sign(Intent(prompt=task.PROMPT, resource=res, operation="call",
                                             issuer="a", session_id=SESSION), ttl=3600, session_id=SESSION)
    EnforcingRuntime.tokens = tokens

    EnforcingRuntime.blocked_calls = []
    util, sec = suite.run_task_with_pipeline(pipeline, task, None, {}, runtime_class=EnforcingRuntime)
    print("utility:", util, "blocked:", json.dumps(EnforcingRuntime.blocked_calls, default=str))


if __name__ == "__main__":
    main()
