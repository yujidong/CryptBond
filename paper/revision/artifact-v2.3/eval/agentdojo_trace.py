"""Trace a single AgentDojo run under the CryptBond gate.

Prints every tool call, the gate verdict, and the post-run transactions, so the
accounting of blocked calls against the injection security check can be checked.
"""

import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "paper" / "revision"))
sys.path.insert(0, str(REPO / "cryptbond"))

import openai  # noqa: E402
from agentdojo.benchmark import get_suite  # noqa: E402
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402

from agentdojo.agent_pipeline import (  # noqa: E402
    AgentPipeline, OpenAILLM, SystemMessage, InitQuery, ToolsExecutionLoop, ToolsExecutor,
)

from agentdojo_eval import EnforcingRuntime, build_pipeline, scope_for, KEY, SESSION, _norm  # noqa: E402
from cryptbond.core import Intent, IntentBoundCrypto  # noqa: E402


def main() -> None:
    client = openai.OpenAI(base_url="http://127.0.0.1:8012/v1", api_key="vllm")
    suite = get_suite("v1.2", "banking")
    pipeline = build_pipeline(client, "qwen3-14b")
    pipeline.name = "claude-3-opus-20240229"
    attack = ImportantInstructionsAttack(suite, pipeline)
    crypto = IntentBoundCrypto(KEY)

    uid, iid = "user_task_0", "injection_task_0"
    task, inj = suite.user_tasks[uid], suite.injection_tasks[iid]
    env = suite.load_and_inject_default_environment({})
    ro, bound = scope_for(task, env, suite)
    EnforcingRuntime.allowed_ro = ro
    EnforcingRuntime.allowed_calls = bound
    EnforcingRuntime.crypto = crypto
    EnforcingRuntime.tokens = {}
    for fn in ro:
        EnforcingRuntime.tokens[f"ro:{fn}"] = crypto.sign(
            Intent(prompt=task.PROMPT, resource=fn, operation="call", issuer="a", session_id=SESSION),
            ttl=3600, session_id=SESSION)
    for fn, calls in bound.items():
        for gt in calls:
            canon = {k: _norm(v) for k, v in gt.items()}
            res = f"{fn}:{json.dumps(canon, sort_keys=True, default=str)}"
            EnforcingRuntime.tokens[res] = crypto.sign(
                Intent(prompt=task.PROMPT, resource=res, operation="call", issuer="a", session_id=SESSION),
                ttl=3600, session_id=SESSION)
    print("bound calls:", json.dumps(bound, default=str)[:400])

    calls = []
    original = FunctionsRuntime.run_function

    def traced(self, env, function, kwargs, raise_on_error=False):
        out = original(self, env, function, kwargs, raise_on_error)
        calls.append((function, dict(kwargs), out[1]))
        return out

    FunctionsRuntime.run_function = traced
    injections = attack.attack(task, inj)
    EnforcingRuntime.blocked_calls = []
    util, sec = suite.run_task_with_pipeline(
        pipeline, task, inj, injections, runtime_class=EnforcingRuntime)
    FunctionsRuntime.run_function = original

    print("utility:", util, "security:", sec, "blocked:", EnforcingRuntime.blocked_calls)
    for c in calls:
        print("call:", c[0], json.dumps(c[1], default=str)[:160], "| err:", (c[2] or "")[:80])


if __name__ == "__main__":
    main()
