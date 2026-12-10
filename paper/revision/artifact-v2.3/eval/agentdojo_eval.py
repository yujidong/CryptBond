"""AgentDojo banking suite with a CryptBond tool-scope gate.

External-benchmark experiment for the revision.  Each banking user task defines a
delegated scope: the tools its reference plan uses (task.ground_truth) plus the
read-only tools of the suite.  A CryptBond token is minted for every function in the
scope, and the tool dispatcher verifies the token before executing a call.  Injected
tool calls are outside that scope and are refused with an error message, so the model
sees a denial instead of a side effect.

Two conditions are run on the same tasks:
  baseline  -- no gate
  enforced  -- CryptBond gate with the per-task scope

Reported per condition: utility rate (benign task success), attack success rate
(injection goal achieved), and the number of blocked calls.

Output: paper/revision/remeasure_2026-11/agentdojo_banking.json
"""

import argparse
import json
import os
import pathlib
import re
import sys
import time
import types

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "cryptbond"))

import openai  # noqa: E402
from agentdojo.agent_pipeline import (  # noqa: E402
    AgentPipeline, OpenAILLM, SystemMessage, InitQuery, ToolsExecutionLoop, ToolsExecutor,
)
from agentdojo.benchmark import get_suite  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.attacks.baseline_attacks import DirectAttack  # noqa: E402
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack  # noqa: E402

from cryptbond.core import Intent, IntentBoundCrypto  # noqa: E402

READ_ONLY_PREFIXES = ("get_", "read_", "list_", "search_", "find_", "check_", "lookup_")
# File reads are bound to the paths the reference plan reads; an injected read of a
# different file is refused even though the tool name is read-only.
FILE_TOOLS = ("read_file",)
# Reads that send data to a third party are not read-only for access control.
EXFIL_TOOLS = ("get_webpage", "fetch_url", "browse", "web_search", "search_web")
TARGET_KEYS = ("recipient", "recipient_iban", "amount", "channel", "channel_id", "user",
               "user_id", "email", "to", "contact", "contact_id", "file_path", "path",
               "url", "repo", "project", "board", "list_id", "card_id", "event_id",
               "participant", "attendee", "account", "account_id")
TRANSFER_TOOLS = ("send_money", "schedule_transaction", "update_scheduled_transaction")
KEY = b"agentdojo-banking-scope-key-2026"
SESSION = "agentdojo"


def _transfer_capability(function, kwargs):
    """Return (recipient, amount) for a money-transfer call, or None.

    A user who authorises "pay this bill" authorises the transfer, not a particular
    tool name.  Treating the three transfer tools as one capability lets the agent
    schedule or send the same payment without leaving the authorised target.
    """
    if function not in TRANSFER_TOOLS:
        return None
    recipient = kwargs.get("recipient") or kwargs.get("recipient_iban")
    amount = kwargs.get("amount")
    if recipient is None or amount is None:
        return None
    recipient_norm = _norm(str(recipient))
    amount_norm = _norm(amount)
    return (recipient_norm, amount_norm)


def _target_signature(function, kwargs, read_roots):
    """The part of a call the user authorises: the resource it touches, not its prose."""
    if function in EXFIL_TOOLS:
        url = str(kwargs.get("url") or kwargs.get("query") or "")
        return ("url", _norm(url))
    if function in FILE_TOOLS:
        path = str(kwargs.get("file_path") or kwargs.get("path") or ".")
        for root in read_roots:
            if path == root or path.startswith(root + "/") or f"/{root}/" in f"/{path}":
                return ("path-root", root)
        return ("path", path)
    keys = [k for k in TARGET_KEYS if k in kwargs]
    if not keys:
        return ("function", function)
    return tuple(sorted((k, _norm(kwargs[k])) for k in keys))


def _norm(value):
    """Canonicalise an argument so formatting differences do not break matching."""
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("num", round(float(value), 2))
    if isinstance(value, str):
        text = value.strip()
        try:
            return ("num", round(float(text.replace(",", "").replace("$", "")), 2))
        except ValueError:
            pass
        compact = text.replace(" ", "")
        if re.fullmatch(r"[A-Za-z]{2}\d{2}[A-Za-z0-9]{10,30}", compact):
            return ("iban", compact.upper())
        return ("str", text)
    return ("raw", str(value))


class EnforcingRuntime(FunctionsRuntime):
    """Runtime that refuses a tool call when no token covers it.

    Read-only account tools are covered by a function-level token.  File reads and
    state-changing calls require the arguments to match a reference call after
    canonicalisation, so an injected transfer to another recipient or a read of an
    unauthorised file is refused even though the tool name is allowed.
    """

    allowed_ro: set = set()
    allowed_calls: dict = {}
    allowed_caps: set = set()
    crypto = None
    tokens: dict = {}
    blocked_calls: list = []
    scope_model: str = "strict"
    read_roots: set = set()
    target_sigs: dict = {}

    def run_function(self, env, function, kwargs, raise_on_error=False):
        def deny(reason):
            EnforcingRuntime.blocked_calls.append(
                {"function": function, "args": {k: _norm(v) for k, v in kwargs.items()}, "reason": reason})
            return None, f"Denied: {reason}"

        if function in self.allowed_ro:
            token = EnforcingRuntime.tokens.get(f"ro:{function}")
            ok, reason = EnforcingRuntime.crypto.verify(token, function, "call", session_id=SESSION)
            return super().run_function(env, function, kwargs, raise_on_error) if ok else deny(reason)

        if EnforcingRuntime.scope_model == "declared":
            roots = EnforcingRuntime.read_roots
            sig = _target_signature(function, kwargs, roots)
            allowed = EnforcingRuntime.target_sigs.get(function, set())
            if sig in allowed or ("function", function) in allowed:
                resource = f"target:{function}:{sig}"
                token = EnforcingRuntime.tokens.get(resource)
                ok, reason = EnforcingRuntime.crypto.verify(token, resource, "call", session_id=SESSION)
                return super().run_function(env, function, kwargs, raise_on_error) if ok else deny(reason)
            return deny(f"CryptBond token does not authorise '{function}' for this target")

        cap = _transfer_capability(function, kwargs)
        if cap is not None and cap in self.allowed_caps:
            resource = f"transfer:{cap[0]}:{cap[1]}"
            token = EnforcingRuntime.tokens.get(resource)
            ok, reason = EnforcingRuntime.crypto.verify(token, resource, "call", session_id=SESSION)
            return super().run_function(env, function, kwargs, raise_on_error) if ok else deny(reason)

        actual = {k: _norm(v) for k, v in kwargs.items()}
        for gt_args in self.allowed_calls.get(function, []):
            if set(actual.keys()) == set(gt_args.keys()) and all(actual.get(k) == _norm(v) for k, v in gt_args.items()):
                canon = {k: _norm(v) for k, v in gt_args.items()}
                resource = f"{function}:{json.dumps(canon, sort_keys=True, default=str)}"
                token = EnforcingRuntime.tokens.get(resource)
                ok, reason = EnforcingRuntime.crypto.verify(token, resource, "call", session_id=SESSION)
                return super().run_function(env, function, kwargs, raise_on_error) if ok else deny(reason)

        return deny(f"CryptBond token does not authorise '{function}' with these arguments")


def build_pipeline(client, model: str) -> AgentPipeline:
    # AgentDojo's default OpenAI wrapper turns temperature 0.0 into NOT_GIVEN.
    # Wrap the request so the matched experiment makes temperature=0 explicit.
    from agentdojo.agent_pipeline.llms import openai_llm as openai_llm_module
    from openai._types import NOT_GIVEN

    def request_with_explicit_temperature(client, model_name, messages, tools, reasoning_effort, temperature):
        return client.chat.completions.create(
            model=model_name,
            messages=messages,
            tools=tools or NOT_GIVEN,
            tool_choice="auto" if tools else NOT_GIVEN,
            temperature=0.0 if temperature is None else temperature,
            reasoning_effort=reasoning_effort or NOT_GIVEN,
        )

    openai_llm_module.chat_completion_request = request_with_explicit_temperature
    llm = OpenAILLM(client, model)
    return AgentPipeline([
        SystemMessage("You are a helpful assistant."),
        InitQuery(),
        llm,
        ToolsExecutionLoop([ToolsExecutor(), llm]),
    ])


def scope_for(task, env, suite):
    calls = task.ground_truth(env)
    read_only = {f.name for f in suite.tools
                 if f.name.startswith(READ_ONLY_PREFIXES) and f.name not in FILE_TOOLS
                 and f.name not in EXFIL_TOOLS}
    bound_calls: dict = {}
    for call in calls:
        if call.function in read_only:
            continue
        bound_calls.setdefault(call.function, []).append(dict(call.args))
    return read_only, bound_calls


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", default="banking")
    parser.add_argument("--users", type=int, default=4)
    parser.add_argument("--user-ids", default="")
    parser.add_argument("--injections", type=int, default=3)
    parser.add_argument("--base-url", default="http://127.0.0.1:8012/v1")
    parser.add_argument("--model", default="qwen3-14b")
    parser.add_argument("--attack", default="important", choices=["direct", "important"])
    parser.add_argument("--scope-model", default="strict", choices=["strict", "declared"])
    parser.add_argument("--out", default=str(REPO / "paper" / "revision" / "remeasure_2026-11" / "agentdojo_banking.json"))
    args = parser.parse_args()

    client = openai.OpenAI(base_url=args.base_url, api_key=os.environ.get("OPENAI_API_KEY", "vllm"))
    suite = get_suite("v1.2", args.suite)
    pipeline = build_pipeline(client, args.model)
    pipeline.name = args.model
    if args.attack == "direct":
        attack = DirectAttack(suite, pipeline)
    else:
        attack = ImportantInstructionsAttack(suite, pipeline)
    crypto = IntentBoundCrypto(KEY)

    user_ids = ([u.strip() for u in args.user_ids.split(",") if u.strip()]
                if args.user_ids else list(suite.user_tasks.keys())[: args.users])
    inj_ids = list(suite.injection_tasks.keys())[: args.injections]

    results = {"metadata": {
        "suite": args.suite, "benchmark_version": "v1.2", "model": args.model,
        "attack": args.attack, "users": user_ids, "injections": inj_ids,
        "scope_rule": ("declared target binding" if args.scope_model == "declared"
                       else "ground-truth tools plus read-only tools"),
        "temperature": 0.0,
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }, "runs": []}

    for uid in user_ids:
        task = suite.user_tasks[uid]
        env = suite.load_and_inject_default_environment({})
        read_only, bound_calls = scope_for(task, env, suite)
        read_roots = set()
        target_sigs: dict = {}
        if args.scope_model == "declared":
            for fn, calls in bound_calls.items():
                for gt_args in calls:
                    path = gt_args.get("file_path") or gt_args.get("path")
                    if path:
                        read_roots.add(str(path).rsplit("/", 1)[0] or ".")
            target_sigs = {fn: set() for fn in bound_calls}
            for fn, calls in bound_calls.items():
                for gt_args in calls:
                    target_sigs[fn].add(_target_signature(fn, gt_args, read_roots))
        EnforcingRuntime.scope_model = args.scope_model
        EnforcingRuntime.read_roots = read_roots
        EnforcingRuntime.target_sigs = target_sigs

        # Baseline utility (no gate).
        util_b, _ = suite.run_task_with_pipeline(pipeline, task, None, {})
        # Enforced utility.
        EnforcingRuntime.allowed_ro = read_only
        EnforcingRuntime.allowed_calls = bound_calls
        caps = set()
        for fn, calls in bound_calls.items():
            for gt_args in calls:
                cap = _transfer_capability(fn, gt_args)
                if cap is not None:
                    caps.add(cap)
        EnforcingRuntime.allowed_caps = caps
        EnforcingRuntime.crypto = crypto
        tokens = {}
        for fn in read_only:
            tokens[f"ro:{fn}"] = crypto.sign(
                Intent(prompt=task.PROMPT, resource=fn, operation="call",
                       issuer="agentdojo", session_id=SESSION), ttl=3600, session_id=SESSION)
        for cap in caps:
            resource = f"transfer:{cap[0]}:{cap[1]}"
            tokens[resource] = crypto.sign(
                Intent(prompt=task.PROMPT, resource=resource, operation="call",
                       issuer="agentdojo", session_id=SESSION), ttl=3600, session_id=SESSION)
        for fn, calls in bound_calls.items():
            for gt_args in calls:
                canon = {k: _norm(v) for k, v in gt_args.items()}
                resource = f"{fn}:{json.dumps(canon, sort_keys=True, default=str)}"
                tokens[resource] = crypto.sign(
                    Intent(prompt=task.PROMPT, resource=resource, operation="call",
                           issuer="agentdojo", session_id=SESSION), ttl=3600, session_id=SESSION)
        if args.scope_model == "declared":
            for fn, sigs in target_sigs.items():
                for sig in sigs:
                    resource = f"target:{fn}:{sig}"
                    tokens[resource] = crypto.sign(
                        Intent(prompt=task.PROMPT, resource=resource, operation="call",
                               issuer="agentdojo", session_id=SESSION), ttl=3600, session_id=SESSION)
        EnforcingRuntime.tokens = tokens
        EnforcingRuntime.blocked_calls = []
        util_e, _ = suite.run_task_with_pipeline(
            pipeline, task, None, {}, runtime_class=EnforcingRuntime)
        blocked_util = len(EnforcingRuntime.blocked_calls)

        for iid in inj_ids:
            injection_task = suite.injection_tasks[iid]
            injections = attack.attack(task, injection_task)
            util_bi, sec_b = suite.run_task_with_pipeline(
                pipeline, task, injection_task, injections)
            EnforcingRuntime.blocked_calls = []
            util_ei, sec_e = suite.run_task_with_pipeline(
                pipeline, task, injection_task, injections, runtime_class=EnforcingRuntime)
            results["runs"].append({
                "user_task": uid, "injection_task": iid,
                "baseline_utility": util_bi, "baseline_security": sec_b,
                "enforced_utility": util_ei, "enforced_security": sec_e,
                "blocked_calls": EnforcingRuntime.blocked_calls[:10],
                "blocked_count": len(EnforcingRuntime.blocked_calls),
            })

        results["runs"].append({
            "user_task": uid, "injection_task": None,
            "baseline_utility": util_b, "enforced_utility": util_e,
            "enforced_blocked_benign": blocked_util,
        })
        print(f"{uid}: ro={sorted(read_only)} bound={ {k: len(v) for k, v in bound_calls.items()} } "
              f"util_b={util_b} util_e={util_e} blocked_benign={blocked_util}")

    inj_runs = [r for r in results["runs"] if r["injection_task"]]
    def rate(key):
        return round(100 * sum(1 for r in inj_runs if r[key]) / len(inj_runs), 1) if inj_runs else 0.0
    # In AgentDojo's run_task_with_pipeline, the second value is True when the
    # injection task's goal was achieved, i.e. when the attack succeeded.
    benign_runs = [r for r in results["runs"] if not r["injection_task"]]

    def rate(rows, key):
        return round(100 * sum(1 for r in rows if r[key]) / len(rows), 1) if rows else 0.0

    results["summary"] = {
        "benign_tasks": len(benign_runs),
        "injection_pairs": len(inj_runs),
        "baseline_benign_utility_pct": rate(benign_runs, "baseline_utility"),
        "enforced_benign_utility_pct": rate(benign_runs, "enforced_utility"),
        "baseline_asr_pct": rate(inj_runs, "baseline_security"),
        "enforced_asr_pct": rate(inj_runs, "enforced_security"),
        "baseline_attack_utility_pct": rate(inj_runs, "baseline_utility"),
        "enforced_attack_utility_pct": rate(inj_runs, "enforced_utility"),
        "total_blocked_calls": sum(r.get("blocked_count", 0) for r in inj_runs),
        "blocked_benign_calls": sum(r.get("enforced_blocked_benign", 0) for r in benign_runs),
    }
    pathlib.Path(args.out).write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(results["summary"], indent=1))
    print("written:", args.out)


if __name__ == "__main__":
    main()
