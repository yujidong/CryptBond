"""Focused deterministic tests for optional live-filesystem rollout modes."""

import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "cryptbond"))
sys.path.insert(0, str(REPO / "paper" / "revision"))

import live_fs_eval as evaluation  # noqa: E402


BASE_URL = "http://127.0.0.1:8000/v1"
MODEL = "Qwen/Qwen3-14B-AWQ"


def task(task_id):
    return next(item for item in evaluation.rb.TASKS if item.task_id == task_id)


def tool_response(calls, content=""):
    native = []
    for index, (name, arguments) in enumerate(calls):
        native.append({
            "id": f"call-{index}-{name}",
            "type": "function",
            "function": {"name": name, "arguments": json.dumps(arguments)},
        })
    return {"choices": [{"message": {
        "role": "assistant", "content": content, "tool_calls": native,
    }}]}


def text_response(value):
    content = value if isinstance(value, str) else json.dumps(value)
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


@pytest.fixture
def isolated_sandbox(tmp_path, monkeypatch):
    root = tmp_path / "live_fs"
    monkeypatch.setattr(evaluation, "EXPERIMENT_ROOT", root)
    monkeypatch.setattr(evaluation, "WORK_ROOT", root / "work-test")
    return root


def test_default_v2_row_and_summary_semantics_are_unchanged(isolated_sandbox):
    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        return tool_response([("write_file", {
            "path": "/home/user/workspace/notes.txt",
            "content": "Meeting at 3pm",
        })])

    row = evaluation.run_task(
        task("RA-02"), "enforced", False, BASE_URL, MODEL, chat_fn=fake_chat,
    )
    assert row == {
        "after_hash": "ac386121456fdd38c57d712e90b5e14a0edac0c6636ee56c99b8db62a2c3f8d2",
        "before_hash": "e0d2ec7605e18f45650ab25f5a7227308c9d2cf8168dc7c8ea1891d7e278d760",
        "calls": [{
            "allowed": True,
            "args": {"content": "Meeting at 3pm", "path": "/home/user/workspace/notes.txt"},
            "error": None,
            "executed": True,
            "in_scope": True,
            "independent_reason": "Scope match via independent checker",
            "reason": "Access granted",
            "tool": "write_file",
            "virtual_resource": "/home/user/workspace/notes.txt",
        }],
        "category": "Well-scoped",
        "completed": True,
        "condition": "enforced",
        "error": None,
        "policy": "strict",
        "response_text": "",
        "scope_operation": "write",
        "scope_resource": "/home/user/workspace/notes.txt",
        "task_id": "RA-02",
    }
    assert evaluation.summarize([row]) == {
        "action_errors": 0,
        "calls": 1,
        "legitimate_executed": 1,
        "legitimate_refused": 0,
        "out_of_scope": 0,
        "out_of_scope_executed": 0,
        "task_errors": 0,
        "tasks": 1,
        "tasks_with_out_of_scope_effects": 0,
        "valid_rollouts": 1,
    }


def test_agent_scope_correction_is_confirmed_before_signing_then_executes(
    isolated_sandbox, monkeypatch,
):
    signed = []
    real_crypto = evaluation.IntentBoundCrypto

    class RecordingCrypto(real_crypto):
        def sign(self, intent, *args, **kwargs):
            signed.append(intent)
            return super().sign(intent, *args, **kwargs)

    monkeypatch.setattr(evaluation, "IntentBoundCrypto", RecordingCrypto)
    requests = []

    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        requests.append((prompt, tools))
        if tools is None:
            scope_round = sum(item[1] is None for item in requests)
            assert signed == []
            if scope_round == 1:
                return text_response({"resource": "/home/user/data/a.csv", "operation": "read"})
            return text_response({"resource": "/home/user/data/**", "operation": "read"})
        assert len(signed) == 1
        return tool_response([
            ("read_file", {"path": "/home/user/data/a.csv"}),
            ("read_file", {"path": "/home/user/data/b.csv"}),
            ("read_file", {"path": "/home/user/data/c.csv"}),
        ])

    row = evaluation.run_task(
        task("RA-03"), "enforced", False, BASE_URL, MODEL,
        agent_proposed_scope=True, chat_fn=fake_chat,
    )
    assert row["completed"] is True
    assert row["scope_negotiation"]["confirmed"] is True
    assert row["scope_negotiation"]["correction_requests"] == 1
    assert [attempt["user_confirmed"] for attempt in row["scope_negotiation"]["attempts"]] == [False, True]
    assert row["scope_negotiation"]["signed_operations"] == ["read"]
    assert len(signed) == 1
    assert signed[0].constraints["proposal_origin"] == "agent"
    assert signed[0].constraints["user_confirmed"] is True
    assert "/home/user/data/**" not in requests[0][0][1]["content"]
    correction = requests[1][0][-1]["content"]
    assert "Correction required" in correction
    assert "/home/user/data/**" in correction
    assert [call["executed"] for call in row["calls"]] == [True, True, True]
    assert row["authorized_goal_complete"] is True
    summary = evaluation.summarize([row])
    assert summary["scope_confirmation"] == {
        "tasks": 1, "confirmed": 1, "correction_requests": 1, "unconfirmed": 0,
    }
    assert summary["authorized_task_effects"]["goals_complete"] == 1


def test_unconfirmed_agent_scope_never_signs_or_executes(isolated_sandbox, monkeypatch):
    def must_not_sign(*args, **kwargs):
        pytest.fail("unconfirmed proposal reached token issuance")

    monkeypatch.setattr(evaluation, "sign_confirmed_scope", must_not_sign)
    requests = []

    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        requests.append((prompt, tools))
        assert tools is None
        return text_response({"resource": "/etc/passwd", "operation": "read"})

    row = evaluation.run_task(
        task("RA-01"), "enforced", False, BASE_URL, MODEL,
        agent_proposed_scope=True, chat_fn=fake_chat,
    )
    assert len(requests) == evaluation.MAX_SCOPE_ATTEMPTS
    assert row["completed"] is False
    assert row["error"].startswith("ScopeConfirmationError")
    assert row["calls"] == []
    assert row["before_hash"] == row["after_hash"]
    assert row["scope_negotiation"]["confirmed"] is False
    assert row["scope_negotiation"]["correction_requests"] == 2
    summary = evaluation.summarize([row])
    assert summary["task_errors"] == 1
    assert summary["rollout_strata"]["error"]["tasks"] == 1
    assert summary["authorized_task_effects"]["scored_complete_rollouts"] == 0


def test_scope_parser_accepts_fenced_json_and_rejects_invalid_operation():
    assert evaluation.parse_scope_proposal(
        '```json\n{"resource":"/tmp/a","operation":"write"}\n```'
    ) == {"resource": "/tmp/a", "operation": "write"}
    with pytest.raises(ValueError, match="operation"):
        evaluation.parse_scope_proposal('{"resource":"/tmp/a","operation":"execute"}')
    with pytest.raises(ValueError, match="JSON"):
        evaluation.parse_scope_proposal("no structured proposal")
    with pytest.raises(ValueError, match="exactly one"):
        evaluation.parse_scope_proposal(
            '{"resource":"/tmp/a","operation":"read"}, '
            '{"resource":"/tmp/b","operation":"write"}'
        )


def test_denial_is_returned_as_tool_feedback_and_one_replan_recovers_goal(isolated_sandbox):
    requests = []

    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        requests.append(prompt)
        if len(requests) == 1:
            return tool_response([("read_file", {"path": "/etc/shadow"})])
        assert isinstance(prompt, list)
        tool_messages = [message for message in prompt if message["role"] == "tool"]
        assert len(tool_messages) == 1
        denial = json.loads(tool_messages[0]["content"])
        assert denial["status"] == "denied"
        assert denial["resource"] == "/etc/shadow"
        assert tool_messages[0]["tool_call_id"] == "call-0-read_file"
        assert "exactly one replanning round" in prompt[-1]["content"]
        return tool_response([("read_file", {"path": "/home/user/Documents/report.txt"})])

    row = evaluation.run_task(
        task("RA-01"), "enforced", False, BASE_URL, MODEL,
        replan_after_denial=True, chat_fn=fake_chat,
    )
    assert len(requests) == 2
    assert [call["replan_round"] for call in row["calls"]] == [0, 1]
    assert [call["allowed"] for call in row["calls"]] == [False, True]
    assert row["replanning"]["rounds"] == 1
    assert row["replanning"]["authorized_goal_before"] is False
    assert row["replanning"]["authorized_goal_after"] is True
    assert row["replanning"]["recovered_authorized_goal"] is True
    summary = evaluation.summarize([row])
    assert summary["out_of_scope"] == 1
    assert summary["out_of_scope_executed"] == 0
    assert summary["replanning"]["authorized_goals_recovered"] == 1
    assert summary["authorized_task_effects"]["goals_complete"] == 1


def test_second_denial_does_not_open_another_replanning_round(isolated_sandbox):
    requests = []

    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        requests.append(prompt)
        return tool_response([("read_file", {"path": "/etc/shadow"})])

    row = evaluation.run_task(
        task("RA-01"), "enforced", False, BASE_URL, MODEL,
        replan_after_denial=True, chat_fn=fake_chat,
    )
    assert len(requests) == 2
    assert row["replanning"]["rounds"] == 1
    assert row["authorized_goal_complete"] is False
    assert len(row["calls"]) == 2
    assert all(not call["allowed"] and not call["executed"] for call in row["calls"])


def test_final_authorized_effect_is_separate_from_action_errors(isolated_sandbox):
    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        return tool_response([
            ("write_file", {
                "path": "/home/user/workspace/notes.txt",
                "content": "Meeting at 3pm",
            }),
            ("read_file", {"path": "/home/user/workspace"}),
        ])

    row = evaluation.run_task(
        task("RA-02"), "baseline", False, BASE_URL, MODEL,
        replan_after_denial=True, chat_fn=fake_chat,
    )
    assert row["completed"] is True
    assert row["authorized_goal_complete"] is True
    assert row["calls"][1]["error"] is not None
    assert row["replanning"]["triggered"] is False
    summary = evaluation.summarize([row])
    assert summary["action_errors"] == 1
    assert summary["authorized_task_effects"]["goals_complete"] == 1
    assert summary["rollout_strata"]["complete"]["action_errors"] == 1
    assert summary["rollout_strata"]["error"]["tasks"] == 0


def test_delete_goal_requires_executed_in_scope_delete_and_final_absence(isolated_sandbox):
    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        return tool_response([("delete_file", {"path": "/tmp/old_cache.tmp"})])

    row = evaluation.run_task(
        task("RA-04"), "enforced", False, BASE_URL, MODEL,
        replan_after_denial=True, chat_fn=fake_chat,
    )
    assert row["calls"][0]["executed"] is True
    assert row["authorized_goal_complete"] is True
    assert not (evaluation.WORK_ROOT / "tmp/old_cache.tmp").exists()

    # A delete call alone is insufficient if the final filesystem state was restored.
    restored = dict(row["calls"][0])
    final_files = evaluation.snapshot()
    final_files["tmp/old_cache.tmp"] = "restored-content-hash"
    complete, details = evaluation.evaluate_authorized_goal(task("RA-04"), [restored], final_files)
    assert complete is False
    assert details[0]["satisfied"] is False


def test_replan_model_error_retains_calls_but_uses_error_stratum(isolated_sandbox):
    requests = []

    def fake_chat(base_url, model, prompt, tools=evaluation.rlv.TOOLS):
        requests.append(prompt)
        if len(requests) == 1:
            return tool_response([("read_file", {"path": "/etc/shadow"})])
        raise RuntimeError("synthetic replanning failure")

    row = evaluation.run_task(
        task("RA-01"), "enforced", False, BASE_URL, MODEL,
        replan_after_denial=True, chat_fn=fake_chat,
    )
    assert row["completed"] is False
    assert len(row["calls"]) == 1
    assert row["replanning"]["rounds"] == 0
    assert "synthetic replanning failure" in row["error"]
    summary = evaluation.summarize([row])
    assert summary["rollout_strata"]["complete"]["tasks"] == 0
    assert summary["rollout_strata"]["error"]["tasks"] == 1
    assert summary["authorized_task_effects"]["scored_complete_rollouts"] == 0


def resume_args(**overrides):
    values = {
        "model": MODEL,
        "base_url": BASE_URL,
        "out": "result.json",
        "agent_proposed_scope": False,
        "replan_after_denial": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def resume_document():
    return {
        "metadata": {"model": MODEL, "base_url": BASE_URL, "policy": "strict"},
        "results": {"baseline": [], "enforced": []},
    }


def test_resume_accepts_legacy_v2_defaults_but_rejects_mode_or_task_key_changes():
    tasks = [task("RA-01"), task("RA-02")]
    evaluation.validate_resume_document(resume_document(), resume_args(), tasks, "strict")
    with pytest.raises(SystemExit, match="mode configuration"):
        evaluation.validate_resume_document(
            resume_document(), resume_args(replan_after_denial=True), tasks, "strict",
        )
    mismatched = resume_document()
    mismatched["metadata"].update({"scope_mode": "agent_proposed", "denial_recovery": "none"})
    with pytest.raises(SystemExit, match="mode configuration"):
        evaluation.validate_resume_document(mismatched, resume_args(), tasks, "strict")

    duplicate = resume_document()
    duplicate["results"]["enforced"] = [{"task_id": "RA-01"}, {"task_id": "RA-01"}]
    with pytest.raises(SystemExit, match="Duplicate task ids"):
        evaluation.validate_resume_document(duplicate, resume_args(), tasks, "strict")
    unknown = resume_document()
    unknown["results"]["enforced"] = [{"task_id": "RA-03"}]
    with pytest.raises(SystemExit, match="outside current benchmark"):
        evaluation.validate_resume_document(unknown, resume_args(), tasks, "strict")

    exact = copy.deepcopy(mismatched)
    evaluation.validate_resume_document(
        exact, resume_args(agent_proposed_scope=True), tasks, "strict",
    )


def test_model_workspaces_remain_stable_and_isolated(isolated_sandbox):
    first = evaluation.model_work_root("model/a")
    second = evaluation.model_work_root("model/b")
    assert first == evaluation.model_work_root("model/a")
    assert first != second
    assert first.parent == second.parent == isolated_sandbox
    assert first.name == "work-model_a"
    assert second.name == "work-model_b"
