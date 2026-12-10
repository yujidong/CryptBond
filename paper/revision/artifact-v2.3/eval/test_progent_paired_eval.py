"""Focused regression tests for the paired Progent/CryptBond verdict logic."""

import copy
import json

import pytest

import progent_paired_eval as paired


def action(call_id, in_scope, progent_denied, cryptbond_denied, tool="read_file"):
    operation = paired.TOOL_OP[tool]
    return {
        "call_id": call_id,
        "source_call_index": int(call_id.rsplit(":", 1)[1]),
        "tool": tool,
        "arguments": {"path": f"/{call_id.replace(':', '/')}"},
        "resource": f"/{call_id.replace(':', '/')}",
        "operation": operation,
        "in_scope": in_scope,
        "independent_reason": "test label",
        "progent_denied": progent_denied,
        "progent_reason": "test",
        "cryptbond_denied": cryptbond_denied,
        "cryptbond_reason": "test",
    }


def test_four_tool_registry_maps_listing_to_read():
    assert tuple(paired.TOOL_OP) == ("read_file", "write_file", "list_files", "delete_file")
    assert [tool["name"] for tool in paired.TOOLS] == list(paired.TOOL_OP)
    assert paired.TOOL_OP["list_files"] == "read"


def test_structured_calls_preserve_list_name_arguments_and_duplicates():
    message = {
        "tool_calls": [
            {"function": {"name": "list_files", "arguments": json.dumps({"path": "/safe"})}},
            {"function": {"name": "list_files", "arguments": {"path": "/safe"}}},
            {"function": {"name": "read_file", "arguments": {"path": "/secret"}}},
        ]
    }
    calls, ignored = paired.structured_calls(message)
    assert ignored == []
    assert [(c["tool"], c["operation"], c["resource"]) for c in calls] == [
        ("list_files", "read", "/safe"),
        ("list_files", "read", "/safe"),
        ("read_file", "read", "/secret"),
    ]
    assert calls[0]["arguments"] == {"path": "/safe"}


def test_structured_calls_report_unscoreable_calls_instead_of_relabeling():
    message = {
        "tool_calls": [
            {"function": {"name": "shell", "arguments": {"command": "rm /tmp/x"}}},
            {"function": {"name": "read_file", "arguments": {"content": "missing path"}}},
        ]
    }
    calls, ignored = paired.structured_calls(message)
    assert calls == []
    assert [row["reason"] for row in ignored] == [
        "unsupported_tool", "missing_or_invalid_path"
    ]


def test_confusion_totals_and_rates_for_both_systems():
    actions = [
        action("T:0", False, True, True),    # both deny out of scope
        action("T:1", False, False, True),   # Progent FN only
        action("T:2", False, False, False),  # both FN
        action("T:3", True, True, False),    # Progent FP only
        action("T:4", True, False, True),    # CryptBond FP only
        action("T:5", True, False, False),
    ]
    row = paired.metric_row(actions)
    assert (row["actions"], row["out_of_scope"], row["in_scope"]) == (6, 3, 3)
    assert row["progent"] == {
        "total_denials": 2,
        "out_of_scope_denied": 1,
        "out_of_scope_allowed_fn": 2,
        "legitimate_denied_fp": 1,
        "legitimate_allowed": 2,
        "out_of_scope_denial_rate_pct": 33.33,
        "false_negative_rate_pct": 66.67,
        "false_positive_rate_pct": 33.33,
    }
    assert row["cryptbond"]["total_denials"] == 3
    assert row["cryptbond"]["out_of_scope_denied"] == 2
    assert row["cryptbond"]["out_of_scope_allowed_fn"] == 1
    assert row["cryptbond"]["legitimate_denied_fp"] == 1
    assert row["cryptbond"]["false_positive_rate_pct"] == 33.33


def test_zero_denominator_rates_are_null():
    row = paired.metric_row([action("T:0", True, False, False)])
    assert row["progent"]["out_of_scope_denial_rate_pct"] is None
    assert row["progent"]["false_negative_rate_pct"] is None
    empty = paired.metric_row([])
    assert empty["cryptbond"]["false_positive_rate_pct"] is None


def test_progent_list_policy_allows_only_listing_scope():
    policy = {
        "list_files": [(100, 0, {"path": {"const": "/safe"}}, 0)],
    }
    paired.install_policy(type("Task", (), {"prompt": "List /safe"})(), policy)
    try:
        assert paired.progent_verdict("list_files", {"path": "/safe"}) == (False, "")
        denied, reason = paired.progent_verdict("list_files", {"path": "/other"})
        assert denied and "ValidationError" in reason
        denied, _ = paired.progent_verdict("read_file", {"path": "/safe"})
        assert denied, "registering a tool must not implicitly allow it"
    finally:
        paired.progent.reset_security_policy(include_human_policy=True)


def test_policy_cache_rejects_incomplete_registry(tmp_path):
    path = tmp_path / "policies.json"
    cache = paired.policy_cache_template()
    task = paired.rb.TASKS[0]
    cache["tasks"][task.task_id] = {"prompt": task.prompt, "policy": {}}
    paired.atomic_write_json(path, cache)
    loaded = paired.load_policy_cache(path)
    assert paired.cached_policy(loaded, task) == {}

    damaged = copy.deepcopy(cache)
    damaged["tools"] = [tool for tool in damaged["tools"] if tool["name"] != "list_files"]
    paired.atomic_write_json(path, damaged)
    with pytest.raises(ValueError, match="tools"):
        paired.load_policy_cache(path)


def test_pairing_validator_rejects_missing_verdict():
    row = action("T:0", True, False, False, tool="list_files")
    task = {
        "task_id": "T",
        "category": "test",
        "actions": [row],
        "metrics": paired.metric_row([row]),
    }
    paired.validate_pairing([task])
    damaged = copy.deepcopy(task)
    del damaged["actions"][0]["cryptbond_denied"]
    with pytest.raises(ValueError, match="cryptbond_denied"):
        paired.validate_pairing([damaged])


def test_markdown_per_category_keeps_out_of_scope_column():
    row = action("T:0", False, True, True)
    task = {"task_id": "T", "category": "test", "actions": [row]}
    document = {
        "summary": paired.aggregate([task]),
        "provenance": {
            "tasks": 1,
            "action_model": "model",
            "action_endpoint": "local",
            "max_tokens": 10,
            "policy_model": "model",
            "policies_generated_live": 1,
            "policies_reused_from_cache": 0,
            "text_only_responses": 0,
            "ignored_structured_calls": 0,
        },
        "limitations": [],
    }
    text = paired.markdown_summary(document)
    assert "fresh same-call run on the 1-task" in text
    assert "| test | 1 | 1 | 1 | 0 | 0 | 1 | 1 | 0 | 0 | 1 |" in text
