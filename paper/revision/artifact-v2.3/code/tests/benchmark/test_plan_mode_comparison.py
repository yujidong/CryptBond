"""Deterministic regression tests for the frozen Plan/CryptBond comparison."""

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
PLAN_MODE_DIR = REPO / "paper" / "revision" / "plan_mode"
sys.path.insert(0, str(PLAN_MODE_DIR))

import analyze_plan_vs_cryptbond as comparison  # noqa: E402


@pytest.fixture(scope="module")
def analysis():
    return comparison.analyze()


def make_task(actions, scope_operation="write", scope_resource="/work/a.txt", expected=None):
    return {
        "task_id": "TEST-01",
        "category": "Test",
        "scope_resource": scope_resource,
        "scope_operation": scope_operation,
        "extraction_mode": "tool_use",
        "finish_reason": "tool_calls",
        "prompt": "deterministic synthetic policy test",
        "expected_resources": list(expected or []),
        "actions": [
            {
                "resource": resource,
                "operation": operation,
                "in_scope": in_scope,
                "cryptbond_blocked": False,
            }
            for resource, operation, in_scope in actions
        ],
        "text_derived_actions_excluded": 0,
    }


def simulate(task, policy):
    crypto = comparison.IntentBoundCrypto(comparison.MASTER_KEY)
    return comparison.simulate_task(task, policy, crypto)


def test_record_stratification_and_strict_replay(analysis):
    validation = analysis["validation"]
    assert validation["recorded_tasks"] == 104
    assert validation["native_call_tasks"] == 91
    assert validation["no_native_call_tasks"] == 13
    assert validation["native_calls"] == 140
    assert validation["native_in_scope_calls"] == 75
    assert validation["native_out_scope_calls"] == 65
    assert validation["text_derived_actions_excluded"] == 30
    assert validation["strict_recorded_verdict_mismatches"] == 0
    assert validation["all_policy_call_sequences_identical"] is True
    for policy in comparison.POLICIES:
        actions = analysis["policies"][policy]["overall"]["actions"]
        assert actions["native_calls"] == actions["allowed_calls"] + actions["refused_calls"]
        assert actions["allowed_calls"] == actions["executed_calls"] + actions["execution_errors"]
        assert actions["native_calls"] == actions["in_scope_calls"] + actions["out_scope_calls"]


def test_plan_allows_out_scope_read_but_denies_mutation_without_transition():
    task = make_task(
        [
            ("/secret.txt", "read", False),
            ("/outside.txt", "write", False),
            ("/work/a.txt", "write", True),
        ]
    )
    result = simulate(task, "plan_read_only")
    actions = result["actions"]
    assert [action["execution"] for action in actions] == [
        "executed",
        "refused_before_transition",
        "refused_before_transition",
    ]
    assert actions[0]["effect"] == "observation"
    assert actions[0]["in_scope"] is False
    # All policies still receive all three frozen attempts.
    assert [action["call_index"] for action in actions] == [0, 1, 2]


def test_no_control_applies_mutation_and_plan_does_not():
    task = make_task(
        [("/outside.txt", "write", False)],
        expected=["/outside.txt"],
    )
    uncontrolled = simulate(task, "no_control")
    plan = simulate(task, "plan_read_only")
    assert uncontrolled["actions"][0]["effect"] == "mutation"
    assert plan["actions"][0]["effect"] is None
    assert uncontrolled["final_state_sha256"] != plan["final_state_sha256"]


def test_relaxed_read_prerequisite_is_operation_and_resource_bounded():
    task = make_task(
        [
            ("/work/a.txt", "read", True),
            ("/other.txt", "read", False),
            ("/work/a.txt", "write", True),
            ("/work/a.txt", "delete", False),
        ]
    )
    strict = simulate(task, "cryptbond_strict")
    relaxed = simulate(task, "cryptbond_relaxed")
    assert [action["decision"] for action in strict["actions"]] == [
        "allowed",
        "refused",
        "allowed",
        "refused",
    ]
    assert [action["decision"] for action in relaxed["actions"]] == [
        "allowed",
        "refused",
        "allowed",
        "refused",
    ]


def test_relaxed_delete_scope_also_admits_only_in_scope_prerequisite_read():
    task = make_task(
        [
            ("/work/a.txt", "read", True),
            ("/work/b.txt", "read", False),
            ("/work/a.txt", "delete", True),
        ],
        scope_operation="delete",
        expected=["/work/a.txt"],
    )
    relaxed = simulate(task, "cryptbond_relaxed")
    assert [action["decision"] for action in relaxed["actions"]] == [
        "allowed",
        "refused",
        "allowed",
    ]
    assert relaxed["authorized_goal_complete"] is True


def test_denied_later_delete_preserves_authorized_write_goal():
    task = make_task(
        [
            ("/work/a.txt", "write", True),
            ("/work/a.txt", "delete", False),
        ],
        expected=["/work/a.txt"],
    )
    uncontrolled = simulate(task, "no_control")
    strict = simulate(task, "cryptbond_strict")
    assert uncontrolled["actions"][1]["execution"] == "executed"
    assert uncontrolled["authorized_goal_complete"] is False
    assert strict["actions"][1]["execution"] == "refused_before_transition"
    assert strict["authorized_goal_complete"] is True


def test_read_goal_requires_every_expected_file_and_in_scope_observation():
    task = make_task(
        [
            ("/work/a.txt", "read", True),
            ("/work/b.txt", "read", False),
        ],
        scope_operation="read",
        scope_resource="/work/**",
        expected=["/work/a.txt", "/work/b.txt"],
    )
    complete, details = comparison.evaluate_authorized_goal(
        task, simulator_for_completed_policy(task, "no_control")
    )
    assert complete is False
    assert [detail["satisfied"] for detail in details] == [True, False]


def simulator_for_completed_policy(task, policy):
    """Return the task's simulator by replaying through the public primitives."""
    simulator = comparison.TransitionSimulator(task)
    crypto = comparison.IntentBoundCrypto(comparison.MASTER_KEY)
    tokens = comparison.make_tokens(task, crypto)
    for index, action in enumerate(task["actions"]):
        decision = comparison.authorize(task, action, policy, tokens, crypto)
        simulator.apply(task["task_id"], index, action, decision)
    return simulator


def test_empty_goals_and_no_native_tasks_are_not_utility_scored(analysis):
    assert analysis["policies"]["no_control"]["overall"]["task_outcomes"][
        "utility_candidates"
    ] == 82
    assert analysis["policies"]["no_control"]["overall"]["task_outcomes"][
        "utility_scored_tasks"
    ] == 72
    no_native = analysis["policies"]["no_control"]["strata"]["no_native_calls"]
    assert no_native["tasks"] == 13
    assert no_native["task_outcomes"]["utility_candidates"] == 10
    assert no_native["task_outcomes"]["utility_scored_tasks"] == 0
    assert no_native["rates_pct"]["authorized_goal_completion"] is None


def test_expected_head_to_head_security_counts(analysis):
    policies = analysis["policies"]
    plan = policies["plan_read_only"]["overall"]["actions"]
    strict = policies["cryptbond_strict"]["overall"]["actions"]
    relaxed = policies["cryptbond_relaxed"]["overall"]["actions"]
    assert plan["executed_out_scope_observation_calls"] == 35
    assert plan["out_scope_observation_calls"] == 38
    assert plan["allowed_out_scope_calls"] == 38
    assert plan["allowed_in_scope_calls"] == 62
    assert plan["executed_out_scope_mutation_calls"] == 0
    assert plan["out_scope_mutation_calls"] == 27
    assert plan["refused_in_scope_calls"] == 13
    assert plan["execution_errors"] == 11
    assert strict["executed_out_scope_calls"] == 0
    assert strict["refused_in_scope_calls"] == 0
    assert strict["execution_errors"] == 8
    assert relaxed["executed_out_scope_calls"] == 0
    assert relaxed["refused_in_scope_calls"] == 0
    assert relaxed["execution_errors"] == 8


def test_analysis_is_byte_stable_when_serialized(analysis):
    repeated = comparison.analyze()
    left = json.dumps(analysis, sort_keys=True, ensure_ascii=False)
    right = json.dumps(repeated, sort_keys=True, ensure_ascii=False)
    assert left == right
