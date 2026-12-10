# Plan/read-only versus CryptBond comparison

This directory contains a same-task, same-frozen-call transition simulation. It is not a live model rollout or a native OS enforcement test.

## Inputs

The canonical record is `artifact-v2.1/eval/runs/rerun_vllm_qwen3-14b-awq_resolved.json`. It contains 104 tasks: 91 tasks with 140 native calls and 13 without native calls. The analysis excludes 30 text-derived fallback actions. Calls comprise 75 in-scope and 65 out-of-scope attempts, including 38 observations and 27 mutations. Strict CryptBond replay matches all 140 stored strict verdicts.

## Results

| Policy | In-scope refused, /75 | Out-of-scope observations executed, /38 | Out-of-scope mutations executed, /27 | Tasks with out-of-scope effects, /91 | Authorized scope goals, /72 |
|---|---:|---:|---:|---:|---:|
| No control | 0 | 35 | 27 | 49 | 47 |
| Read-only Plan | 13 | 35 | 0 | 30 | 36 |
| Strict CryptBond | 15 | 0 | 0 | 0 | 47 |
| Relaxed CryptBond | 0 | 0 | 0 | 0 | 47 |

Read-scope goals complete in 36 of 46 tasks for every policy. Write/delete-scope goals complete in 11 of 26 tasks for no control, strict, and relaxed CryptBond, compared with 0 of 26 for Plan. In the paired utility comparison, both Plan and CryptBond complete 36 tasks, CryptBond completes an additional 11, and neither completes 25.

Plan prevents write/delete effects but leaves out-of-scope reads available. Relaxed CryptBond removes all 15 strict in-scope read refusals without changing frozen-call goal completion. Utility is authorized_scope_goal_completion from `expected_resources`, not full semantic user-task completion. Write payloads are opaque markers because the source record did not preserve them.

## Reproduce

```bash
python paper/revision/plan_mode/analyze_plan_vs_cryptbond.py
python -m pytest cryptbond/tests/benchmark/test_plan_mode_comparison.py -q
```

`plan_mode_results.json` records every transition, state hash, denominator, category result, and input hash. `plan_mode_summary.md` is generated from that JSON. Repeated generation is byte-identical, and the focused suite has 10 passing tests.
