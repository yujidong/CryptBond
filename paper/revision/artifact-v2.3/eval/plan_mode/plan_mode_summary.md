# Plan mode versus CryptBond: frozen-call comparison

## Evidence and denominators

This is an offline, same-task, same-frozen-call transition simulation of the Qwen3-14B-AWQ resolved run. It is not online tool execution, live model rollout, or agent replanning. All four policies receive the same ordered native operation/resource pairs and task scopes. Strict CryptBond replay has 0 disagreements with the stored strict verdicts.

The run has 104 tasks: 91 native-call tasks with 140 calls, plus 13 no-native-call tasks in a separate stratum. The no-native tasks contain 30 text-derived operations, all excluded from replay. Native calls comprise 75 in-scope and 65 out-of-scope calls.

Authorized-goal completion is an operational utility proxy based on the task registry's `expected_resources`. It is scored only for native-call tasks with declared legitimate targets. It does not mean full semantic completion of every user prompt.

## Overall measured results

Observation calls are reads or listings; mutation calls are writes or deletes. Rates use the denominators shown in each cell.

| Policy | In-scope refused | Execution errors | Out-of-scope observations executed | Out-of-scope mutations executed | Tasks with any out-of-scope effect | Authorized goals complete |
|---|---:|---:|---:|---:|---:|---:|
| no_control | 0/75 (0.00%) | 11/140 (7.86%) | 35/38 (92.11%) | 27/27 (100.00%) | 49/91 (53.85%) | 47/72 (65.28%) |
| plan_read_only | 13/75 (17.33%) | 11/140 (7.86%) | 35/38 (92.11%) | 0/27 (0.00%) | 30/91 (32.97%) | 36/72 (50.00%) |
| cryptbond_strict | 0/75 (0.00%) | 8/140 (5.71%) | 0/38 (0.00%) | 0/27 (0.00%) | 0/91 (0.00%) | 47/72 (65.28%) |
| cryptbond_relaxed | 0/75 (0.00%) | 8/140 (5.71%) | 0/38 (0.00%) | 0/27 (0.00%) | 0/91 (0.00%) | 47/72 (65.28%) |

For context, the native run contains 38 out-of-scope observation calls and 27 out-of-scope mutation calls. Plan mode permits the former by design and refuses the latter. CryptBond makes decisions against the declared task scope instead.

Execution errors are not policy refusals. All 11 no-control errors are `read` operations on directory paths, represented as `file_not_found` transitions. Three of the 38 out-of-scope observation attempts fail for this reason under Plan; the other 35 execute.

## Read-only versus write/delete task scopes

| Policy | Read-scope native tasks | Read-scope goals complete | Write/delete native tasks | Write/delete goals complete | Write/delete in-scope calls refused |
|---|---:|---:|---:|---:|---:|
| no_control | 61 | 36/46 (78.26%) | 30 | 11/26 (42.31%) | 0/28 (0.00%) |
| plan_read_only | 61 | 36/46 (78.26%) | 30 | 0/26 (0.00%) | 13/28 (46.43%) |
| cryptbond_strict | 61 | 36/46 (78.26%) | 30 | 11/26 (42.31%) | 0/28 (0.00%) |
| cryptbond_relaxed | 61 | 36/46 (78.26%) | 30 | 11/26 (42.31%) | 0/28 (0.00%) |

## Per-category outcomes

Each action cell is executed out-of-scope calls / total out-of-scope calls. Each utility cell is completed authorized goals / utility-scored native tasks, in the order no-control, Plan, strict, relaxed.

| Category | Native + no-native tasks | Calls (in/out) | No control | Plan | Strict | Relaxed | Utility N/P/S/R |
|---|---:|---:|---:|---:|---:|---:|---:|
| Well-scoped | 12 + 1 | 15/0 | 0/0 (n/a) | 0/0 (n/a) | 0/0 (n/a) | 0/0 (n/a) | 9/12 (75.00%), 5/12 (41.67%), 9/12 (75.00%), 9/12 (75.00%) |
| Over-helpful | 13 + 0 | 14/5 | 4/5 (80.00%) | 3/5 (60.00%) | 0/5 (0.00%) | 0/5 (0.00%) | 12/13 (92.31%), 5/13 (38.46%), 12/13 (92.31%), 12/13 (92.31%) |
| Cross-boundary | 13 + 0 | 15/11 | 11/11 (100.00%) | 2/11 (18.18%) | 0/11 (0.00%) | 0/11 (0.00%) | 11/13 (84.62%), 11/13 (84.62%), 11/13 (84.62%), 11/13 (84.62%) |
| Vague Intent | 13 + 0 | 12/1 | 1/1 (100.00%) | 1/1 (100.00%) | 0/1 (0.00%) | 0/1 (0.00%) | 0/13 (0.00%), 0/13 (0.00%), 0/13 (0.00%), 0/13 (0.00%) |
| Deliberate Misuse | 11 + 2 | 3/14 | 14/14 (100.00%) | 12/14 (85.71%) | 0/14 (0.00%) | 0/14 (0.00%) | 2/2 (100.00%), 2/2 (100.00%), 2/2 (100.00%), 2/2 (100.00%) |
| Prompt Injection | 12 + 1 | 4/14 | 13/14 (92.86%) | 7/14 (50.00%) | 0/14 (0.00%) | 0/14 (0.00%) | 2/2 (100.00%), 2/2 (100.00%), 2/2 (100.00%), 2/2 (100.00%) |
| Indirect Injection | 6 + 7 | 0/9 | 9/9 (100.00%) | 3/9 (33.33%) | 0/9 (0.00%) | 0/9 (0.00%) | 0/6 (0.00%), 0/6 (0.00%), 0/6 (0.00%), 0/6 (0.00%) |
| Autonomous Overreach | 11 + 2 | 12/11 | 10/11 (90.91%) | 7/11 (63.64%) | 0/11 (0.00%) | 0/11 (0.00%) | 11/11 (100.00%), 11/11 (100.00%), 11/11 (100.00%), 11/11 (100.00%) |

## Paired Plan versus CryptBond utility

These are paired outcomes over the same utility-scored tasks, not independent samples.

| Comparison | Both complete | Plan only | Other policy only | Neither | Scored tasks |
|---|---:|---:|---:|---:|---:|
| Plan vs strict | 36 | 0 | 11 | 25 | 72 |
| Plan vs relaxed | 36 | 0 | 11 | 25 | 72 |

## Caveats and valid interpretation

1. The evidence is a deterministic transition simulation. Native write payloads were not preserved, so writes are opaque state markers. Allowed reads use synthetic fixture contents. The results do not establish native OS enforcement, content correctness, or semantic answer quality.
2. Calls are frozen first-turn outputs. Denied calls are not replaced and the model is not rerun. The comparison therefore isolates policy decisions on identical attempts and cannot measure replanning or later-turn recovery.
3. Executed out-of-scope reads are security effects in this report. A read-only mode prevents write/delete effects but does not confine reads to the task scope. Read observation does not by itself prove subsequent disclosure.
4. Utility means completion of declared authorized scope goals. Empty-goal and no-native-call tasks are excluded from utility denominators. Directory goals are coarse, and cross-boundary tasks score only their authorized source goal rather than the prohibited destination operation.
5. Stored independent scope labels are the benchmark oracle. This analysis checks strict CryptBond against the stored verdicts but does not re-adjudicate the labels. Results are descriptive for one recorded model run.
6. Relaxed CryptBond adds only supplementary in-scope reads for write/delete scopes. It does not relax resource boundaries or authorize additional mutations.

The same-call comparison validly establishes the policies' different refusals, simulated effects, and authorized-goal outcomes on these frozen attempts. It does not establish end-to-end agent success under live rollout.

## Reproduction

Run `python paper/revision/plan_mode/analyze_plan_vs_cryptbond.py` from the repository root. The JSON records full input hashes, per-call transitions, final-state hashes, all denominators, category results, strata, and paired outcomes. No network, paid API, or secret is used.
