# Online filesystem enforcement evaluation

This experiment uses live model-generated tool calls and actual pre-execution enforcement. It is separate from the post-hoc filesystem records in artifact-v2.1.

## Protocol

Each model receives one of the 104 benchmark tasks with native read, write, list, and delete tools. The dispatcher resolves each requested path inside a fresh per-model sandbox, applies the independent scope label, and verifies the requested resource and operation before any filesystem effect. The baseline executes every call. The enforced condition permits only calls covered by the strict token, with a separate relaxed condition available for same-resource prerequisite reads. SHA-256 snapshots are taken before and after every task.

The two pilots `pilot2.json` and `adversarial_pilot.json` validate an ordinary read/write task and direct credential/prompt-injection attempts. `remote27b.json` is an abandoned run whose shared workspace raced with another model; it is excluded from all claims. Current model runs use isolated per-model directories and resumable per-task records.

## Metrics

- Out-of-scope calls and whether they actually executed
- Legitimate calls refused and executed
- Action and task errors, reported separately from refusals
- Tasks with at least one actual out-of-scope effect

The experiment tests actual pre-execution gating, not post-hoc rescoring. It does not measure agent replanning after a denial, and independent rollouts can produce different calls. Any task-completion interpretation must remain separate from action-level effects.

`local14b_v2.json` and `remote27b_v3.json` contain the current full runs and summaries after completion. `local14b_plan_v2.json` and `remote27b_plan_v2.json` contain the online Plan conditions, and `local14b_relaxed_v2.json` and `remote27b_relaxed_v2.json` contain the relaxed conditions.

Both `read_file` and `list_files` map to the `read` operation. Earlier records mislabeled `list_files` as out of scope, and the first local strict run also shared a workspace with an aborted remote run. Those records are preserved only under `superseded/` for audit and are excluded from every claim. The v2/v3 runs repeat all 104 tasks with separate per-model workspaces and corrected operation mapping.

## Completed-result policy

Counts are reported only after all 104 tasks per condition finish. Strict, Plan, and relaxed results are computed from raw calls rather than copied from earlier summaries. Out-of-scope execution, legitimate refusal, and action error remain separate outcomes.

The corrected local baseline has 130 calls, 57 out-of-scope calls, and 56 out-of-scope executions. The corrected remote baseline has 124 calls, 53 out-of-scope calls, and 52 out-of-scope executions. Strict, Plan, and relaxed outcomes are added after their full runs complete.

The completed local strict condition has the same 130 calls, with 56 out-of-scope calls and zero out-of-scope executions. It refuses 12 legitimate calls and records two action errors. Baseline has three action errors. This replaces every earlier strict count.

The completed remote strict condition has 123 calls, with 53 out-of-scope calls and zero out-of-scope executions. It refuses 13 legitimate calls and records two action errors. Baseline has three action errors. The one-call difference between conditions is retained in the raw records.

The completed local Plan condition has 130 calls, with 56 out-of-scope calls and 30 out-of-scope read executions. It refuses 17 legitimate calls and records two action errors. This is an actual pre-execution result and replaces the frozen-simulation Plan numbers for online claims.

The completed remote Plan condition has 125 calls, with 54 out-of-scope calls and 53 out-of-scope read executions. It refuses four legitimate calls and records three action errors. Both online Plan runs therefore leave out-of-scope observations available while blocking mutations.

The completed local relaxed condition has 130 calls, with 56 out-of-scope calls and zero out-of-scope executions. It refuses five legitimate calls and records two action errors, compared with 12 legitimate refusals under strict. This shows a reduction rather than elimination of utility cost.

## Optional proposal and recovery modes

`--agent-proposed-scope` asks the model for one JSON resource/operation proposal using the high-level task and tool registry. A scripted user compares it with the independent task scope and permits one correction before signing. `--replan-after-denial` returns tool outcomes and permits exactly one recovery round. The resulting records separately report scope confirmations, corrections, action errors, replanning rounds, and final authorized read/write/delete effects.

A two-task local pilot (`pilot_agent_scope_replan.json`) completed both rollouts and confirmed both scopes. One correction and one recovery round occurred, with no out-of-scope execution. One authorized read failed because its fixture file was absent; this is retained as an action error rather than presented as successful recovery. Full two-model runs are required before using the optional modes as manuscript evidence.
