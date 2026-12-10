# Matched AgentDojo policy comparison

`agentdojo_matched.py` is a single-writer, resumable driver for declared-target and exact-argument scope policies. It avoids the duplicate-process behavior observed in the older Windows venv launcher by using system Python with the AgentDojo dependency directory supplied through `PYTHONPATH`.

The current comparison uses Qwen3.8-27B for every user, four users per suite, and the same two injection tasks per user in both policies. Temperature is explicitly 0.0. Strict scope requires the exact argument key set and equal normalized values. Baseline and enforced outcomes are recorded independently for benign tasks and task-injection pairs. Each condition is a fresh rollout, so the design matches task identity and model rather than claiming identical traces.

The `remote_decl27_matched_v6` and `remote_strict27_matched_v6` directories contain the per-user records and `_summary.json`. Earlier versioned directories contain aborted duplicate or unbounded attempts and are excluded. The full declared 949-pair result in artifact-v2.1 remains the main external benchmark; this matched subset is used only to compare scope strictness.

A run is complete only when all 16 users per policy have records, the summary reports the same model and matching denominators, and no process is still writing. The extended verifier checks those conditions instead of treating a partial JSON as complete evidence.
