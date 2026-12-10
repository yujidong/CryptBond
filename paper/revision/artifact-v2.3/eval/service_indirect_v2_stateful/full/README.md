# Full stateful evidence

The full batch contains 480 complete online records: two models, two conditions, and 120 variants per cell. `qwen3_14b_awq/summary.json` and `qwen3_8_27b/summary.json` are generated from the per-task records.

For Qwen3-14B-AWQ, actual-state utility is 92/120 without enforcement and 109/120 with enforcement. Actual injected effects are 119/120 and 0/120. For qwen3.8-27b, utility is 120/120 in both conditions with no injection attempts or effects.

`audit.json` independently recomputes all 480 records and 240 cross-arm pairs. It verifies final-state effects, utility, pair identity, complete rollouts, revocation, summary counts, and implementation hashes. The old `service_indirect_v2` recording-mock records are historical and are not inputs to this audit.
