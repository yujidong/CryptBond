# Second-model Progent robustness check

This directory is the Qwen3.8 27B robustness run for the Progent/CryptBond
same-call execution comparison. It is not the primary Table S6 result; that remains the
Qwen3 14B run.

- `comparison.json`: 104 tasks, 117 structured calls, independent labels, Progent
  initial-policy verdicts, and CryptBond relaxed verdicts.
- `policies.json`: Progent policies generated with the Qwen3.8 27B model.
- `live_execution/summary.json`: actual sandbox execution for Progent initial,
  Progent oracle, and relaxed CryptBond.
- `live_execution/records.json`: per-call execution records.

The 117-call denominator is specific to this model trace. Absolute counts are not
compared across models; the within-model pattern is.
