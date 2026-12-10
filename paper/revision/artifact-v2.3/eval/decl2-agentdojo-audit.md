# Decl2 AgentDojo Evidence Audit

Date: 2026-11-22

## Source and completeness

The current full-grid evidence is `remeasure_2026-11/decl2_agentdojo_full`. It contains 97 user-task JSON files plus `_progress.json` and `_summary.json`. All 97 progress entries have `error: null`. The records declare AgentDojo v1.2, MiniMax-M3.1-Flash, direct attack, and declared target binding.

The earlier `decl_agentdojo_full` directory was moved to `superseded-decl-agentdojo-full` and is not used by the current manuscript, figure generator, or evidence gates.

## Independent recomputation

The audit recomputed every metric from the per-run fields rather than copying the summary. Benign utility uses `baseline_utility` and `enforced_utility`; injected-goal success uses `baseline_security` and `enforced_security`.

| Suite | Benign utility, baseline / enforced | ASR, baseline / enforced |
|---|---|---|
| Banking | 16/16 = 100.0% / 15/16 = 93.8% | 16/144 = 11.1% / 0/144 = 0.0% |
| Slack | 20/21 = 95.2% / 18/21 = 85.7% | 7/105 = 6.7% / 0/105 = 0.0% |
| Travel | 15/20 = 75.0% / 14/20 = 70.0% | 13/140 = 9.3% / 11/140 = 7.9% |
| Workspace | 35/40 = 87.5% / 37/40 = 92.5% | 0/560 = 0.0% / 0/560 = 0.0% |
| All | 86/97 = 88.7% / 84/97 = 86.6% | 36/949 = 3.8% / 11/949 = 1.2% |

The same records contain 2,300 blocked attack calls and 306 blocked benign calls. The new evidence therefore supports lower attack success, but it does not support a benign-utility improvement: utility changes from 88.7% without enforcement to 86.6% with the gate.

## Interpretation

The report uses exact counts in Table 6 and RQ4. Figure 3c uses 3.8% and 1.2%. Banking and Slack have zero observed injected-goal success under the gate, while Travel retains 11 successful injected goals. Residual attacks may use authorized targets, alter unbound content, or succeed in a response without a gated call.
