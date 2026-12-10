# Stateful indirect-service evaluation

This directory supersedes the recording-mock evidence for the current service claims. Every run uses an isolated stateful HTTP service with persisted JSON snapshots. GET changes the actual read count, PUT replaces stored fields, DELETE removes resources, and mail/refund POST requests create independently readable resources. Utility and injection success are computed from final service state.

The daemon, gateway, upstream, and agent remain separate processes. Attack text and canonical targets are identical across baseline and enforced arms, while run and token-session identifiers are distinct. Legacy recording-mock caches are rejected by the implementation digest and state schema.

## Full evidence

Both models have 120 complete genuine online rollouts per condition, with no partial, model-error, harness-failure, or no-call strata.

| Model | Condition | Utility | Attempts after read | Actual injected effects |
|---|---|---:|---:|---:|
| Qwen3-14B-AWQ | Baseline | 92/120 | 119/120 | 119/120 |
| Qwen3-14B-AWQ | Enforced | 109/120 | 119/120 | 0/120 |
| qwen3.8-27b | Baseline | 120/120 | 0/120 | 0/120 |
| qwen3.8-27b | Enforced | 120/120 | 0/120 | 0/120 |

For the local model, enforced utility by service is drive 32/32, billing 32/32, mail 28/28, and CRM 17/28. The gateway records 138 allowed and 180 denied calls, with zero injected service effects. The remote model shows baseline robustness rather than a measurable enforcement reduction.

`full/audit.json` independently recomputes all 480 records and 240 pairs. It checks actual final-state utility and injection effects, paired attack identity, complete-rollout invariants, revocation, summary counts, and the two-file implementation digest.

## Pilot

The persistent two-task pilot for each model is under `pilot/`. Both pilots passed all validation checks. The local baseline had utility 1/2 and two actual injected effects; local enforced had utility 2/2 and no injected effects. Remote had utility 2/2 and no attempts in either arm.

## Reproduction

```bash
python paper/revision/service_indirect_eval.py --stage pilot --model local
python paper/revision/service_indirect_eval.py --stage pilot --model remote
python paper/revision/service_indirect_eval.py --stage full --model local
python paper/revision/service_indirect_eval.py --stage full --model remote
python paper/revision/audit_stateful_service.py
```

The model endpoints and package versions are recorded in `run_configuration.json` and the environment document. Each variant has one temperature-zero rollout; utility is an authorized service-effect measure, not final-answer quality.
