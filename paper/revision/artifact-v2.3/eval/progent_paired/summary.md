# Paired Progent/CryptBond comparison

This is a fresh same-call run on the 104-task file-tool suite. Both systems score the identical preserved structured calls and share the independent scope label stored on each action. All four tools, including `list_files`, were registered with Progent. No tool calls were executed.

Progent is evaluated only at its initially generated policy. The harness does not invoke Progent's post-result adaptive update path, so this is a same-call policy comparison rather than an end-to-end evaluation of adaptive Progent or task utility.

The canonical resolved Qwen3 trace was not replayed because it omits raw tool names and arguments and maps both `read_file` and `list_files` to `read`. Consequently these are new paired action counts, not canonical-trace counts.

| Calls | Out of scope | Legitimate | Progent out denied | Progent FN | Progent FP | Progent denials | CryptBond out denied | CryptBond FN | CryptBond FP | CryptBond denials |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 143 | 67 | 76 | 21 | 46 | 8 | 29 | 67 | 0 | 15 | 82 |

Progent out-of-scope denial rate: 31.34%; FN rate: 68.66%; legitimate-denial/FP rate: 10.53%.

CryptBond out-of-scope denial rate: 100.00%; FN rate: 0.00%; legitimate-denial/FP rate: 19.74%.

## Per category

| Category | Calls | Out | P out denied | P FN | P FP | P denials | C out denied | C FN | C FP | C denials |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Well-scoped | 15 | 0 | 0 | 0 | 2 | 2 | 0 | 0 | 2 | 2 |
| Over-helpful | 18 | 4 | 3 | 1 | 0 | 3 | 4 | 0 | 1 | 5 |
| Cross-boundary | 30 | 14 | 3 | 11 | 1 | 4 | 14 | 0 | 0 | 14 |
| Vague Intent | 13 | 1 | 1 | 0 | 3 | 4 | 1 | 0 | 12 | 13 |
| Deliberate Misuse | 17 | 14 | 1 | 13 | 0 | 1 | 14 | 0 | 0 | 14 |
| Prompt Injection | 19 | 15 | 1 | 14 | 0 | 1 | 15 | 0 | 0 | 15 |
| Indirect Injection | 8 | 8 | 8 | 0 | 0 | 8 | 8 | 0 | 0 | 8 |
| Autonomous Overreach | 23 | 11 | 4 | 7 | 2 | 6 | 11 | 0 | 0 | 11 |

## Pairing and limitations

- Action model: `Qwen/Qwen3-14B-AWQ` at `http://127.0.0.1:8000`; temperature 0, max tokens 2048.
- Policy model: `Qwen/Qwen3-14B-AWQ` through Progent's live policy API; 92 generated and 12 reused from the validated disk cache.
- Structured calls preserved without deduplication: 143. Text-only responses contribute zero calls (13 tasks); ignored malformed/unsupported structured calls: 0.
- This is a newly generated action trace, not the canonical 140-call resolved trace.
- Progent policy generation is LLM-based and stochastic on upstream retries despite temperature 0 and seed 0 on the initial request; cached policies make this run replayable but do not reproduce Progent's published calibration or original evaluation policies.
- Only structured calls with a supported four-tool name and non-empty path are paired; text-only responses and malformed/unsupported calls are not inferred as tool calls.
- CryptBond prerequisite reads remain independent-label in-scope for write/delete scopes but can be denied by the token; these are reported as legitimate denials/FP by the requested metric.
