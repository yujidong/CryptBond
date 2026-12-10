# Measurement environment

The manifest distinguishes deterministic verification, live online runs, frozen transition simulation, and post-hoc rescoring. Cloud model identifiers do not expose weight fingerprints, so provider-side drift remains possible.

## Controlled and parser records

The controlled runs use Python 3.13.9 on Windows 11 with an Intel i9-14900K and 128 GB RAM. The current microbenchmark uses the pinned record included under `code/tests/benchmark/results/`. The parser scorer is `code/tests/benchmark/intent_parser_evaluation.py`; resource accuracy uses only cases with an expected resource.

## Agent frameworks and models

- OpenClaw 2026.6.10 for the older filesystem records. Filesystem actions are detected from snapshots before post-hoc verdicts are computed.
- vLLM 0.26.0+cu128 for Qwen2.5-7B-Instruct (revision a09a354), Qwen3-14B-AWQ (31c69ef), and Qwen3-32B-AWQ (0499c3a). The OpenClaw Qwen 14B run uses YaRN context 65536.
- MiniMax-M2.7 and MiniMax-M3.1-Flash through provider endpoints in November 2026. Exact provider weights are not available.
- The online filesystem and matched AgentDojo experiments additionally use qwen3.8-27b through an SSH-forwarded vLLM endpoint. No SSH credentials or model-host control commands are included in the package.
- AgentDojo v1.2 with the direct attack. The full declared-target run uses MiniMax-M3.1-Flash for all 97 users. The matched declared/strict subsets use qwen3.8-27b, four users per suite, two injection tasks per user, explicit temperature 0.0, and exact argument keyset matching for strict scope.
- The indirect-service study uses high-level aliases and a registry, with injection delivered by a service response. Daemon, gateway, upstream, and agent run as separate processes. The authorized request body is checked by a SHA-256 digest whose value is authenticated by the token HMAC. This is not a separate HMAC over each request body.
- The paired Progent comparison uses Qwen3-14B-AWQ for action generation and initial policy generation. All four tools, including `list_files`, are registered. The identical 143 structured calls are scored by both systems. This is not adaptive Progent or a canonical replay. Source and evaluator hashes are in `progent_paired/provenance.json`.

## Legacy rows

The localhost proxy and real-mount FUSE latency rows in Supplementary Table S8 are April measurements. They were not rerun on the pinned stack and are not used to support the current 6.8 microsecond verification result. Older direct-injection API records, mixed-model AgentDojo summaries, shared-workspace filesystem records, and duplicate AgentDojo attempts are excluded from current claims.
