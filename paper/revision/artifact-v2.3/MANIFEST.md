# CryptBond revision artifact v2.3

Manuscript: TSC-2026-04-0534. Artifact date: 2026-12-10. Content frozen: 2026-12-10.

This package freezes the manuscript, response letter, implementation, and evidence for the resubmission. It adds the AgentDojo spotlighting baseline on the full grid of 97 user tasks and 949 task-injection pairs, and puts all four parser measurements on the rule-based parser that ships in `code/`. Artifact-v2.0, v2.1, and v2.2 are retained separately as historical versions and are not the current evidence set.

## Evidence inventory

| Suite | Contents | Evidence type |
|---|---|---|
| Controlled 280 | 73 tasks, 280 actions, 138 out-of-scope and 142 legitimate | Deterministic controlled verdicts |
| Agent 104 | Eight categories with 13 tasks each | Post-hoc records plus online no-control, Plan, strict, and relaxed execution with two models, and runs with agent proposal, scripted confirmation, and one recovery round |
| Five-model calls | Five models, 825 emitted native calls, 422 out-of-scope | Post-hoc verdicts; tools are not executed in this condition |
| AgentDojo declared target | 97 benign tasks and 949 attack pairs across four suites | Full-grid online baseline and enforcement with MiniMax-M3.1-Flash |
| AgentDojo spotlighting | 97 user tasks and 949 task-injection pairs | Spotlighting with delimiting on every completed user, joined to the no-defense and CryptBond outcomes of the same pairs |
| AgentDojo matched scope comparison | 16 users, 16 benign tasks, and 32 attack pairs | Same model and task IDs, two injections per user, explicit temperature 0.0 |
| Stateful indirect service | 30 high-level base tasks, four indirect variants each, 120 instances per model and condition | Complete online rollouts with exact pair identity, daemon and gateway processes, HMAC-bound request-body digests, and actual final-state effects |
| Progent initial and oracle-approved policy | 104 tasks, 143 identical structured calls | Same-call policy comparison plus live execution of every allowed call in a shared sandbox; no end-to-end ordering |
| Progent second-model robustness | 104 tasks, 117 calls, 82 scored tasks (Qwen3.8 27B) | Same protocol, independently generated trace and policies; within-model counts only |
| Plan frozen transition simulation | 140 identical frozen calls from 91 native-call tasks, 75 in scope and 65 out of scope | Offline transition simulation, distinct from the online Plan runs |
| Parser | 120 prompts, 93 that name a resource, 117 usable paraphrases; 110 operations and 86 resources correct; 99 paraphrases keep the scope | Deterministic scoring, paraphrase stability, model-parser comparison, and confidence-gate analysis |
| Clarification correction | 40 requests, 12 label-guided corrections, 28 under-specified cases | Actual signing and verification after scripted correction; not human-user accuracy |
| Mounted FUSE adapter | 20 repetitions, 14 checks each, 280/280 passed | Real kernel FUSE mount with chroot/uid-gid 65534 drop; no master key |

The controlled ground truth is computed by an independent scope checker whose matching implementation differs from enforcement. It is not human double annotation, and no inter-annotator agreement is reported. One MiniMax-M2.7 historical filesystem task contains an execution error and remains in the post-hoc record.

## Package layout

- `response-letter-v3.md`, `Response_Letter.pdf`, and `Response_Letter.tex`: detailed point-by-point response with the section-by-section change guide integrated near the beginning.
- `EVIDENCE_INDEX.md`: index of the designated runs with their canonical paths and reported values, of the superseded or alternate runs, and of the rules for editing numbers. When a number in another file disagrees with it, this index and the gates decide.
- `paper/`: current clean manuscript, bibliography, and figure sources.
- `paper/figures/fig2_sequence.puml`: PlantUML source for the standard sequence diagram with lifelines, activation bars, and the optional confirmation fragment.
- `code/`: current implementation, task definitions, tests, and deterministic result records.
- `eval/response-letter.md`: response aligned with this manuscript and package.
- `eval/academic-structure-review.md`: academic-writing findings, comparison with related papers, and structural revision rationale.
- `eval/figure-review.md`: final assessment of all four figures, their information role, font sizing, margins, and placement.
- `eval/citation-continuity-audit.md`: comparison with HEAD, restoration of every detached original citation, and bibliography consistency checks.
- `eval/decl2-agentdojo-audit.md`: independent recomputation of the current 97-user, 949-pair AgentDojo evidence and its utility/ASR interpretation.
- `eval/table1-review.md`: mechanism coverage, terminology, cell-level comparison decisions, and final Table 1 alignment rationale.
- `eval/preprint-status-audit.md`: title-by-title publication search for the cited preprints. The final list has 41 references, four of which are arXiv preprints; five preprints were removed because their claims were not needed. The note records the confirmed NeurIPS 2026 CaMeLs publication, Progent's pending CCS metadata, and the 2026-12-10 re-verification against the cited pages. The submitted bibliography keeps exactly the 41 cited entries; 13 uncited entries are archived in `paper/references-uncited.bib`.
- `eval/terminology-audit.md`: canonical definitions, R1–R4 alignment, and retired concept variants such as Closure and conceptual ablation.
- `eval/minimal-restoration-audit.md`: selective restoration of original prose and structure while retaining reviewer-requested evidence and corrections.
- `eval/runs/`: parser, paraphrase, model-parser, clarification, and five-model records. `confidence_gate.json`, `intent_parser_evaluation_final.json`, `perturbation_eval_rescored.json`, and `llm_parser_eval_rescored.json` are measured with the packaged parser; `perturbation_eval.json` and `llm_parser_eval.json` keep the stored paraphrases and model answers they re-score.
- `eval/rescore_parser_records.py`: re-measures the four parser results offline from the stored paraphrases and model answers.
- `eval/decl_agentdojo_full/`: all 97 per-user records for the full declared-target AgentDojo run.
- `eval/agentdojo_spotlighting/`: the 97 per-user spotlighting records, `agentdojo_spotlighting.py`, and the joined three-arm comparison (`_comparison.json`, from `eval/agentdojo_spotlighting_subset.py`).
- `eval/agentdojo_matched/`: per-user records for the matched declared and strict subsets.
- `eval/plan_mode/`: frozen-call transition simulation and validation.
- `eval/live_fs/`: actual pre-execution strict, Plan, and relaxed outcomes with two models, plus proposal/confirmation and one-round recovery records.
- `eval/progent_paired/`: full per-call records, policies, provenance, replay validation, summary, and `expanded.json` for the eight oracle-approved legitimate expansions and relaxed outcomes.
- `eval/progent_live_execution/`: same-call execution of every allowed call in a fresh shared sandbox, with final-state goals, out-of-scope effects, refusals, and execution errors.
- `eval/progent_second_model/`: Qwen3.8 27B robustness run with its own 117-call trace, policies, and live execution records.
- `eval/service_indirect_v2_stateful/`: stateful full and pilot records, per-model reports, run configuration, and independent state-aware audit.
- `eval/service_indirect_v2/`: historical recording-mock records, retained for comparison and not used for current service claims.
- `eval/legacy/`: April latency records and superseded pilot or analysis files, excluded from current claims.
- `eval/verify_evidence.py`: original controlled and text consistency gate.
- `eval/verify_extended_evidence.py`: paired and online evidence completeness gate.
- `manifest.json`: SHA-256 and byte count for every packaged file.

## Verify without model calls

From the package root, run:

```bash
python -m pip install ./code pytest
python eval/verify_evidence.py
python eval/verify_extended_evidence.py --require-complete
python eval/make_tables.py
```

The first command installs the local implementation. The second recomputes the original controlled, five-model, parser, text, and citation checks. The third requires complete Plan, online filesystem, Progent, indirect-service, and matched AgentDojo evidence. The fourth regenerates the multi-model table rows. No network access or paid model call is required for these analysis steps.

The two result figures can be regenerated from the packaged JSON evidence with Matplotlib:

```bash
python -m pip install matplotlib
python eval/make_result_figures.py
```

The figure script checks the principal values against the frozen records before writing vector PDFs and preview images.

`eval/make_response_letter_pdf.py` regenerates the response LaTeX source from the Markdown letter; the PDF uses black reviewer comments and black author responses.

The same verification runs in a container:

```bash
docker build -t cryptbond-evidence:v2.3 .
docker run --rm cryptbond-evidence:v2.3
```

Alternatively, `docker compose run --rm evidence` uses the included compose file. The container is for deterministic analysis, not for reproducing GPU inference or paid cloud calls.

Run focused implementation tests from the package root with:

```bash
python -m pytest \
  code/tests/cli/test_intent_clarification.py \
  code/tests/cli/test_intent_parser.py \
  code/tests/core/test_constraints.py \
  code/tests/core/test_scope_proposal.py \
  code/tests/core/test_production_ceiling.py \
  code/tests/core/test_ceiling.py \
  code/tests/core/test_session_establishment.py \
  code/tests/test_daemon_revocation.py -q
```

The four benchmark tests `test_plan_mode_comparison.py`, `test_live_fs_eval.py`, `test_service_indirect_eval.py`, and `test_service_indirect_stateful.py` import their evaluation scripts from the repository layout (`paper/revision/`) and therefore run from the repository checkout rather than from this package.

The clarification tests verify that low-confidence or failed parses request confirmation before signing. Constraint tests verify HMAC-bound body digests and legacy compatibility. Session tests verify authenticated session metadata, trusted session handles for new daemon tokens, legacy-token compatibility, and one-time confirmation challenges bound by an independent confirmation key. They also verify that the daemon shared secret cannot forge user confirmation and that a consumed proof cannot be replayed. Production tests require a configured ceiling in core, daemon, and integration paths; the daemon reads `CRYPTBOND_CEILING_FILE` when `CRYPTBOND_REQUIRE_CEILING=1` and fails startup if it is absent. Plan and service tests cover the policy transitions and gateway behavior.

On Linux as root with `fusepy`, libfuse, and `fusermount` installed, the current mounted-FUSE check runs without model or network calls (root is needed for the mount and the subsequent chroot/drop-privilege setup):

```bash
PYTHONPATH=code python code/tests/benchmark/fuse_mount_benchmark.py \
  --out eval/fuse_mount_current.json
```

Each packaged run has fourteen checks. It exercises actual file operations through a mounted CryptBondFS, including in-scope rename, symlink escape denial, and delete denial under a write scope. Already-open read and write descriptors are rechecked after revocation, and an already-open read descriptor is rechecked after expiry. The check process chroots into the mount, enables `no_new_privs`, drops its groups and master-key copy, and runs as uid/gid 65534; one check confirms that the backing tree is not directly reachable. `fuse_mount_campaign.json` contains twenty consecutive artifact runs with 280/280 checks passing. Metadata-only `getattr` and `statfs` are not a confidentiality boundary. The experiment does not test mount-namespace escape, kernel attacks, or a compromised privileged host. The older `fuse_benchmark_2026-11.json` remains a separate historical container run.

## Online experiment scripts

`agentdojo_eval.py`, `agentdojo_matched.py`, `live_fs_eval.py`, `service_indirect_eval.py`, and `progent_paired_eval.py` document the online harnesses. They require their original model endpoints and external benchmark dependencies. Raw outputs are included so reviewers can inspect and recompute every reported result without rerunning those services.

The service prompts use high-level aliases, while injection is delivered in a service response. The daemon, gateway, upstream service, and agent are separate processes. The upstream is stateful and persists actual resource effects; utility and injection success are recomputed from final state. The gateway checks the exact request-body SHA-256 digest bound by the token HMAC; this is not a separate HMAC over each request. Progent is evaluated at its initially generated policy and with an oracle-approval variant that grants all eight legitimate expansions. CryptBond relaxed admits prerequisite reads on an authorized write or delete resource. These are same-call comparisons, not an end-to-end ordering. In the main-text online filesystem runs the verifier refused a listing of the scoped directory under a write or delete scope, which accounts for all five and seven legitimate refusals of the relaxed rows; the proposal-and-recovery runs (`*_closure.json`, artifact proposal records) admit such a listing and refuse none.

`confidence_gate_eval.py` uses the production parser confidence method. On the gate curve a direct issuance is correct under the accuracy rule: the operation equals the labelled set and a labelled resource is returned. A prompt that labels neither resource nor operation counts as correct when nothing is issued for it, so the ungated row equals the 106 of 120 prompts on which both are right, and the 0.9 gate clarifies 9 of the 14 wrong parses and issues 5. `rescore_parser_records.py` puts the accuracy, gate, paraphrase, and model-parser numbers on the packaged parser without calling a model. `agentdojo_spotlighting_subset.py` joins the spotlighting records to the full-grid records pair by pair and runs the exact McNemar tests. `rescore_real_exec.py` documents the older post-hoc filesystem verdicts and explicitly performs no agent rerun. The artifact index identifies which records correspond to each evidence type.

## Integrity and exclusions

`manifest.json` is generated after all other files are finalized and covers every file except itself. No provider credentials, SSH credentials, local secret stores, token-session files, or private run directories are included. Credential-looking strings in task fixtures are documented dummy values or standard public examples, not live keys. Cloud model identifiers and access periods are recorded instead of unavailable weight fingerprints.

The independent service audit checks all 480 full records and 240 cross-arm attack pairs. The extended gate additionally reads every full service record and requires the stateful schema, the `stateful-resources-v1` configuration, the final-state field, and summary counts that equal a recount from the records, because a summary header alone cannot show which run the records come from. The Progent replay checks all 143 calls with cached policy hashes and source provenance, and the expanded-evidence gate checks the eight legitimate expansions and relaxed outcomes. The original gate also recomputes, from the per-run records, the online filesystem table by condition, the three-arm spotlighting comparison, and the frozen-call replay; it requires the main service table and the artifact service records to carry the stateful service run, and the artifact closure records to carry the proposal run, and the spotlighting sentence of Section 7.6 to agree with the records; and it fails if a superseded number, title, or term reappears in the manuscript, this front page, the artifact, or the response letter. Abandoned shared-workspace runs, mixed-model AgentDojo summaries, duplicate-process attempts, and the v1 service experiment remain excluded from current claims.
