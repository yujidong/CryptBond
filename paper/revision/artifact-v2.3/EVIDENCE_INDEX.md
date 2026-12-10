# Evidence index and canonical paths

Last consolidated: 2026-12-10.

This file is the single source of truth for which run, table, and artifact version the
submission uses. If a number here disagrees with another directory, this index and the
`artifact-v2.3` gate win.

## Canonical deliverables

| Deliverable | Path | Status |
|---|---|---|
| Manuscript source | `paper/bare_adv.tex` | Current source |
| Response letter | `response-letter-v3.md` | Current source |
| Artifact source | `.` | Canonical; gate passes 161/161 and 136/136 (verified 2026-12-10) |
| Packaged artifact | `cryptbond-artifact-v2.3.zip` (submission archive) | Rebuilt on 2026-12-10 after the structural rewrite, response cross-reference repair, and reference pruning. Hash in `cryptbond-artifact-v2.3.zip.sha256` |
| Response PDF | `Response_Letter.pdf` | Regenerated on 2026-12-10 after the section renumbering and bibliography cleanup, in `paper/revision/` and in the package |
| Manuscript PDF | `paper/bare_adv.pdf`; the same file in `paper/` | Manuscript rebuilt on 2026-12-10 (14 pages, 41 references, 4 preprints) |


**No separate supplement is submitted.** The earlier supplementary was intentionally withdrawn on 2026-12-10; its conceptual material is in the manuscript, its numeric tables are in this artifact, and the archived source is `paper/revision/archive/supplementary-2026-12-10/`. No `Table S*` or supplement reference remains in the manuscript or response.

Do not treat a generated PDF or ZIP as current merely because its filename lacks a
version suffix. Compare it with the source and the index above. After editing a letter or
a manuscript source, copy it to every location that holds it (the package root and
`eval/response-letter.md` for the letter) and rebuild the PDFs and the ZIP
before reporting a state as done.

Corrections made on 2026-12-03 after a review of this index: the AgentDojo full-grid path,
the paraphrase and parser file names, and the rows for `live_fs/`, `artifact-v2.2/`, and
`service_indirect_v2_stateful/`. A second review on the same day re-counted the full-grid
spotlighting run from its 97 records and regenerated the PDFs and the package
front page, which still described the 23-user partial run. Both reviews are in
`review-evidence-2026-12-02/README.md`. On 2026-12-10 the manuscript was rebuilt as a 14-page
task-scope revision, the response was renumbered, and the bibliography was pruned to the 41 cited
entries; 13 uncited entries moved to `references-uncited.bib`.

## Designated runs

These are the runs the manuscript and response are allowed to cite.

| Evidence | Designated result | Canonical data | Reported in |
|---|---|---|---|
| Controlled benchmark | 280 actions; 138 out-of-scope, 142 legitimate | `code/tests/benchmark/results/` | Main Tables II and IV; response R1.2 |
| Task inventory and provenance | 73 controlled + 104 agent tasks; category provenance | `eval/tables/task_inventory.csv`, `eval/tables/task-provenance.md` | Main Section 7.1; response R2.3 |
| Per-category BDR | Controlled benchmark by category | `eval/tables/per_category_bdr.csv` | Artifact; response R1.2 |
| Component ablation | No resource matching: 79 allowed, residual BDR 28.21%, FPR 0% | `code/tests/benchmark/results/ablation_results.json` | Main Table II |
| Mounted FUSE mechanism test | 20 repetitions × 14 checks = 280/280; no master key; chrooted uid/gid 65534 | `eval/fuse_mount_campaign.json` | Main Section 7.4 |
| Online filesystem | 56/30/0/0 local; 52/53/0/0 remote out-of-scope executions | `eval/live_fs/` | Main Table V; response R1.4 |
| AgentDojo full grid | 36/949 to 11/949 injected goals; utility 86/97 to 84/97 | `eval/decl_agentdojo_full/` | Main Table VII; response R3.1 |
| AgentDojo spotlighting | 97 users, 949 pairs; 36, 29, 11 successes; benign 86, 87, 84; p=0.248 (spotlighting vs no defense), p=0.0005 (spotlighting vs CryptBond), p<0.0001 (no defense vs CryptBond) | `eval/agentdojo_spotlighting/` | Main Section 7.6; artifact AgentDojo records |
| Indirect service | 92/120 to 109/120 utility; CRM 0/28 to 17/28; 119/120 injected effects to 0 | `eval/service_indirect_v2_stateful/full/` | Main Table VI; artifact service records |
| Proposal and recovery | 103/104 and 99/104 confirmed; 63 and 49 corrections; 2 and 7 recovered | `eval/live_fs/` | artifact proposal records |
| Parser | 110/120 operations; 86/93 resources; 75/80 direct precision at 0.9 | `eval/runs/intent_parser_evaluation_final.json` for the two accuracies; `eval/runs/confidence_gate_final.json` for the 75 of 80 | Main Section 7.3; artifact parser records |
| Paraphrase | 117 usable; 99 stable; 18 changed | `eval/runs/perturbation_eval_rescored.json` | Main Section 7.3; artifact parser records |
| Frozen-call Plan | 140 calls; 0/27 mutations under Plan; 35/38 reads; 0/26 write goals | `eval/plan_mode/` | Main Section 7.4; artifact frozen-call records |
| Progent | 143 calls; 21/67 out-of-scope denied, 46 allowed; 8/76 legitimate refused initially | `eval/progent_paired/` | Response R3.6; artifact Progent records |
| Progent second model | Qwen3.8 27B; 117 calls; 39/40/40 goals, 34/34/0 out-of-scope executed | `eval/progent_second_model/` | Response Table D; artifact Progent records |

## Run chronology for the contested groups

The designated run is the latest run **under the protocol used by the table**, not the latest
file with a similar name.

| Group | Designated run | Alternate | Why the designated run wins |
|---|---|---|---|
| Service | Stateful run finished 2026-11-21 19:25 | Recording-mock run finished 16:06 | Later, and it records actual final service state; the alternate has no final-state field |
| Proposal/recovery | Closure runs at 2026-11-22 21:45 | `*_relaxed_proposal_replan.json` at 03:20 | Later, no legitimate refusals, and matches the Figure 4 and artifact proposal records |
| Ablation | v2.3 run at 2026-11-22 21:36 | v2.2 run at 2026-11-17 09:10 | Later and includes the read-closure configuration |
| AgentDojo full grid | `decl_agentdojo_full` at 2026-11-21 15:16 | `mm_agentdojo_full` at 2026-11-19 21:59 | Later and uses declared target binding, the paper's stated scope rule |
| Parser | 2026-12-02 22:01 rescore | earlier parser/rescore files | Latest rescore with the current parser hash |
| Spotlighting | Full grid, 97 records, last one run at 2026-12-03 06:26 | 23-user partial comparison (`remeasure_2026-11/defense_agentdojo_subset.*`, 10, 8, and 2 successes) | Every user task of the grid with the same runner, model, attack, and temperature as the first 23 records; the partial comparison is superseded |

The controlled benchmark (`bdr_results.json`) is the 2026-11-17 run; the 2026-11-22
ablation is a separate analysis on the same 280 actions, not a newer version of that table.
Root `plan_mode/`, `progent_paired/`, `remeasure_2026-11/`, and `runs/` are raw inputs;
the copies under `eval/` are what the gate reads. The staging sources of the
filesystem and service runs are now under `archive/`; their packaged copies are unchanged.

## Superseded or alternate runs

Do not copy values from these directories into the manuscript or response. They have
been moved under `paper/revision/archive/`; prepend that directory to the relative paths
in the table below, except the one row that already starts with `.`.

| Path | Why it is not designated |
|---|---|
| `service_indirect_v2/` | Earlier recording-mock rerun with 117/120 utility, CRM 25/28, and 184 denials. Its records have the schema `service-indirect-v2` and no final service state. The v2.3 gate rejects it. |
| `live_fs/*_relaxed_proposal_replan.json`, `live_fs/*_proposal_replan.json`, `live_fs/superseded/` | Earlier proposal runs. The remote relaxed run confirmed 104/104, needed 52 corrections, recovered 9 goals, and refused 8 legitimate calls; the local one refused 9. The artifact proposal records use the closure runs. The rest of `live_fs/` is designated: its JSON files are byte-identical to the packaged copies in `eval/live_fs/`, including the closure runs with 99/104, 49, and 7. |
| `eval/mm_agentdojo_full/` | Strict exact-argument AgentDojo run: benign utility 91.8% to 66.0%, attack success 4.2% to 3.0%. It is retained and checked by the gate but is not the source of Table VII. |
| `artifact-v2.0/` | Earlier artifact generation. |
| `artifact-v2.1/` | Earlier artifact generation. |
| `artifact-v2.2/` | Earlier artifact generation; its own gate expects 45 references. Its service records are the same designated stateful run. Do not copy v2.3 sources into it. |
| `service_indirect/` | First service run, recording-mock evidence. |
| `service_indirect_v2_stateful/` | Source directory of the packaged service records; the packaged copy under `.` is authoritative. |
| `archive/remeasure_2026-11/defense_agentdojo_subset.json` and `.md` | Partial 23-user spotlighting comparison (213 pairs; 10, 8, and 2 successes; p=0.021 and p=0.109). Superseded by the full-grid comparison in `remeasure_2026-11/defense_agentdojo_comparison.json` and `.md`, whose JSON is packaged. |
| `response-letter.md` | Early response draft. |
| `response-letter-v2.md` | Previous response draft. |

The similarly named directories are the main source of confusion. `service_indirect_v2`
sounds newer than `service_indirect_v2_stateful`, but the latter is the packaged,
designated run. Use the path, not the version suffix, to decide.

The Qwen3.8 27B robustness run is packaged as `eval/progent_second_model/`.
The primary Progent table remains the Qwen3 14B run in `eval/progent_paired/`.

## Rules for future edits

1. Change a number only in `artifact-v2.3`, then rerun
   `python eval/verify_all.py`.
2. Update the manuscript and response in the same change.
3. Update this index if the designated run changes.
4. Never copy a whole `service_indirect_v2/` directory into an artifact to "refresh" it.
   Copy single run files, and check the record schema and the run time against this
   index before and after the copy.
5. Rebuild the ZIP and PDFs only after the text is frozen, and record their hashes.
6. A manuscript edit is not finished with the `.tex` file. In the same change, run
   `python paper/revision/build_minimal.py` (pdflatex, BibTeX, pdflatex twice), rebuild
   the manuscript PDF, copy the PDF and the source to `paper/`, and update
   `MANIFEST.md`. The TSC submission must not contain colored, bold, or italic
   change markings; no change-marked manuscript is part of the package.
