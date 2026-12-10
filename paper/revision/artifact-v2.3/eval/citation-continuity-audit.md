# Citation Continuity Audit

Date: 2026-11-22

## Scope and result

The audit compared the current manuscript with `git HEAD`, then checked every citation against the corrected bibliography. HEAD contains 39 unique cited keys. The pre-restoration working manuscript contained 31. The revised manuscript now contains 45: every HEAD citation is present, together with the six references added during the revision.

The bibliography contains 58 unique entries and no duplicate keys. All cited keys resolve. Empty citation commands in the commented IEEE template examples are excluded from the audit.

## Restored citations

| Citation | Restored claim and location |
|---|---|
| `lindqvist2006mandatory` | MAC as centrally defined organizational policy in Section 2. |
| `eaman2017review` | SELinux policy administration and analysis requirements in Section 2. |
| `gruenbacher2007apparmor` | Administrator-managed AppArmor profiles in Section 2. |
| `zhang2025llm` | Hallucination as a source of intent deviation in Section 2. |
| `eisenstein2023helping` | Reward hacking as unintended optimization behavior in Section 2. |
| `liu2023prompt` | Prompt injection against LLM-integrated applications in Section 2. |
| `deng2025agentic` | Agentic Services Computing context in Section 2. |
| `chhabra2025agentic` | Threat, defense, and evaluation survey coverage in Section 2. |
| `li2025vision` | Agent-specific access-control vision in Related Work. |
| `foerster2026camels` | System-level CaMeL extension for computer-use agents in Related Work. |
| `uchibeke2026before` | Deterministic pre-action authorization and signed audit records in Related Work. |
| `hota2011capability` | Cryptographic capability delegation for cloud data access in Related Work. |
| `li2025benchmark` | Outcome-driven constraint violations and observed effects in Related Work. |
| `openai2026huggingface` | Official disclosure of autonomous agents crossing intended infrastructure boundaries and affecting external production systems. |

`ferraiolo1995role` and `hu2015attribute` were already present in the current Introduction and were retained. The Related Work comparison table now gives Landlock and gVisor separate rows, avoiding a stacked citation marker.

## Bibliography metadata

The corrected `references_updated.bib` was applied to `references.bib`. It updates available archival metadata for SAGA, AgentBound, the agent access-control vision, CaMeL, AgentHarm, Ruan et al., Conseca's surrounding literature entries, and other previously preprint-labelled records. A leading `@@misc` typo in the update file was corrected before application.

## Writing and structural checks

Each restored source supports a specific claim, with one citation marker per sentence. The revised threat-model and Related Work excerpts passed the strict academic-prose review without high-priority findings. Existing figure geometry, Palatino result-figure typography, and clean/blue manuscript separation are preserved.
