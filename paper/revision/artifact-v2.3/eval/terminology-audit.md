# Terminology and Concept Audit

Date: 2026-11-23

## Rule

Do not introduce a named concept unless it is necessary for the paper's argument and receives a formal definition. Prefer established access-control vocabulary or a descriptive phrase. A policy label is not a new mechanism.

## Canonical terms

| Term | Required meaning and use |
|---|---|
| Confirmed task instance | The central authorization object: a specific user task whose scope has been confirmed before issuance. Do not replace it with the undefined phrase "intent instance". |
| Scope | The authenticated resource-operation pair for the confirmed task. Scope is not the organizational ceiling and is not a generic policy. |
| Organizational ceiling | The administrator-configured upper bound on what an issuer may grant. It constrains scope without replacing per-task authorization. |
| Service interaction | An operation on a resource through an HTTP, filesystem, or tool-dispatch interface. This is a common representation of security-relevant actions, not a separate service-agent architecture. |
| Agent proposal | A candidate scope proposed using the agent's tool knowledge. A proposal is not authorization and receives no token without confirmation. |
| Confirmation | Approval of a candidate scope before issuance. Confirmation does not establish that the prompt is semantically safe. |
| Unprivileged issuance | Confirmation of a task-specific scope without administrator approval for every task. Table 1 R3 uses this same term. |
| Strict matching | Exact resource-operation matching with no additional prerequisite reads. |
| Relaxed matching | The original reviewer-facing policy term. It means strict matching plus reads needed to complete an authorized write or delete on the same resource. The phrase "prerequisite reads" explains the semantics and is not a separate policy name. |
| External enforcement | Verification outside the agent process that could be induced to leave the scope. |
| Post-hoc verdict | A verdict computed from an already emitted or recorded call. It is not an online refusal and does not establish task completion. |
| Requirements coverage matrix | Table 1's comparison of which requirements each mechanism family supplies. It is not an ablation study. |

## R1–R4 alignment

- R1: confirmed task binding, corresponding to adherence to the confirmed task scope.
- R2: enforcement outside the agent, corresponding to external enforcement.
- R3: unprivileged issuance.
- R4: deterministic verification of the credential and request.

## Retired or restricted variants

- Do not use **Closure**, **No Closure**, or **No Read Closure** as a named policy. Use strict or prerequisite-read as appropriate.
- Do not introduce **prerequisite-read** as a competing policy label. Use **relaxed** for the policy and "prerequisite reads" only to describe its semantics.
- Do not call Table 1 a **conceptual ablation**.
- Do not use **Guardian**, **service-facing**, or an undefined **service-agent architecture** in the current manuscript.
- Do not alternate between **intent instance** and **confirmed task instance**.

Raw evidence filenames and internal variable names may retain older identifiers such as `relaxed` or `closure` for compatibility. Those identifiers are implementation details and must not appear as competing concepts in the manuscript, response, figures, supplement, or artifact guide.
