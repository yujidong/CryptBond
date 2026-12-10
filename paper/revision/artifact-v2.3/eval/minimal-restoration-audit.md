# Selective Restoration Audit

Date: 2026-11-23

## Baseline and backup

The supplied original PDF, `Intent_Bound_Access_Control_for_Autonomous_Service_Agents.pdf`, has 12 pages and was read without modification. Its corresponding LaTeX source was recovered from Git commit `5f82ebb`. The immediately preceding full revision was preserved in `pre-minimal-restoration-backup/` before editing.

## Restored original structure

- The original Introduction opening about agents deployed as software services was restored.
- The original traditional-access-control motivation was restored, including MAC, RBAC, ABAC, SELinux, AppArmor, and Windows integrity references.
- The original section-by-section roadmap was restored and extended to include the reviewer-requested Discussion section.
- The incident evidence was retained in a shorter paragraph because it answers the reviewer's motivation question, rather than replacing the original opening with an incident survey.

## Retained reviewer-requested changes

The revision retains the replication package, benchmark unification, parser and governance evaluation, daemon and organizational-ceiling controls, corrected architecture and sequence figures, property-by-property security arguments, task provenance, AgentDojo and stateful-service evidence, research questions, Discussion, Macaroons comparison, and same-call Progent comparison. Current decl2, relaxed, and Progent initial/oracle/relaxed evidence is preserved.

## Not restored

The old 293/280 inconsistency, outdated AgentDojo utility improvement, stronger prompt-injection claims, older service mock results, and superseded figures were not restored. No old result was used merely because it appeared in the original manuscript.

## Consistency check

The restored Introduction passed strict academic review without high-priority findings. A global replacement error that had produced `disrelaxed` was corrected to `disclosure`. The restored traditional-access-control sentence follows the supplied PDF and does not add a separate Windows integrity citation from the older Git source. Clean and blue both remain 14 pages.

## Blue review-copy marking

The review copy now compares against the original LaTeX source at sentence level rather than treating every paragraph absent from an intermediate backup as changed. Existing revision wrappers are removed before comparison, and only inserted or substantively changed sentences are marked blue. Retained original sentences remain black. Abstract comments, title formatting, and inter-sentence spaces are preserved, and there is no blank first page.
