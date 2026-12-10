# Figure Review

Date: 2026-11-22

## Review criteria

Each figure was checked in the compiled manuscript rather than only as a standalone image. The review covered legibility at final placement, font size relative to body text, external and inter-panel margins, label collisions, information added beyond the tables, and whether the figure advances the paper's argument. Each figure must also state a visual takeaway: external authority prevents self-widening, sequence keeps signing outside the agent, covered boundaries reduce out-of-scope effects, and confirmation plus recovery improve scope correctness and authorized completion. A figure without such a takeaway should be removed rather than retained for page count.

## Figure 1: CryptBond architecture

**Role.** Defines the authorization subsystem and its trust boundaries. It shows the principal, administrator, scope resolver, policy ceiling, daemon issuer, external verifier, HTTP/FUSE adapters, service resources, and audit log.

**Assessment.** Essential. The component relationships and the separation between agent knowledge and signing authority cannot be inferred from the token equations alone. The agent is outside the dashed subsystem and no longer overlaps its border.

**Revision.** Component and actor fonts were enlarged in the TikZ source, secondary labels remain smaller by design, and horizontal distances between Resolver, Policy Ceiling, and Token Issuer were increased so that the scope and cap labels sit over full-length arrows. The subsystem boundary was widened and given additional padding on all sides. The Proxy-to-Service API arrow was lengthened slightly, and the admitted label was raised to remove the remaining occlusion. The figure is placed at 0.92 text width to preserve legibility after the horizontal stretch. Candidate scope, tool call, token use, and resolved-scope relations are visible without border or component collisions.

## Figure 2: Daemon-backed sequence

**Role.** Gives the temporal protocol: task, candidate scope, confirmation when required, ceiling check, signing, issuer-side token configuration, verified tool call, service response, and audit record.

**Assessment.** Important and complementary to Figure 1. Figure 1 identifies components and trust boundaries; Figure 2 establishes their ordering and shows that the token does not return through the user or an agent environment variable. This directly addresses the earlier protocol-order ambiguity.

**Revision.** The figure is now generated from `fig2_sequence.puml` with standard UML participants, lifelines, activation bars, message numbering, and an optional confirmation fragment. It is placed at 0.88 text width, and message spacing remains sufficient at final placement.

## Figure 3: Principal security outcomes

**Role.** Shows three online enforcement outcomes: no out-of-scope filesystem execution, lower AgentDojo attack success, and blocked injected effects in a susceptible stateful service.

**Assessment.** Important. The three panels now have one shared question: what changes when external task-scope enforcement is active? The controlled strict/relaxed ablation remains in Table 4 rather than being mixed into this overview. The susceptible 14B service comparison is shown explicitly, while the 27B model with no injected attempts in either arm is described as baseline robustness in the caption rather than plotted as an enforcement gain.

**Revision.** The figure now has three focused panels instead of four mixed evidence layers. Coverage is documented in the caption and evidence tables rather than embedded as small text inside the plot, and Palatino-compatible fonts match the manuscript. The robust 27B zero-attempt case is no longer drawn as a pair of empty bars, which avoids reading the service panel as anomalous or buggy. The figure is placed at 0.84 text width and appears with Setup text below, not on a figure-only page.

## Figure 4: Governance and utility trade-offs

**Role.** Shows the confidence-gate operating curve and final authorized-goal completion after one recovery round.

**Assessment.** Important. Panel (a) exposes the precision/clarification trade-off that a single parser accuracy number cannot convey. Panel (b) connects security with operational utility and shows both model variation and recovered goals. It balances the security-only interpretation that Figure 3 could otherwise encourage.

**Revision.** Palatino-compatible fonts and smaller title, axis, legend, and bar-label sizes match the manuscript typography. The figure is placed at 0.84 text width. Recovered-goal counts appear inside the bars, avoiding multi-line labels above adjacent bars. The legend uses 14B and 27B, with exact model names defined in the text and Table S10.

## Collective assessment

All four figures provide distinct information and should remain in the manuscript. None is included solely to increase page count. The architecture and sequence figures explain structure and ordering; the result figures explain security and utility. Exact counts remain in tables and the supplement.

The final manuscript uses four figures on pages 5, 7, 9, and 12. They are distributed across the paper, include visible margins, and have no observed clipping or overlapping labels at final placement. Result figures use vector PDFs and a consistent color-blind-friendly palette; the architecture figures remain monochrome.
