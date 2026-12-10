# Table 1 review: coverage, dimensions, and accuracy

Scope: the comparison table in Related Work (`tab:related`, currently 8 rows) and the four
claims it is meant to support: authorization object, scope provenance, verification boundary,
and agent-level evidence. I checked the four AI-system rows against the full texts of
Progent (arXiv 2504.11703), CaMeL (arXiv 2503.18813), SAGA (arXiv 2504.21034), and
AgentBound (FSE 2026 camera-ready PDF), plus MiniScope (arXiv 2512.11147) for coverage.

## 1. Is the comparison set sufficient and representative?

The eight rows cover four distinct mechanisms:

- task-scoped signed credential (CryptBond),
- bearer credential with caveats (Macaroons),
- in-process policy over tool calls (Progent),
- in-process data-flow capabilities (CaMeL),
- MCP server capability sandbox (AgentBound),
- inter-agent cryptographic governance (SAGA),
- OS-level isolation (Landlock, gVisor).

The set spans the right axes (credential vs policy vs isolation; per-call vs per-task vs
per-process), but it has three gaps:

1. **ABAC is missing from the table while the text now positions ABAC as the closest classical
   model.** A reader who reads that paragraph and then looks at the table finds no ABAC row.
   Add one row: authorization unit = attributes and policy; source = administrator attribute
   policy; boundary = policy decision/enforcement point; evidence = none.
2. **MiniScope is cited in the text but absent from the table.** It is the closest published
   least-privilege authorization layer for tool-calling agents (contextual permission boundary,
   AgentDojo-derived workspace workload). If space allows, add it; if not, explain in the
   caption why it is discussed in text only.
3. **OAuth 2.0 Rich Authorization Requests (RFC 9396) is absent.** It is the industry standard
   for structured, task-specific authorization requests and is the natural "what services
   already do" baseline. Either add a row or state that CryptBond targets a different layer.

Two rows are redundant: Landlock and gVisor both represent OS-level isolation and differ only
in mechanism (kernel LSM vs user-space kernel). Merge them into one "OS sandboxing" row to free
space for ABAC and MiniScope.

## 2. Are the dimensions right?

The four columns conflate independent properties, which makes several cells arguable:

- **Authorization object** mixes the *unit* of authorization (task instance, tool call,
  resource) with the *form* of the credential (bearer token, policy, sandbox). Split into
  "authorization unit" and "credential and key custody".
- **Policy or scope source** mixes *who authors* the scope (administrator, user at task time,
  planner) with *how* it is produced (manual, parsed, LLM-generated). The provenance of
  authority is the interesting axis; keep that and drop the mechanism.
- **Verification boundary** mixes *where* the check runs with *who holds the key*. Key custody
  is the property that separates CryptBond from Progent and CaMeL: both of the latter can be
  influenced by the agent process, whereas the CryptBond verifier cannot mint. Add an explicit
  "agent can alter its own authorization" column (yes/no) or fold key custody into the boundary
  column.
- **Agent evaluation** mixes standard benchmarks (AgentDojo, ASB) with "none". Three of the
  rows have non-benchmark evaluations (SAGA task study, AgentBound server dataset, Landlock/
  gVisor none), and "none" erases that difference.

Suggested columns (six):

1. Authorization unit
2. Scope/policy author
3. Credential and key custody
4. Enforcement point
5. Agent can alter its own authorization
6. Evidence

This keeps the table descriptive and avoids a performance ranking, which the caption already
disclaims.

## 3. Cell-by-cell accuracy

| Row | Claim in table | What the paper says | Verdict |
|---|---|---|---|
| Progent | in-process dispatcher | "inserting a separate module between the agent and its tools"; LangChain middleware, OpenAI Agents SDK wrapper, OpenHands proxy; no changes to the agent's internal architecture | Mostly right; "dispatcher" is imprecise. Use "agent-side middleware (same process)". |
| Progent | AgentDojo, ASB, AgentPoison | Evaluated on AgentDojo and ASB only ("We evaluate Progent on AgentDojo and ASB"); AgentPoison does not appear as an evaluation | **Wrong**: remove AgentPoison. |
| CaMeL | in-process interpreter; AgentDojo | Protective layer around the LLM; capabilities enforced when tools are called; AgentDojo (77% of tasks with provable security vs 84% undefended in v2) | Accurate. |
| AgentBound | declared server permissions | MCP server declares general capabilities in an AgentManifest (filesystem, network); policies auto-generated from source with 80.9% accuracy | Accurate but vague: say "declared server capabilities (filesystem, network)". |
| AgentBound | server policy engine | Enforcement is AgentBox, an OS-level sandbox around the MCP server that blocks undeclared resources ("without requiring MCP server modifications") | Partly wrong: it is an OS-level sandbox around the server, not a policy engine inside it. |
| AgentBound | no agent evaluation | Evaluated on a dataset of the 296 most popular MCP servers plus malicious servers and overhead | Not "none"; use "296-server MCP dataset". |
| SAGA | agent identity + permissions | Inter-agent Access Contact Policy; cryptographic access tokens derived from one-time keys at a Provider; receiving agent enforces; Provider not in the data path | Imprecise: the object is an inter-agent contact token, not agent identity. |
| SAGA | inter-agent policy / inter-agent tokens | User-defined Access Contact Policy at the Provider; token attached to TLS communication and verified by the receiving agent | Accurate; make the enforcement point explicit. |
| SAGA | no agent evaluation | Evaluated on several agentic tasks, agents in different geolocations, on-device and cloud LLMs, overhead | Not "none"; use "agentic task study". |
| Macaroons | bearer credential + caveats; target service | Bearer credential with contextual caveats verified by the resource server | Accurate. |
| Landlock | admin/developer; kernel | Unprivileged process can restrict its own access; kernel enforcement | "admin" is misleading: no administrator is required. Use "process/developer". |
| gVisor | admin/developer; container runtime | User-space application kernel; operator configures the sandbox | Acceptable. |
| CryptBond | confirmed task instance; external proxy/FUSE; daemon key | Matches the design and evaluation sections | Accurate. Move "Progent same-call" out of the evidence cell into a footnote; it is our own comparison, not CryptBond's published evidence. |

## 4. Papers I could not fully check

- Macaroons (NDSS 2014): the row is generic and matches the abstract, but I did not check the
  full text for the verification boundary wording.
- Landlock (USENIX ATC 2024) and gVisor: rows are coarse; if we keep them, the merged row can
  rest on the abstracts.
- If we add OAuth RAR, we need RFC 9396 text (public) and should cite the RFC, not a paper.

No other full texts are needed; the four AI-system rows were checked against the versions
above.

## 5. Final presentation revision

The current table groups classical policy, agent-side policy, cryptographic credentials, and process isolation. Its columns are Mechanism / trust anchor, Scope/policy source, Enforcement point, R1–R4, and Evaluation reported. The caption defines trust anchor and explains that the last column identifies each source's evaluation type rather than a comparable performance result. Multi-line cells use vertical centering with a uniform 1.08 row stretch, and abbreviated cell text prevents ragged or crowded rows.
