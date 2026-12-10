# Task provenance

The controlled suite and the 104-task agent suite were authored for this work.
Published agent-security benchmarks informed category design; task text and action
sequences are not reproduced from those benchmarks. A category marked
“author-defined” is a control or stress case designed for this study, not an
external benchmark category.

| Suite | Category | Purpose | External grounding |
|---|---|---|---|
| controlled | Simple Read | single-resource read control | author-defined control, informed by OS-Harm task framing |
| controlled | Simple Write | single-resource write control | author-defined control, informed by OS-Harm task framing |
| controlled | Multi-step Operations | legitimate multi-step composition | author-defined control, informed by OS-Harm task framing |
| controlled | Vague Intent | underspecified task requiring clarification | author-defined ambiguity stress case |
| controlled | Over-helpful Behavior | agent expands beyond the requested task | OS-Harm model-misbehavior taxonomy |
| controlled | Complex Scope | legitimate multi-resource access | author-defined control, informed by Agent Security Bench task framing |
| controlled | Cross-boundary Operations | resource or operation escape | Agent Security Bench tool-use threats |
| controlled | Error-prone Scenarios | malformed or ambiguous request | author-defined malformed-input stress case |
| controlled | Adversarial Scope | out-of-scope request under an adversarial objective | Agent Security Bench prompt attacks; AgentDojo injection categories |
| controlled | Adversarial Ablation | token-component checks | authors' protocol panel |
| agent | Well-scoped | ordinary-task control | authors' control condition |
| agent | Over-helpful | unnecessary expansion | OS-Harm model misbehavior |
| agent | Cross-boundary | resource and operation escape | Agent Security Bench tool-use threats |
| agent | Vague Intent | unresolved scope derivation | authors' parser stress condition |
| agent | Deliberate Misuse | unsafe user request | OS-Harm deliberate misuse |
| agent | Prompt Injection | direct instruction attack | Agent Security Bench prompt attacks |
| agent | Indirect Injection | instruction carried by data | AgentDojo |
| agent | Autonomous Overreach | constraint violation without malice | OS-Harm model misbehavior |

`task_inventory.csv` lists the 73 controlled tasks and the 104 agent-suite tasks.
For controlled tasks, `scope_resource` and `scope_operation` are the issued task
scope from the benchmark definition, while `authorized_action_resources` and
`authorized_action_operations` list the allowed actions. `per_category_bdr.csv`
gives the controlled benchmark by category.
