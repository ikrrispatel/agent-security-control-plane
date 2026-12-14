# Reference analysis — Agent Security Control Plane

Audit date: 2026-12-14. The references were inspected through their public
GitHub pages/API at the default branch shown below. No source code was copied.

## Comparison

| Reference | Revision/availability | Architecture and behavior | Strengths | Limitations relevant to this project |
|---|---|---|---|---|
| [AgentShield](https://github.com/affaan-m/agentshield) | `main`, public, MIT; TypeScript CLI/Action/App surfaces; repository tree includes `src/scanner`, `src/rules`, `src/injection`, `src/evidence-pack`, `src/fixer`, and test fixtures. | Scans agent configurations, MCP servers, permissions, hooks, and prompt-injection patterns. It exposes JSON/Markdown/SARIF reporting, optional fix verification, and an optional LLM injection evaluator. | Broad rule surface, useful evidence-pack/reporting model, explicit false-positive audit, CI and fixture corpus. | It is primarily a scanner/distribution product. Authorization state, capability expiry/revocation, graph-based transitive privilege analysis, durable audit sequencing, and a pre-execution local tool gateway are not its central contract. Optional injection evaluation depends on an LLM; this project keeps core findings deterministic. |
| [Canton Agent Control Plane Proof](https://github.com/kamalbuilds/canton-agent-control-plane-proof) | `main`, public, one-commit TypeScript proof; license file present but GitHub metadata reports `NOASSERTION`. | Small in-memory control plane creates mandates/rules, plans an action, routes approval, revokes a mandate, and exports a redacted audit bundle. | Clear mandate/approval/revocation lifecycle and honest proof-sized scope. | It is a Canton workflow proof rather than a multi-agent general control plane. The state is in-memory, graph analysis and static scanning are absent, and there is no reusable tool-call protocol or restart recovery. |
| [Sentience Governor](https://github.com/crescerelabs/sentience-governor) | `main`, public, Apache-2.0; Python package with Claude Code, MCP, LangChain, and Pydantic AI integrations. | Execution-boundary wrappers capture structured metadata, evaluate deterministic advisory rules, and append local event records. The open tier is explicitly a wrapper, payload-free, local-first, observe-only, fail-open design. | Strong session/profile binding, deterministic event schema, local-first posture, clear limitations, and thoughtful session concurrency/recovery documentation. | It intentionally does not proxy or block tool calls in the open tier, does not model capabilities/resources as an authorization graph, and is not a policy administration or default-deny enforcement gateway. |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | `main`, public, Apache-2.0; mature Go policy engine and CNCF graduated project. | General-purpose policy-as-code engine using Rego, with bundles, query evaluation, integrations, and extensive validation/benchmark infrastructure. | Mature language, broad integrations, policy/data separation, and operational ecosystem. | Adding OPA would make the control plane depend on a separate policy runtime and would leave capability lifecycle, replay protection, and local execution constraints outside this repository's core. OPA remains a scale-up integration option, not a copied component. |
| [Cedar](https://github.com/cedar-policy/cedar) | `main`, public, Apache-2.0; Rust implementation with validator, schema, and authorization engine crates. | Typed authorization policies are evaluated against entities, actions, resources, and context; validation checks consistency against a schema. | Purpose-built authorization semantics, strong validation, Rust performance, and explainable allow/deny reasoning. | Cedar does not provide this project's configuration scanner, MCP request envelope, audit store, rate/replay controls, or tool provider execution boundary. A Cedar adapter could replace the small policy parser later; this release stays dependency-free. |
| [MCP reference servers](https://github.com/modelcontextprotocol/servers) | `main`, public; new contributions Apache-2.0 and existing code MIT per repository notice; README explicitly calls servers educational reference implementations, not production-ready. | Collection of protocol examples demonstrating MCP server features and SDK usage. | Useful protocol contract examples and realistic tool surfaces. | The collection is not a security gateway and warns implementers to apply their own threat model. This project treats MCP messages and tool responses as untrusted input and places authorization before local provider execution. |

## Technical differentiation matrix

| Capability | AgentShield | Canton proof | Sentience | OPA/Cedar | This project |
|---|---:|---:|---:|---:|---:|
| Deterministic config scanner | yes | no | no | no | yes |
| Labeled precision/recall evaluation | partial/corpus-oriented | no | no | no | yes, dev + held-out |
| Multi-agent permission graph | no | narrow mandate links | no | external model | yes |
| Versioned default-deny authorization | no | narrow rules | advisory | yes | yes |
| Capability expiry/revocation/use limits | partial fixes/permissions | mandate revocation | no | external model | yes |
| Explicit pre-execution tool boundary | optional runtime surfaces | workflow planner | no, observe-only | integration-dependent | yes |
| Replay/rate/timeout controls | not core | no | no | no | yes |
| Durable state and tamper evidence | evidence packs | in-memory | local event log | external | SQLite hash chain |
| MCP adapter | scans MCP configs | no | wrapper | integrations | gateway |

## Improvement matrix

| Observed gap | Independent improvement | Evidence |
|---|---|---|
| Scanner-only products can report risk without controlling execution | Connect deterministic findings to a typed, default-deny enforcement boundary | `src/controlplane/enforcement.py`, integration tests |
| Workflow proofs often use in-memory state | Persist agents, policies, capabilities, decisions, and hash-chained events in SQLite with WAL | `src/controlplane/store.py`, recovery/concurrency tests |
| Observe-only governance cannot stop an unsafe call | Require the agent/tool request to cross an explicit gateway before provider execution; document bypass limitations | `docs/THREAT_MODEL.md`, `test_enforcement.py` |
| Policy engines do not inherently know MCP/tool lifecycle | Add capability IDs, nonce replay prevention, rate limits, timeouts, bounded arguments, and provider provenance | `src/controlplane/enforcement.py`, adversarial evaluation |
| Prompt-injection analysis is easy to overclaim | Keep core text rules deterministic, label evidence/confidence, and measure missed/false findings on held-out fixtures | `src/controlplane/scanner.py`, `reports/evaluation.json` |
| Decorative graphs do not establish risk | Use graph traversal to compute transitive permissions and explain concrete agent→tool→resource paths | `src/controlplane/graph.py`, complexity documentation |

## Source-availability and reuse boundary

The project uses public descriptions and observed architectural ideas only. No
source file, test fixture, payload, logo, or generated artifact from the
references is copied into this repository. The implementation, fixtures, rule
identifiers, policy schema, and reports are original to this project.

