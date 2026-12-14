# Milestone ledger

The project is classified as flagship cybersecurity/AI infrastructure. Rows
below are scoped to independently testable outcomes; non-applicable work is
recorded instead of being split into artificial commits.

| ID | Milestone | Applicable | Acceptance evidence | Status | Commit |
|---|---|---:|---|---|---|
| M1 | Scope, threat model, reference and license analysis | yes | `PLAN.md`, `references/*`, `docs/THREAT_MODEL.md` | complete | `41a5d5a` |
| M2 | Domain models and versioned configuration/policy parsing | yes | typed request/finding/location contracts and parser tests | complete | `f770981` |
| M3 | Deterministic static-analysis rule engine | yes | safe/unsafe fixtures, structured findings, malformed-config test | complete | `f770981, e62cbc5, 657b41c` |
| M4 | Permission/capability graph algorithms | yes | graph tests and complexity notes | complete | `baa444e` |
| M5 | Authorization engine and capability lifecycle | yes | conflict, expiry, approval, property tests | complete | `baa444e, 657b41c` |
| M6 | Durable store and tamper-evident audit chain | yes | restart, concurrency, tamper tests | complete | `5315605, 657b41c` |
| M7 | Runtime enforcement boundary and local provider | yes | integration and replay/timeout/rate tests | complete | `5315605, 657b41c` |
| M8 | MCP adapter and HTTP API | yes | contract, HTTP, CLI, and JSON-RPC tests | complete | `cf3b46a, 42b5627, 657b41c` |
| M9 | Adversarial evaluation and held-out validation | yes | `reports/evaluation.json` | complete | `0d2e2dc, 657b41c` |
| M10 | Performance benchmark and optimization | yes | `reports/benchmarks.json` | complete | `cdf5add, 657b41c` |
| M11 | CLI, documentation, CI, security and dependency gates | yes | README, docs, workflow, scan reports | complete | `120fa82` |
| M12 | Independent review and remediation | yes | `reports/independent-review.md` | complete | `657b41c, 120fa82` |
| M13 | Release preparation and profile synchronization | yes | quality manifest, release/profile artifacts | complete | `6fa7448` |
| UI design system / browser interface | no | A dashboard would duplicate existing demo surfaces; the API/CLI are the primary security interfaces. | not applicable | — |
| External MCP server deployment | no | The repository tests a local MCP-compatible boundary; external provider deployment is outside the safe local scope. | not applicable | — |

