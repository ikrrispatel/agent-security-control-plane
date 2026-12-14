# Milestone ledger

The project is classified as flagship cybersecurity/AI infrastructure. Rows
below are scoped to independently testable outcomes; non-applicable work is
recorded instead of being split into artificial commits.

| ID | Milestone | Applicable | Acceptance evidence | Status | Commit |
|---|---|---:|---|---|---|
| M1 | Scope, threat model, reference and license analysis | yes | `PLAN.md`, `references/*`, `docs/THREAT_MODEL.md` | complete | `41a5d5a` |
| M2 | Domain models and versioned configuration/policy parsing | yes | typed request/finding/location contracts and parser tests | complete | `pending` |
| M3 | Deterministic static-analysis rule engine | yes | safe/unsafe fixtures, structured findings, malformed-config test | complete | `pending` |
| M4 | Permission/capability graph algorithms | yes | graph tests and complexity notes | complete | `pending` |
| M5 | Authorization engine and capability lifecycle | yes | conflict, expiry, approval, property tests | complete | `pending` |
| M6 | Durable store and tamper-evident audit chain | yes | restart, concurrency, tamper tests | complete | `pending` |
| M7 | Runtime enforcement boundary and local provider | yes | integration and replay/timeout/rate tests | complete | `pending` |
| M8 | MCP adapter and HTTP API | yes | contract, HTTP, CLI, and JSON-RPC tests | complete | `pending` |
| M9 | Adversarial evaluation and held-out validation | yes | `reports/evaluation.json` | complete | `pending` |
| M10 | Performance benchmark and optimization | yes | `reports/benchmarks.json` | complete | `pending` |
| M11 | CLI, documentation, CI, security and dependency gates | yes | README, docs, workflow, scan reports | in progress | — |
| M12 | Independent review and remediation | yes | `reports/independent-review.md` | planned | — |
| M13 | Release preparation and profile synchronization | yes | quality manifest, release/profile artifacts | planned | — |
| UI design system / browser interface | no | A dashboard would duplicate existing demo surfaces; the API/CLI are the primary security interfaces. | not applicable | — |
| External MCP server deployment | no | The repository tests a local MCP-compatible boundary; external provider deployment is outside the safe local scope. | not applicable | — |

