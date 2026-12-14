# Milestone ledger

The project is classified as flagship cybersecurity/AI infrastructure. Rows
below are scoped to independently testable outcomes; non-applicable work is
recorded instead of being split into artificial commits.

| ID | Milestone | Applicable | Acceptance evidence | Status | Commit |
|---|---|---:|---|---|---|
| M1 | Scope, threat model, reference and license analysis | yes | `PLAN.md`, `references/*`, `docs/THREAT_MODEL.md` | in progress | — |
| M2 | Domain models and versioned configuration/policy parsing | yes | parser and validation tests | planned | — |
| M3 | Deterministic static-analysis rule engine | yes | labeled fixtures, metrics report, CLI JSON | planned | — |
| M4 | Permission/capability graph algorithms | yes | graph tests and complexity notes | planned | — |
| M5 | Authorization engine and capability lifecycle | yes | conflict, expiry, approval, property tests | planned | — |
| M6 | Durable store and tamper-evident audit chain | yes | restart, concurrency, tamper tests | planned | — |
| M7 | Runtime enforcement boundary and local provider | yes | integration and replay/timeout/rate tests | planned | — |
| M8 | MCP adapter and HTTP API | yes | contract and subprocess tests | planned | — |
| M9 | Adversarial evaluation and held-out validation | yes | `reports/evaluation.json` | planned | — |
| M10 | Performance benchmark and optimization | yes | `reports/benchmarks.json` | planned | — |
| M11 | CLI, documentation, CI, security and dependency gates | yes | README, docs, workflow, scan reports | planned | — |
| M12 | Independent review and remediation | yes | `reports/independent-review.md` | planned | — |
| M13 | Release preparation and profile synchronization | yes | quality manifest, release/profile artifacts | planned | — |
| UI design system / browser interface | no | A dashboard would duplicate existing demo surfaces; the API/CLI are the primary security interfaces. | not applicable | — |
| External MCP server deployment | no | The repository tests a local MCP-compatible boundary; external provider deployment is outside the safe local scope. | not applicable | — |

