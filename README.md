# Agent Security Control Plane

Deterministic, local-first security infrastructure for autonomous agents and
MCP-enabled applications.

The control plane scans agent configuration, analyzes transitive permissions,
evaluates versioned default-deny policy, and enforces typed tool requests
before they reach a bounded local provider. It is deliberately independent of
an LLM: model output is untrusted input, never an authorization source.

## Status

This repository is under active ProjectForge development. The checked-in
runtime is a local reference implementation; it does not claim universal
interception, multi-node replication, or tamper-proof storage. See
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the exact boundary.

## Quick start

```bash
uv run --locked pytest
uv run --locked python -m controlplane scan tests/fixtures/unsafe --json
uv run --locked python -m controlplane graph examples/graph.json --json
uv run --locked python -m controlplane authorize --policy examples/policy.json --request examples/request.json
```

The runtime has no production dependencies beyond Python 3.11+ standard
library modules. `pytest` and Ruff are development tools only.

## Design

```text
agent config ──> deterministic scanner ──> findings + evidence
agent/tool/resource declarations ──> permission graph ──> explainable paths
typed tool request ──> default-deny PDP ──> capability/replay/rate/timeout checks
                                      └──> local provider ──> hash-chained audit
```

The implementation is organized around `models.py`, `scanner.py`, `graph.py`,
`policy.py`, `store.py`, and `enforcement.py`. `mcp.py` supplies a small
JSON-RPC gateway and `api.py` exposes local inspection routes.

## Working commands

```bash
# Deterministic configuration scan and graph analysis
uv run --locked python -m controlplane scan tests/fixtures/unsafe --json
uv run --locked python -m controlplane graph examples/graph.json --json

# Policy decision or actual bounded local execution
uv run --locked python -m controlplane authorize --policy examples/policy.json --request examples/request.json
uv run --locked python -m controlplane enforce --policy examples/policy.json --request examples/request.json --db ascp.sqlite3

# Local API or MCP stdio gateway
uv run --locked python -m controlplane serve --policy examples/policy.json --db ascp.sqlite3 --agent-id researcher
uv run --locked python -m controlplane mcp --policy examples/policy.json --db ascp.sqlite3 --agent-id researcher

# Evidence-producing validation
uv run --locked python evaluations/run_evaluation.py
uv run --locked python benchmarks/run_benchmarks.py
```

The HTTP and MCP adapters require a configured transport identity; a request's
`agent_id` must match that identity before authorization runs. Run one adapter
per authenticated local agent, or place an authenticated multi-agent proxy in
front of the control plane. The HTTP API exposes `/health`, `/agents`, `/policies`,
`/audit`, `/audit/verify`, `/scan`, `/authorize`, and `/tool-call`. It binds to
loopback by default and is intended for local inspection.

## Evidence snapshot

The reproducible artifacts under `reports/` record the current run on Python
3.15.3, arm64 macOS: static analysis on the labeled development/held-out
fixtures, adversarial prevention outcomes, configuration scanning throughput,
authorization latency percentiles, concurrent enforcement, SQLite audit writes,
and peak traced memory. These are host-specific synthetic measurements; see
[`docs/CLAIM_LEDGER.md`](docs/CLAIM_LEDGER.md) and the methodology documents
before interpreting them.

## References and differentiation

The reference comparison and license decisions are in
[`references/REFERENCE_ANALYSIS.md`](references/REFERENCE_ANALYSIS.md) and
[`references/LICENSE_REVIEW.md`](references/LICENSE_REVIEW.md). No reference
source or fixture is copied into this repository. The project differs from
scanner-only or observe-only systems by joining deterministic analysis to an
explicit pre-execution boundary with capability expiry, revocation, replay
protection, and durable local evidence.

## Limitations

- Direct provider calls outside the gateway are out of scope and cannot be
  protected by this process.
- SQLite is durable single-host state, not distributed consensus or an HSM.
- Static rules are conservative patterns, not complete semantic analysis.
- The local provider is a bounded demo surface and does not execute arbitrary
  commands or claim a general-purpose sandbox.

