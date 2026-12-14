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
uv run --with 'pytest>=8,<9' pytest
python -m controlplane scan tests/fixtures/unsafe --json
python -m controlplane graph examples/graph.json --json
python -m controlplane authorize --policy examples/policy.json --request request.json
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

