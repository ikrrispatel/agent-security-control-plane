# Decision record

## 2026-12-14 — Python stdlib core, SQLite persistence

The project uses Python 3.11+ and the standard library for the runtime. The
critical path needs no model API, network service, or native dependency, which
makes offline tests and threat demonstrations reproducible. SQLite provides a
durable single-node state boundary with WAL and transactional updates. Rust was
considered for the security-critical core, but the host has no Rust toolchain
and adding a bootstrap toolchain would delay evidence; the design keeps typed,
small pure functions and documents the trade-off rather than claiming Rust
strength.

## 2026-12-14 — Explicit boundary over transparent wrapper

Tool calls are executed only through `EnforcementBoundary`. The system cannot
protect a tool or agent that bypasses this boundary. The MCP adapter and local
HTTP API are gateways into the same boundary rather than observe-only hooks.

## 2026-12-14 — Deterministic policy model

The control plane uses a small versioned JSON policy schema rather than OPA or
Cedar as a runtime dependency. OPA and Cedar remain comparison references:
their mature languages and validators are useful at larger policy scale, while
this project needs explainable capability expiry, revocation, replay, and local
runtime constraints in one testable model.

