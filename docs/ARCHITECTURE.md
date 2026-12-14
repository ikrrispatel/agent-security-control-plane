# Architecture

## Boundary

```text
untrusted config / agent text
          │
          ▼
 deterministic scanner ─── findings (rule, evidence, location, confidence)

agent/tool/resource declarations ──► PermissionGraph
                                      │ BFS reachability / shortest explanations
                                      ▼
typed ToolRequest ─► PolicyEngine ─► capability/replay/rate/timeout checks
                         │ deny/approval                         │ allow
                         └──────────── hash-chain audit ◄────────┴── local provider
```

The only execution path in this repository is `EnforcementBoundary.execute`.
The MCP gateway and HTTP API both call it. A direct call to a provider outside
the boundary is intentionally outside the trust model.

## Core data model

- `ToolRequest` is a bounded, validated envelope containing agent, tool,
  action, resource, arguments, capability ID, nonce, and timestamp.
- `PolicyRule` matches agent/tool/action/resource with glob patterns and a
  deterministic `(priority, specificity, deny-precedence, rule-id)` order.
- `Capability` binds one agent and scope to an expiry, optional use limit, and
  revocation timestamp.
- `PermissionGraph` stores explicit nodes and directed relationships. A
  sensitive-resource explanation is a shortest path, not a decorative graph.
- `AuditStore` persists state and a sequence-linked SHA-256 chain. Each event
  hashes its canonical payload and the previous event hash.

## Authorization invariants

1. No matching rule means deny.
2. A policy cannot use an allow-by-default setting.
3. A deny or approval decision never invokes a provider.
4. An allow decision needs a matching, unexpired, non-revoked, currently-issued
   capability when the selected rule requires one; capability approval state is
   also enforced.
5. A request nonce is consumed before authorization and cannot be replayed for
   the same agent; nonce and capability-use mutations are persisted with audit
   events in one SQLite transaction.
6. Provider output is bounded, labeled untrusted, and never re-entered into
   policy evaluation.

## Persistence and recovery

SQLite is opened with WAL, `synchronous=FULL`, and a busy timeout. Mutations
use `BEGIN IMMEDIATE` under a process lock, which serializes local hash-chain
updates and capability writes. On restart, policy and capability records are
read from the database; audit verification checks contiguous sequence numbers,
previous hashes, recomputed event hashes, and malformed payloads. This is
durable single-node recovery, not replicated consensus or tamper-proof storage.

## Adapters

- CLI: `python -m controlplane scan|graph|authorize|enforce|serve|mcp`.
- HTTP: read-only state routes plus `/authorize` and `/tool-call` for local
  testing; the server binds one configured agent identity.
- MCP: JSON-RPC `initialize`, `tools/list`, and `tools/call` over stdio; the
  gateway rejects requests whose agent ID differs from its bound identity.
- Provider: the demo provider exposes only `echo`, bounded workspace file
  reads, and bounded directory listing; arbitrary shell execution is absent.
  Providers run in killable child processes and must be serializable by the
  selected multiprocessing context.

