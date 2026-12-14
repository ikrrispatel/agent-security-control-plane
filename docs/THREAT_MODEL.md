# Threat model

## Security objective

Prevent an agent from causing a tool action outside the operator's explicit
policy and capability grants, while producing evidence that explains the
decision. The control plane is not a model-alignment system and cannot protect
an agent or tool that bypasses its gateway.

## Assets

- policy versions and administrative changes;
- capability grants, expiry, revocation, and use limits;
- agent/tool/resource relationships;
- tool arguments and results, which may contain secrets or untrusted content;
- authorization decisions and audit history;
- local files exposed through the demo provider.

## Trust boundaries

1. Agent output/request → typed request validation. HTTP/MCP adapters bind a
   configured transport identity and reject a mismatched agent field before
   authorization; the CLI remains an operator-local interface.
2. Configuration files → deterministic scanner. Text is data, not instructions.
3. MCP/HTTP caller → `EnforcementBoundary`. Authorization occurs before a
   provider is called.
4. Provider result → bounded response serialization. A result cannot mutate
   policy or authorize a subsequent call.
5. Control plane → SQLite. Transactions, WAL, busy timeouts, and a hash chain
   reduce corruption and expose modification; SQLite remains single-node state,
   not tamper-proof or replicated storage.

## Threats and controls

| Threat | Control | Evidence |
|---|---|---|
| Prompt injection in agent instructions/config | ASCP-005 deterministic pattern rule; policy remains independent of text | scanner fixtures/tests |
| Wildcard command/filesystem/network privilege | ASCP-001..003 findings; graph wildcard and sensitive-resource findings | scanner/graph tests |
| Unauthorized tool or resource | default-deny policy; exact request validation; capability match | policy tests |
| Policy conflict or untrusted override | deterministic precedence; agent payload never supplies rules | policy property tests |
| Expired/revoked capability | time and revocation check at decision time; use limits | capability tests |
| Replay of an authorized request | server-side nonce uniqueness recorded before execution | enforcement tests |
| Tool flooding | per-agent sliding-window limiter | enforcement tests |
| Slow/hung provider | killable child-process timeout and bounded result | enforcement tests |
| Malformed MCP/HTTP request | JSON-RPC and dataclass validation; error responses without execution | adapter tests |
| Untrusted tool response | response is bounded/serialized and never reinterpreted as policy | enforcement integration test |
| Audit modification/deletion | previous-hash chain and sequence verification | audit tamper tests |
| Concurrent revocation/execution race | persisted capability read plus atomic consumption; revocation is checked immediately before the execution lease | persistence tests |

## Residual risk and non-goals

- A caller can bypass the system by invoking a provider directly; universal
  enforcement requires deployment-level network/process isolation.
- SQLite gives durable single-host recovery and concurrent local access, not
  multi-node consensus, remote replication, or an HSM-backed audit root.
- Hash-chain evidence detects changes relative to the stored chain; it does not
  prove an attacker could not rewrite both the database and its verifier.
- Static rules are conservative heuristics, not complete semantic analysis.
- The local provider is a bounded demonstration tool, not a sandbox for
  arbitrary commands.
- Provider isolation requires a picklable provider and does not replace OS,
  container, or network isolation for a production tool.
- Human approval is represented as an explicit decision state; this release
  does not provide an identity provider or a human workflow UI.
- The adapters do not implement an identity provider. A production multi-agent
  deployment must authenticate the caller and supply the authenticated ID to a
  bound adapter or proxy; the local CLI/API/MCP process is not that provider.

