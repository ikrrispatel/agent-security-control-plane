# Project plan — Agent Security Control Plane

## Scope and classification

- Domain: cybersecurity and AI infrastructure.
- Complexity: flagship.
- New competency: deterministic authorization infrastructure with graph-based
  privilege analysis, durable policy state, and an actual pre-execution tool
  boundary.
- Closest owned systems: Unbreak (security framing, currently empty public
  repository), Resolve (agent recovery and receipt-gated continuation), and
  Bursar Control Room (human-gated durable workflow and audit chain).
- Differentiation requirement: this repository must govern multiple agents,
  tools, resources, policy versions, and capabilities independently of any
  model or business workflow.

## Acceptance criteria

1. A deterministic configuration scanner emits structured findings with rule,
   severity, evidence location, remediation, and confidence, with precision and
   recall measured on labeled development and held-out fixtures.
2. A permission graph explains transitive privileges, wildcard exposure,
   cross-agent access, and escalation paths with documented complexity.
3. A versioned default-deny policy engine deterministically resolves allow,
   deny, approval, scope, expiry, revocation, and capability conflicts.
4. A runtime boundary validates, authorizes, rate-limits, times out, and
   replay-protects tool requests before invoking a local provider.
5. SQLite persistence survives restart, concurrent requests, revocation, and
   audit-chain verification; modified or missing records are detected.
6. CLI, JSON-RPC MCP adapter, and local HTTP API expose real control-plane
   state without claiming universal interception.
7. Adversarial evaluation and reproducible benchmarks cover security outcomes,
   latency percentiles, throughput, concurrency, and resource limitations.
8. CI, documentation, independent review, security scans, and release evidence
   satisfy the ProjectForge portfolio and publication gates.

## Portfolio evidence plan

The release claim will be supported by `reports/evaluation.json`,
`reports/benchmarks.json`, focused tests, a threat model, the reference and
license reviews, and a claim ledger. It will explicitly exclude universal
agent enforcement, production multi-node durability, and model-judged security.

