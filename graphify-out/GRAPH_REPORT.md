# Graph Report - agent-security-control-plane  (2026-12-14)

## Corpus Check
- 38 files · ~17,137 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 4 file(s) not represented in the graph (top: (none) 2, .toml 1, .lock 1)

## Summary
- 323 nodes · 966 edges · 15 communities (12 shown, 3 thin omitted)
- Extraction: 76% EXTRACTED · 24% INFERRED · 0% AMBIGUOUS · INFERRED: 228 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `657b41c3`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- cli.py
- AuditStore
- scanner.py
- test_enforcement.py
- ToolRequest
- PermissionGraph
- EnforcementBoundary
- adversarial_metrics
- ci.yml
- models.py
- rules
- safe.json
- manifest.json
- agent-security-control-plane

## God Nodes (most connected - your core abstractions)
1. `AuditStore` - 53 edges
2. `ToolRequest` - 43 edges
3. `EnforcementBoundary` - 35 edges
4. `request()` - 28 edges
5. `PolicyEngine` - 27 edges
6. `Decision` - 26 edges
7. `Capability` - 24 edges
8. `main()` - 22 edges
9. `adversarial_metrics()` - 22 edges
10. `Policy` - 21 edges

## Surprising Connections (you probably didn't know these)
- `request()` --uses--> `ToolRequest`  [INFERRED]
  benchmarks/run_benchmarks.py → src/controlplane/models.py
- `main()` --uses--> `EnforcementBoundary`  [INFERRED]
  benchmarks/run_benchmarks.py → src/controlplane/enforcement.py
- `main()` --uses--> `LocalToolProvider`  [INFERRED]
  benchmarks/run_benchmarks.py → src/controlplane/enforcement.py
- `main()` --uses--> `PolicyEngine`  [INFERRED]
  benchmarks/run_benchmarks.py → src/controlplane/policy.py
- `main()` --uses--> `AuditStore`  [INFERRED]
  benchmarks/run_benchmarks.py → src/controlplane/store.py

## Import Cycles
- None detected.

## Communities (15 total, 3 thin omitted)

### Community 0 - "cli.py"
Cohesion: 0.09
Nodes (15): ControlPlaneHTTPServer, build_parser(), main(), _print(), _runtime(), EnforcementBoundary, LocalToolProvider, MCPGateway (+7 more)

### Community 1 - "AuditStore"
Cohesion: 0.14
Nodes (10): canonical_json(), isoformat(), AuditStore, test_audit_chain_detects_missing_sequence(), test_audit_chain_detects_modified_event(), test_audit_verification_fails_closed_on_malformed_payload(), test_capability_use_limit_persists_across_restart(), test_concurrent_audit_writes_are_serialized() (+2 more)

### Community 2 - "scanner.py"
Cohesion: 0.15
Nodes (16): Finding, Location, Severity, _analyze_values(), _finding(), _line_for(), _parse_file(), _path_label() (+8 more)

### Community 3 - "test_enforcement.py"
Cohesion: 0.21
Nodes (9): make_boundary(), SideEffectProvider, SlowProvider, test_allowed_call_crosses_provider_and_is_audited(), test_denied_and_approval_requests_never_execute(), test_replay_is_rejected_before_provider(), test_timeout_and_rate_limit_are_enforced(), test_timeout_terminates_provider_before_late_side_effect() (+1 more)

### Community 4 - "ToolRequest"
Cohesion: 0.11
Nodes (23): policy(), make_policy(), Decision, ToolRequest, Capability, _matches(), Policy, PolicyEngine (+15 more)

### Community 5 - "PermissionGraph"
Cohesion: 0.17
Nodes (8): GraphEdge, GraphFinding, GraphNode, merge_documents(), PermissionGraph, NodeKind, test_graph_computes_transitive_sensitive_path(), test_graph_reports_cross_agent_delegation_and_wildcard()

### Community 6 - "EnforcementBoundary"
Cohesion: 0.11
Nodes (6): _Handler, _provider_worker(), RateLimiter, ToolProvider, AuthorizationDecision, ExecutionResult

### Community 7 - "adversarial_metrics"
Cohesion: 0.18
Nodes (7): main(), percentile(), request(), adversarial_metrics(), main(), make_request(), static_metrics()

### Community 8 - "ci.yml"
Cohesion: 0.09
Nodes (22): GITHUB_TOKEN, jobs, quality, name, on, pull_request, push, permissions (+14 more)

### Community 10 - "rules"
Cohesion: 0.25
Nodes (7): pattern, rules, id, languages, message, patterns, severity

### Community 11 - "safe.json"
Cohesion: 0.50
Nodes (3): agent, dependencies, tools

### Community 12 - "manifest.json"
Cohesion: 0.40
Nodes (4): development, held_out, metadata, held_out

## Knowledge Gaps
- **1 isolated node(s):** `agent-security-control-plane`
  These have ≤1 connection - possible missing edges. (Counts symbols only; 76 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `AuditStore` connect `AuditStore` to `cli.py`, `test_enforcement.py`, `ToolRequest`, `EnforcementBoundary`, `adversarial_metrics`, `models.py`?**
  _High betweenness centrality (0.116) - this node is a cross-community bridge._
- **Are the 25 inferred relationships involving `AuditStore` (e.g. with `main()` and `adversarial_metrics()`) actually correct?**
  _`AuditStore` has 25 INFERRED edges - model-reasoned connections that need verification._
- **What connects `agent-security-control-plane` to the rest of the system?**
  _1 weakly-connected nodes found - possible missing edges._
- **Should `cli.py` be split into smaller, more focused modules?**
  _Cohesion score 0.08959899749373433 - nodes in this community are weakly interconnected._
- **Why does `ToolRequest` connect `ToolRequest` to `cli.py`, `AuditStore`, `test_enforcement.py`, `EnforcementBoundary`, `adversarial_metrics`, `models.py`?**
  _High betweenness centrality (0.112) - this node is a cross-community bridge._
- **Are the 16 inferred relationships involving `ToolRequest` (e.g. with `request()` and `make_request()`) actually correct?**
  _`ToolRequest` has 16 INFERRED edges - model-reasoned connections that need verification._
- **Should `AuditStore` be split into smaller, more focused modules?**
  _Cohesion score 0.13630229419703105 - nodes in this community are weakly interconnected._