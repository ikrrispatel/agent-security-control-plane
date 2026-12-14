# Interview preparation notes

## Why the control plane is independent of the model

Agent text is an attacker-controlled input. Authorization must be a pure
function of a typed request and operator-owned policy state. This keeps the
decision replayable, testable offline, and resistant to a prompt that says
"ignore the policy". A model-assisted analyzer could add triage later, but it
cannot sit on the authorization path.

## Policy precedence

Matching rules are sorted by descending priority, descending non-wildcard
specificity, explicit deny/approval precedence, and rule ID. The ordering is
total, so two evaluations of the same versioned policy produce the same
decision. A broad allow cannot outrank the high-priority secret-path deny in
the example policy.

## Graph algorithms

The graph uses adjacency lists. Reachability and shortest-path explanations are
O(V + E); transitive resource enumeration is the same traversal plus a filter.
The analyzer flags sensitive-resource paths, cross-agent delegation, wildcard
resource edges, and an excessive transitive-resource threshold. The path in a
finding is the evidence an operator can inspect.

## Capability lifecycle

Capabilities are scoped to agent/tool/action/resource, checked at decision
time, and optionally bounded by expiry and use count. Revocation is a state
transition, not an instruction to the agent. The enforcement boundary consumes
the capability in an atomic SQLite transaction immediately before spawning a
provider process; failure at that point denies the call. A production design
would still add a stronger execution lease for distributed revocation.

## Audit integrity

Each audit event includes sequence, type, canonical payload, timestamp, prior
hash, and its own SHA-256 hash. Verification detects modified or malformed
payloads, modified links, and sequence gaps. The design is tamper-evident rather than
tamper-proof: an attacker who replaces both the database and verifier can erase
the evidence, which is why production deployment would need an external trust
anchor or append-only remote sink.

## Trade-offs

- Python stdlib keeps the demonstrated path offline and inspectable, but a
  Rust implementation could provide stronger memory/concurrency guarantees for
  a high-throughput deployment.
- SQLite is a good local recovery boundary and a poor multi-node coordinator.
- A gateway gives real blocking semantics but requires integration discipline;
  an observe-only wrapper is easier to adopt but cannot prevent the action.
- Glob scopes are intentionally smaller than a full policy language. Cedar or
  OPA could be integrated when schema validation and distributed policy
  administration become requirements.

