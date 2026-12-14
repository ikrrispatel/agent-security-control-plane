# Independent review and remediation

Two independent read-only reviews were requested after the first complete
implementation. The initial review decision was no-go. The findings below were
triaged against the checked-in source and remediated before release gating.

| Finding | Severity | Resolution | Evidence |
|---|---|---|---|
| Caller-controlled request time could bypass expired policy rules | high | Fixed; rule expiry uses trusted engine time | `src/controlplane/policy.py`, `tests/test_policy.py` |
| Approval-required capabilities were ignored | high | Fixed; capability approval state returns `approval_required` | `src/controlplane/policy.py`, `tests/test_policy.py` |
| Future-issued capabilities were usable | medium | Fixed; issuance and lifecycle validation is enforced | `src/controlplane/policy.py`, `tests/test_policy.py` |
| Capability use counts reset after restart | high | Fixed; SQLite compare-and-set consumption and audit event are atomic | `src/controlplane/store.py`, `tests/test_store.py` |
| Persisted revocation could diverge from live authorization | high | Fixed at the boundary; live authorization rechecks persisted capability state | `src/controlplane/enforcement.py`, `tests/test_store.py` |
| Revocation could race between consumption and provider start | high | Fixed for the local process; capability consumption holds the store lock through provider process start | `src/controlplane/store.py`, `src/controlplane/enforcement.py` |
| Thread timeout did not stop provider side effects | high | Fixed; providers run in killable child processes and late side-effect regression is covered | `src/controlplane/enforcement.py`, `tests/test_enforcement.py` |
| State mutations and audit events were separate transactions | high | Fixed for nonce, capability, policy, grant, revoke, and agent mutations | `src/controlplane/store.py`, `tests/test_store.py` |
| Malformed audit JSON crashed verification | high | Fixed; verification returns an invalid-chain result with structured errors | `src/controlplane/store.py`, `tests/test_store.py` |
| Scanner evidence exposed credential values | high | Fixed; evidence keeps key and length while redacting the value | `src/controlplane/scanner.py`, `tests/test_scanner.py` |
| Non-object or oversized MCP frames could crash the gateway | medium | Fixed; frames are rejected with JSON-RPC errors before dispatch | `src/controlplane/mcp.py`, `tests/test_mcp.py` |
| Evaluation and benchmark claims were too broad | medium | Fixed; public holdout provenance, per-rule counts, category metrics, repetitions, and dispersion are recorded | `evaluations/manifest.json`, `reports/evaluation.json`, `reports/benchmarks.json` |
| CI omitted security and lock checks | medium | Fixed; workflow includes lock, Semgrep, Gitleaks, Trivy, and manifest syntax checks | `.github/workflows/ci.yml` |
| Quick-start commands were not root-executable | medium | Fixed; commands use locked project execution and include a valid request fixture | `README.md`, `examples/request.json` |

## Residual risks accepted for this local reference release

- Direct provider calls outside the boundary remain out of scope.
- The adapters bind an identity but do not provide an identity provider; a
  production deployment needs an authenticated proxy or transport.
- SQLite is single-node durable state, not replicated consensus or an external
  audit anchor.
- The public fixture holdout is a regression split, not independent production
  generalization evidence.
- Provider process isolation requires a picklable provider and is not a
  replacement for OS/container/network isolation.
- A distributed deployment would need a stronger cross-process execution lease
  and external revocation coordination.

## Post-remediation validation

The expanded suite passes 36 tests. Ruff passes. The model-free evaluation and
benchmark harnesses regenerate their checked-in artifacts. Final Semgrep has
0 findings, Gitleaks reports no leaks, Trivy reports 0 vulnerabilities,
secrets, or misconfigurations, and the ProjectForge portfolio gate passes with
zero failures.

Review conclusion: no unresolved critical or high finding remains in the
documented local boundary after remediation; the residual risks above are
explicitly non-goals rather than hidden guarantees.
