# Security evidence

The final local security checks are:

| Check | Command | Result |
|---|---|---|
| Semgrep | `semgrep scan --config semgrep.yml --metrics off .` | 0 findings |
| Gitleaks | `gitleaks dir --config .gitleaks.toml --no-banner --redact --exit-code 1 .` | no leaks |
| Trivy | `trivy fs --scanners vuln,secret,misconfig --quiet .` | 0 findings |
| Tests | `UV_CACHE_DIR=/tmp/projectforge-uv-cache uv run --locked pytest` | 36 passed |

The Semgrep rules reject dynamic evaluation and shell-enabled subprocess use.
The source contains no production credential, and the unsafe scanner fixture
uses a clearly marked placeholder value. The threat model documents the
remaining bypass, identity-provider, single-node, tamper-evidence, and static
heuristic limitations in `docs/THREAT_MODEL.md`.

The dependency scan remediation is recorded in `reports/dependencies.md`.
