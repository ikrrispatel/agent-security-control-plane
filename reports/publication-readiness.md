# Publication readiness decision

Release candidate: `v0.1.1`

The candidate is safe to publish under the standing ProjectForge publication
authorization because it is a new MIT-licensed public repository with no
credentials, no copied reference source, no unresolved critical/high finding
in the documented local boundary, and a passing portfolio quality gate.

Release evidence:

- 36 tests pass with locked dependencies;
- evaluation and benchmark artifacts are regenerated and explicitly scoped to
  public synthetic fixtures and local host measurements;
- Semgrep reports 0 findings, Gitleaks reports no leaks, and Trivy reports 0
  vulnerabilities, secrets, or misconfigurations;
- the CI workflow uses `contents: read` and runs locked tests, evaluation,
  benchmarks, and security checks;
- the independent review and all remediations are recorded in
  `reports/independent-review.md`;
- residual risks are documented in `docs/THREAT_MODEL.md`, `SECURITY.md`, and
  the README.

Publication actions authorized after this record passes the publication gate:
push the validated main branch, create the `v0.1.1` patch release containing the
regenerated final benchmark artifact, verify GitHub Actions, and synchronize
the profile only with facts evidenced by this repository. No force push,
history rewrite, credential publication, or unsupported performance claim is
authorized.

This record is the approval for the exact clean release tree checked by the
publication-stage ProjectForge gate.

## Publication verification

- Repository: https://github.com/ikrrispatel/agent-security-control-plane
- Prior release: https://github.com/ikrrispatel/agent-security-control-plane/releases/tag/v0.1.0
- Patch release: https://github.com/ikrrispatel/agent-security-control-plane/releases/tag/v0.1.1
- Patch release target: commit `5df1fe5` containing this regenerated evidence
- GitHub Actions: runs `49379188918` and `49380865240` passed all jobs,
  including Gitleaks and Trivy
- Repository description and topics: applied and verified
- Profile README: applied in `ikrrispatel/ikrrispatel` commit
  `e883903e79263f7e1418c9318a2e3d8d81a58faa`
- Profile pinning: six recommendations are recorded in the profile-sync
  artifact; GitHub exposes no supported API mutation for pinned repositories,
  so no unsupported pin mutation was attempted.
