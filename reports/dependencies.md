# Dependency evidence

The runtime has no third-party dependencies: the control plane uses the Python
standard library. Development dependencies are locked in `uv.lock`:

- `pytest` 9.2.0
- `ruff` 0.17.7

The lockfile is validated with `uv lock --check` and installs with
`uv sync --locked`. An initial scan identified CVE-2025-71176 in the previous
pytest 8.4.2 development lock. The constraint was raised to pytest 9.0.3 or
newer and the lock was regenerated at 9.2.0; the final Trivy filesystem scan
reported no vulnerabilities, secrets, or misconfigurations.

This evidence covers the checked-in development environment only. Any future
production adapter or external policy engine must add a new dependency and
license review before it is enabled.
