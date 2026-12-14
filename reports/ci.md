# CI evidence

`.github/workflows/ci.yml` is configured with `contents: read` permissions and
runs on pushes to `main` and pull requests. It performs locked dependency sync,
Ruff checks, the complete pytest suite, the held-out evaluation harness, and
the benchmark harness.

The workflow is designed for the first post-publication run. A remote GitHub
Actions success is not claimed until the published repository has completed
that run; local quality-gate results are recorded in the project status ledger.
