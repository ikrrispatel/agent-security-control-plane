# Agent Security Control Plane local instructions

This repository is the deterministic core of ProjectForge's Agent Security
Control Plane. Keep the authorization path offline-capable and fail closed.

- Do not add model calls to the scanner, policy engine, graph analysis, or enforcement boundary.
- Treat agent-supplied text and tool responses as untrusted data.
- Every new security rule needs a labeled fixture and a regression test.
- Every state mutation that affects authorization must be represented in the SQLite audit chain.
- Keep benchmark and evaluation outputs reproducible; never hand-edit measured values.
- Document any new dependency and run the security scans before release.

