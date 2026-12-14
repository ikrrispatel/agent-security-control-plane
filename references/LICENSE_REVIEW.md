# License and attribution review

Review date: 2026-12-14. This project is independently authored and does not
vendor or copy reference source.

| Source | Observed license/status | Reuse decision |
|---|---|---|
| `affaan-m/agentshield` | MIT; repository LICENSE names Affaan M (2026). | Ideas and public behavior descriptions may be discussed with attribution. No source, rule IDs, payloads, or assets copied. |
| `kamalbuilds/canton-agent-control-plane-proof` | LICENSE file is present; GitHub API reports `NOASSERTION`, so exact SPDX status is not assumed. | No code reuse. Treat as an architecture/proof reference only and preserve the license uncertainty in this record. |
| `crescerelabs/sentience-governor` | Apache License 2.0; repository README states local capture/policy evaluation ships under Apache-2.0. | No code reuse. Public design properties are summarized with attribution; no Apache NOTICE or source is required because nothing is copied. |
| `open-policy-agent/opa` | Apache License 2.0. | No vendoring or linking. The project implements a small independent policy model; an OPA integration would require a new dependency review. |
| `cedar-policy/cedar` | Apache License 2.0 with NOTICE and third-party license files. | No vendoring or linking. Cedar is a comparison and future adapter option only. |
| `modelcontextprotocol/servers` | Repository README says new contributions are Apache-2.0 and existing code is MIT; see repository LICENSE. | No reference server code copied. The local adapter implements only the small JSON-RPC contract needed by this project and is not represented as an official MCP server. |

## Project license

The new repository is MIT-licensed in `LICENSE`. There are no runtime
dependencies beyond Python's standard library, and no third-party assets or
source files are included. A future OPA/Cedar/MCP SDK integration must add its
own lockfile, license inventory, NOTICE handling, and dependency scan before
being enabled.

