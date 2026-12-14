# Claim ledger

| Claim | Verification command | Evidence | Boundary |
|---|---|---|---|
| Deterministic scanner emits structured findings | `PYTHONPATH=src python3 -m controlplane scan tests/fixtures/unsafe --json` | CLI JSON, `tests/test_scanner.py` | Pattern rules; not complete semantic analysis. |
| Static precision/recall measured on development and held-out labels | `PYTHONPATH=src python3 evaluations/run_evaluation.py` | `reports/evaluation.json` | Small local fixtures; labels are independent of engine code but not a production corpus. |
| Unauthorized actions are blocked at the gateway | `PYTHONPATH=src python3 evaluations/run_evaluation.py` | adversarial section of `reports/evaluation.json` | Only calls routed through `EnforcementBoundary` are covered. |
| Audit modification is detected | `uv run --with 'pytest>=8,<9' pytest tests/test_store.py` | `tests/test_store.py` | Hash chain detects changed/missing records; it is not tamper-proof against database replacement. |
| Local policy evaluation and enforcement are measured | `PYTHONPATH=src python3 benchmarks/run_benchmarks.py` | `reports/benchmarks.json` | Synthetic single-process Apple arm64 workload; rerun on target hardware. |
| MCP requests use the control-plane boundary | `uv run --with 'pytest>=8,<9' pytest tests/test_mcp.py` | `tests/test_mcp.py` | Local JSON-RPC adapter; no external MCP server claim. |

