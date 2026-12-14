# Performance methodology

Run:

```bash
PYTHONPATH=src python3 benchmarks/run_benchmarks.py
```

The harness records the Python/platform identity, synthetic workload sizes,
configuration scanning throughput over five repetitions, graph analysis time,
authorization p50/p95/p99 and dispersion over 2,000 requests, concurrent
gateway throughput, SQLite audit-write throughput, chain verification, and
peak `tracemalloc` memory. It uses no network, external MCP server, or
production database. Results are host-specific and are evidence for the
checked-in implementation, not an SLO or deployment capacity claim. The
benchmark does not model a production fleet or provide a scaling law.

