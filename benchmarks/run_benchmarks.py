"""Measure local workloads without claiming production capacity."""

from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from controlplane.enforcement import EnforcementBoundary, LocalToolProvider  # noqa: E402
from controlplane.models import Decision, ToolRequest  # noqa: E402
from controlplane.policy import Capability, Policy, PolicyEngine, PolicyRule  # noqa: E402
from controlplane.scanner import scan_path  # noqa: E402
from controlplane.store import AuditStore  # noqa: E402


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * fraction)))
    return ordered[index]


def policy() -> Policy:
    return Policy(
        "benchmark-v1",
        rules=(
            PolicyRule(
                "allow", Decision.ALLOW, "bench", "echo", "invoke", "tool:echo", capability_id="cap"
            ),
        ),
        capabilities=(
            Capability(
                "cap", "bench", "echo", "invoke", "tool:echo", datetime.now(UTC), max_uses=20_000
            ),
        ),
    )


def request(index: int) -> ToolRequest:
    return ToolRequest(
        request_id=f"benchmark-{index}",
        agent_id="bench",
        tool="echo",
        action="invoke",
        resource="tool:echo",
        arguments={"message": "benchmark"},
        nonce=f"bench-{index:08d}",
    )


def main() -> int:
    tracemalloc.start()
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="ascp-bench-") as directory:
        root = Path(directory) / "configs"
        root.mkdir()
        config = {
            "tools": [
                {
                    "id": "echo",
                    "permissions": ["invoke"],
                    "filesystem": {"path": "./docs", "mode": "read_only"},
                }
            ]
        }
        for index in range(100):
            (root / f"config-{index}.json").write_text(json.dumps(config), encoding="utf-8")
        scan_durations: list[float] = []
        scan_report = scan_path(root)
        for _ in range(5):
            scan_start = time.perf_counter()
            scan_report = scan_path(root)
            scan_durations.append(time.perf_counter() - scan_start)
        scan_elapsed = statistics.mean(scan_durations)

        graph_doc = {
            "resources": [{"id": f"docs/{index}"} for index in range(50)],
            "tools": [
                {"id": f"reader-{index}", "resources": [f"docs/{index}"]} for index in range(50)
            ],
            "agents": [
                {"id": f"agent-{index}", "tools": [f"reader-{index}"]} for index in range(50)
            ],
        }
        from controlplane.graph import PermissionGraph

        graph = PermissionGraph.from_document(graph_doc)
        graph_start = time.perf_counter()
        graph_findings = graph.analyze()
        graph_elapsed = time.perf_counter() - graph_start

        store = AuditStore(Path(directory) / "policy.sqlite3")
        engine = PolicyEngine(policy())
        authorize_times: list[float] = []
        for index in range(2_000):
            request_value = request(index)
            tick = time.perf_counter()
            engine.authorize(request_value)
            authorize_times.append((time.perf_counter() - tick) * 1000)
        boundary = EnforcementBoundary(
            engine, store, {"echo": LocalToolProvider(directory)}, rate_limit=10_000
        )
        concurrent_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(boundary.execute, (request(index + 3_000) for index in range(200)))
            )
        concurrent_elapsed = time.perf_counter() - concurrent_start
        audit_store = AuditStore(Path(directory) / "audit.sqlite3")
        audit_start = time.perf_counter()
        for index in range(500):
            audit_store.append_event("benchmark", {"index": index})
        audit_elapsed = time.perf_counter() - audit_start
        verification = audit_store.verify_chain()
        boundary.close()
        store.close()
        audit_store.close()

    _, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
        "methodology": {
            "synthetic": True,
            "note": "Single-process local measurements; no external MCP server, network, "
            "or production storage. Scan timings use five repetitions; authorization "
            "uses 2,000 requests; enforcement uses 200 requests.",
        },
        "dispersion": {
            "configuration_scanning": {
                "samples": len(scan_durations),
                "mean_ms": round(statistics.mean(scan_durations) * 1000, 3),
                "stdev_ms": round(statistics.stdev(scan_durations) * 1000, 3),
            },
            "authorization": {
                "samples": len(authorize_times),
                "stdev_ms": round(statistics.stdev(authorize_times), 4),
            },
        },
        "memory": {
            "peak_tracemalloc_bytes": peak_memory,
            "peak_tracemalloc_kib": round(peak_memory / 1024, 2),
        },
        "workloads": {
            "configuration_scanning": {
                "files": scan_report.files_scanned,
                "findings": len(scan_report.findings),
                "elapsed_ms": round(scan_elapsed * 1000, 3),
                "files_per_second": round(scan_report.files_scanned / scan_elapsed, 2),
            },
            "permission_graph": {
                "nodes": len(graph.nodes),
                "edges": len(graph.edges),
                "findings": len(graph_findings),
                "elapsed_ms": round(graph_elapsed * 1000, 3),
            },
            "authorization": {
                "requests": len(authorize_times),
                "throughput_per_second": round(
                    len(authorize_times) / (sum(authorize_times) / 1000), 2
                ),
                "p50_ms": round(percentile(authorize_times, 0.50), 4),
                "p95_ms": round(percentile(authorize_times, 0.95), 4),
                "p99_ms": round(percentile(authorize_times, 0.99), 4),
            },
            "concurrent_enforcement": {
                "requests": len(results),
                "executed": sum(1 for result in results if result.executed),
                "elapsed_ms": round(concurrent_elapsed * 1000, 3),
                "throughput_per_second": round(len(results) / concurrent_elapsed, 2),
            },
            "audit_writes": {
                "events": 500,
                "elapsed_ms": round(audit_elapsed * 1000, 3),
                "events_per_second": round(500 / audit_elapsed, 2),
                "verification": verification,
            },
        },
        "duration_ms": round((time.perf_counter() - started) * 1000, 3),
    }
    output = ROOT / "reports/benchmarks.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
