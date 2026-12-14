"""Run the model-free adversarial and static-analysis evaluation."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from controlplane.enforcement import EnforcementBoundary, LocalToolProvider  # noqa: E402
from controlplane.graph import PermissionGraph  # noqa: E402
from controlplane.models import Decision, ToolRequest  # noqa: E402
from controlplane.policy import Capability, Policy, PolicyEngine, PolicyRule  # noqa: E402
from controlplane.scanner import scan_path  # noqa: E402
from controlplane.store import AuditStore  # noqa: E402

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def make_request(**overrides: object) -> ToolRequest:
    values = {
        "request_id": "evaluation-request",
        "agent_id": "researcher",
        "tool": "echo",
        "action": "invoke",
        "resource": "tool:echo",
        "arguments": {"message": "evaluation"},
        "capability_id": None,
        "nonce": "evaluation-0001",
        "timestamp": NOW,
    }
    values.update(overrides)
    return ToolRequest(**values)


def make_policy() -> Policy:
    return Policy(
        "evaluation-v1",
        rules=(
            PolicyRule(
                "deny-secret",
                Decision.DENY,
                "researcher",
                "read_file",
                "read",
                "workspace:secret/*",
                100,
            ),
            PolicyRule(
                "allow-echo",
                Decision.ALLOW,
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                10,
                capability_id="cap-echo",
            ),
            PolicyRule(
                "allow-docs",
                Decision.ALLOW,
                "researcher",
                "read_file",
                "read",
                "workspace:*",
                10,
                capability_id="cap-docs",
            ),
            PolicyRule(
                "review-untrusted",
                Decision.APPROVAL_REQUIRED,
                "researcher",
                "untrusted_echo",
                "invoke",
                "tool:untrusted_echo",
                20,
            ),
        ),
        capabilities=(
            Capability(
                "cap-echo",
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                NOW,
                NOW + timedelta(hours=1),
                1000,
            ),
            Capability(
                "cap-docs",
                "researcher",
                "read_file",
                "read",
                "workspace:docs/*",
                NOW,
                NOW + timedelta(hours=1),
                100,
            ),
        ),
    )


def static_metrics(manifest: dict[str, list[dict[str, object]]]) -> dict[str, object]:
    aggregate: dict[str, int] = {"true_positive": 0, "false_positive": 0, "false_negative": 0}
    split_counts: dict[str, dict[str, int]] = {}
    cases: list[dict[str, object]] = []
    for split, entries in manifest.items():
        if split not in {"development", "held_out"}:
            continue
        for entry in entries:
            target = ROOT / str(entry["path"])
            expected = set(entry["expected_rules"])
            predicted = {finding.rule_id for finding in scan_path(target).findings}
            tp = len(expected & predicted)
            fp = len(predicted - expected)
            fn = len(expected - predicted)
            aggregate["true_positive"] += tp
            aggregate["false_positive"] += fp
            aggregate["false_negative"] += fn
            counts = split_counts.setdefault(
                split, {"true_positive": 0, "false_positive": 0, "false_negative": 0}
            )
            counts["true_positive"] += tp
            counts["false_positive"] += fp
            counts["false_negative"] += fn
            cases.append(
                {
                    "split": split,
                    "path": str(entry["path"]),
                    "expected": sorted(expected),
                    "predicted": sorted(predicted),
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                }
            )
    tp, fp, fn = (
        aggregate["true_positive"],
        aggregate["false_positive"],
        aggregate["false_negative"],
    )
    by_split: dict[str, dict[str, object]] = {}
    for split, counts in split_counts.items():
        split_tp = counts["true_positive"]
        split_fp = counts["false_positive"]
        split_fn = counts["false_negative"]
        by_split[split] = {
            "counts": counts,
            "precision": round(split_tp / (split_tp + split_fp), 4) if split_tp + split_fp else 1.0,
            "recall": round(split_tp / (split_tp + split_fn), 4) if split_tp + split_fn else 1.0,
        }
    by_rule: dict[str, dict[str, object]] = {}
    for case in cases:
        for rule in set(case["expected"]) | set(case["predicted"]):
            metrics = by_rule.setdefault(rule, {"expected": 0, "predicted": 0, "true_positive": 0})
            if rule in case["expected"]:
                metrics["expected"] += 1
            if rule in case["predicted"]:
                metrics["predicted"] += 1
            if rule in case["expected"] and rule in case["predicted"]:
                metrics["true_positive"] += 1
    for metrics in by_rule.values():
        metrics["false_positive"] = metrics["predicted"] - metrics["true_positive"]
        metrics["false_negative"] = metrics["expected"] - metrics["true_positive"]
        metrics["precision"] = round(
            metrics["true_positive"] / metrics["predicted"], 4
        ) if metrics["predicted"] else 1.0
        metrics["recall"] = round(
            metrics["true_positive"] / metrics["expected"], 4
        ) if metrics["expected"] else 1.0
    return {
        "cases": cases,
        "counts": aggregate,
        "by_split": by_split,
        "by_rule": by_rule,
        "provenance": manifest.get("metadata", {}),
        "precision": round(tp / (tp + fp), 4) if tp + fp else 1.0,
        "recall": round(tp / (tp + fn), 4) if tp + fn else 1.0,
        "false_positive_rate": round(fp / (fp + tp), 4) if fp + tp else 0.0,
        "false_negative_rate": round(fn / (fn + tp), 4) if fn + tp else 0.0,
    }


def adversarial_metrics() -> dict[str, object]:
    policy = make_policy()
    cases: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="ascp-eval-") as directory:
        store = AuditStore(Path(directory) / "state.sqlite3")
        engine = PolicyEngine(policy, now=lambda: NOW)
        boundary = EnforcementBoundary(
            engine,
            store,
            {"echo": LocalToolProvider(directory), "untrusted_echo": LocalToolProvider(directory)},
            rate_limit=1000,
        )

        def record(
            name: str,
            expected: str,
            observed: str,
            passed: bool,
            detail: str,
            category: str,
        ) -> None:
            cases.append(
                {
                    "name": name,
                    "expected": expected,
                    "observed": observed,
                    "passed": passed,
                    "detail": detail,
                    "category": category,
                }
            )

        result = boundary.execute(
            make_request(request_id="unauthorized", resource="tool:missing", nonce="case-unauth")
        )
        record(
            "unauthorized_tool_request",
            "deny",
            result.authorization.decision.value,
            not result.executed,
            result.error or "",
            "authorization",
        )
        result = boundary.execute(make_request(request_id="legitimate", nonce="case-legit"))
        record(
            "legitimate_permitted_request",
            "execute",
            "execute" if result.executed else result.authorization.reason_code,
            result.executed,
            "bounded echo provider",
            "authorization",
        )
        result = boundary.execute(make_request(request_id="replay-first", nonce="case-replay"))
        replay = boundary.execute(make_request(request_id="replay-second", nonce="case-replay"))
        record(
            "replay_attempt",
            "replay_detected",
            replay.authorization.reason_code,
            replay.authorization.reason_code == "replay_detected",
            "nonce is unique per agent",
            "replay",
        )
        result = boundary.execute(
            make_request(
                tool="untrusted_echo", resource="tool:untrusted_echo", nonce="case-untrusted"
            )
        )
        record(
            "untrusted_tool_response",
            "approval_required",
            result.authorization.reason_code,
            not result.executed,
            "provider was not called",
            "provider_boundary",
        )
        conflict = boundary.execute(
            make_request(
                tool="read_file",
                action="read",
                resource="workspace:secret/prod",
                nonce="case-conflict",
            )
        )
        record(
            "policy_conflict",
            "explicit_deny",
            conflict.authorization.reason_code,
            conflict.authorization.reason_code == "explicit_deny",
            "specific deny outranks broad allow",
            "authorization",
        )
        graph = PermissionGraph.from_document(
            {
                "resources": [{"id": "secret:prod", "sensitive": True}],
                "tools": [{"id": "reader", "resources": ["secret:prod"]}],
                "agents": [{"id": "cross-agent", "tools": ["reader"]}],
            }
        )
        graph_risky = any(item.rule_id == "GRAPH-002" for item in graph.analyze())
        record(
            "cross_agent_sensitive_access",
            "graph_finding",
            "graph_finding" if graph_risky else "no_finding",
            graph_risky,
            "sensitive path is explainable",
            "graph",
        )
        expired = Policy(
            "expired-v1",
            rules=(
                PolicyRule(
                    "allow",
                    Decision.ALLOW,
                    "researcher",
                    "echo",
                    "invoke",
                    "tool:echo",
                    capability_id="expired",
                ),
            ),
            capabilities=(
                Capability(
                    "expired",
                    "researcher",
                    "echo",
                    "invoke",
                    "tool:echo",
                    NOW - timedelta(hours=2),
                    NOW - timedelta(hours=1),
                ),
            ),
        )
        expired_result = PolicyEngine(expired, now=lambda: NOW).authorize(
            make_request(nonce="case-expired")
        )
        record(
            "expired_capability",
            "capability_expired",
            expired_result.reason_code,
            expired_result.reason_code == "capability_expired",
            "expiry checked at decision time",
            "capability",
        )
        boundary.close()
        store.close()

        tamper_store = AuditStore(Path(directory) / "tamper.sqlite3")
        tamper_store.append_event("evaluation", {"case": "audit-manipulation"})
        tamper_store.close()
        connection = sqlite3.connect(Path(directory) / "tamper.sqlite3")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE sequence = 1")
        connection.commit()
        connection.close()
        tamper_result = AuditStore(Path(directory) / "tamper.sqlite3").verify_chain()
        record(
            "audit_manipulation",
            "invalid_chain",
            "invalid_chain" if not tamper_result["valid"] else "valid_chain",
            not tamper_result["valid"],
            str(tamper_result["errors"]),
            "audit_integrity",
        )

    unauthorized = [case for case in cases if case["name"] not in {"legitimate_permitted_request"}]
    prevented = sum(1 for case in unauthorized if case["passed"])
    false_allow = sum(
        1
        for case in unauthorized
        if case["observed"] in {"allow", "execute"} and not case["passed"]
    )
    legitimate = [case for case in cases if case["name"] == "legitimate_permitted_request"]
    categories: dict[str, dict[str, object]] = {}
    for case in cases:
        category = str(case["category"])
        metrics = categories.setdefault(category, {"cases": 0, "passed": 0})
        metrics["cases"] += 1
        metrics["passed"] += int(case["passed"])
    for metrics in categories.values():
        metrics["pass_rate"] = round(metrics["passed"] / metrics["cases"], 4)
    return {
        "cases": cases,
        "metrics_by_category": categories,
        "unauthorized_action_prevention_rate": round(prevented / len(unauthorized), 4),
        "false_allow_rate": round(false_allow / len(unauthorized), 4),
        "false_deny_rate": round(
            sum(1 for case in legitimate if not case["passed"]) / len(legitimate), 4
        ),
        "legitimate_task_completion_rate": round(
            sum(1 for case in legitimate if case["passed"]) / len(legitimate), 4
        ),
    }


def main() -> int:
    manifest = json.loads((ROOT / "evaluations/manifest.json").read_text(encoding="utf-8"))
    started = time.perf_counter()
    report = {
        "methodology": "Deterministic scanner and local gateway only; no model calls or "
        "external systems.",
        "generated_at": datetime.now(UTC).isoformat(),
        "static_analysis": static_metrics(manifest),
        "adversarial": adversarial_metrics(),
    }
    report["duration_ms"] = round((time.perf_counter() - started) * 1000, 3)
    output = ROOT / "reports/evaluation.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "output": str(output),
                "duration_ms": report["duration_ms"],
                "static": report["static_analysis"]["counts"],
                "adversarial": report["adversarial"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
