from __future__ import annotations

from controlplane.graph import PermissionGraph
from controlplane.models import NodeKind


def test_graph_computes_transitive_sensitive_path() -> None:
    graph = PermissionGraph.from_document(
        {
            "resources": [{"id": "secret:prod", "sensitive": True}],
            "tools": [{"id": "reader", "resources": ["secret:prod"]}],
            "agents": [{"id": "analyst", "tools": ["reader"]}],
        }
    )
    assert graph.transitive_permissions("agent:analyst") == ("resource:secret:prod",)
    assert graph.escalation_paths("agent:analyst") == (
        ("agent:analyst", "tool:reader", "resource:secret:prod"),
    )
    findings = graph.analyze()
    assert any(
        item.rule_id == "GRAPH-002" and item.path[-1] == "resource:secret:prod" for item in findings
    )


def test_graph_reports_cross_agent_delegation_and_wildcard() -> None:
    graph = PermissionGraph()
    graph.add_node("agent:a", NodeKind.AGENT)
    graph.add_node("agent:b", NodeKind.AGENT)
    graph.add_node("tool:shell", NodeKind.TOOL)
    graph.add_node("resource:*", NodeKind.RESOURCE)
    graph.add_edge("agent:a", "agent:b", "can_delegate")
    graph.add_edge("tool:shell", "resource:*", "accesses")
    assert any(item.rule_id == "GRAPH-003" for item in graph.analyze())
    assert any(item.rule_id == "GRAPH-004" for item in graph.analyze())
