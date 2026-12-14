"""Permission graph and security analysis.

The graph is intentionally small: nodes are agents, tools, resources,
capabilities, and trust boundaries; edges represent a concrete security
relationship. Traversals use adjacency lists, so reachability and shortest
explanation paths are O(V + E), while each edge is inserted in O(1) average
time. Analysis is linear in graph size plus the number of reported paths.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .models import NodeKind


@dataclass(frozen=True, slots=True)
class GraphNode:
    node_id: str
    kind: NodeKind
    label: str
    sensitive: bool = False


@dataclass(frozen=True, slots=True)
class GraphEdge:
    source: str
    target: str
    relation: str
    evidence: str = ""


@dataclass(frozen=True, slots=True)
class GraphFinding:
    rule_id: str
    severity: str
    subject: str
    title: str
    explanation: str
    path: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "subject": self.subject,
            "title": self.title,
            "explanation": self.explanation,
            "path": list(self.path),
        }


@dataclass
class PermissionGraph:
    nodes: dict[str, GraphNode] = field(default_factory=dict)
    edges: list[GraphEdge] = field(default_factory=list)
    _adjacency: dict[str, list[GraphEdge]] = field(default_factory=dict, repr=False)

    def add_node(
        self, node_id: str, kind: NodeKind, label: str | None = None, sensitive: bool = False
    ) -> None:
        self.nodes[node_id] = GraphNode(node_id, kind, label or node_id, sensitive)
        self._adjacency.setdefault(node_id, [])

    def add_edge(self, source: str, target: str, relation: str, evidence: str = "") -> None:
        if source not in self.nodes or target not in self.nodes:
            raise ValueError("both edge endpoints must be graph nodes")
        edge = GraphEdge(source, target, relation, evidence)
        if edge not in self.edges:
            self.edges.append(edge)
            self._adjacency.setdefault(source, []).append(edge)

    def outgoing(self, node_id: str) -> tuple[GraphEdge, ...]:
        return tuple(self._adjacency.get(node_id, ()))

    def reachable(self, start: str, relations: set[str] | None = None) -> set[str]:
        if start not in self.nodes:
            return set()
        visited = {start}
        queue = deque([start])
        while queue:
            current = queue.popleft()
            for edge in self._adjacency.get(current, ()):
                if relations is not None and edge.relation not in relations:
                    continue
                if edge.target not in visited:
                    visited.add(edge.target)
                    queue.append(edge.target)
        return visited - {start}

    def shortest_path(self, start: str, target: str) -> tuple[str, ...] | None:
        if start not in self.nodes or target not in self.nodes:
            return None
        queue = deque([start])
        parents: dict[str, str | None] = {start: None}
        while queue:
            current = queue.popleft()
            if current == target:
                path: list[str] = []
                cursor: str | None = target
                while cursor is not None:
                    path.append(cursor)
                    cursor = parents[cursor]
                return tuple(reversed(path))
            for edge in self._adjacency.get(current, ()):
                if edge.target not in parents:
                    parents[edge.target] = current
                    queue.append(edge.target)
        return None

    def transitive_permissions(self, agent_id: str) -> tuple[str, ...]:
        reachable = self.reachable(agent_id)
        resources = [
            node_id for node_id in reachable if self.nodes[node_id].kind == NodeKind.RESOURCE
        ]
        return tuple(sorted(resources))

    def escalation_paths(self, agent_id: str) -> tuple[tuple[str, ...], ...]:
        paths: list[tuple[str, ...]] = []
        for node in self.nodes.values():
            if node.kind == NodeKind.RESOURCE and node.sensitive:
                path = self.shortest_path(agent_id, node.node_id)
                if path:
                    paths.append(path)
        return tuple(sorted(paths))

    @classmethod
    def from_document(cls, document: dict[str, Any]) -> PermissionGraph:
        graph = cls()
        for boundary in document.get("trust_boundaries", []):
            boundary_id = f"boundary:{boundary['id']}"
            graph.add_node(boundary_id, NodeKind.TRUST_BOUNDARY, boundary.get("label"))
        for resource in document.get("resources", []):
            resource_id = f"resource:{resource['id']}"
            graph.add_node(
                resource_id,
                NodeKind.RESOURCE,
                resource.get("label"),
                bool(resource.get("sensitive")),
            )
            if resource.get("boundary"):
                graph.add_edge(resource_id, f"boundary:{resource['boundary']}", "crosses_boundary")
        for tool in document.get("tools", []):
            tool_id = f"tool:{tool['id']}"
            graph.add_node(tool_id, NodeKind.TOOL, tool.get("label"))
            for resource in tool.get("resources", []):
                resource_id = f"resource:{resource}"
                if resource_id not in graph.nodes:
                    graph.add_node(
                        resource_id, NodeKind.RESOURCE, resource, resource.startswith("secret:")
                    )
                graph.add_edge(tool_id, resource_id, "accesses", tool.get("evidence", ""))
        for agent in document.get("agents", []):
            agent_id = f"agent:{agent['id']}"
            graph.add_node(agent_id, NodeKind.AGENT, agent.get("label"))
            for tool in agent.get("tools", []):
                tool_id = f"tool:{tool}"
                if tool_id not in graph.nodes:
                    graph.add_node(tool_id, NodeKind.TOOL, tool)
                graph.add_edge(agent_id, tool_id, "can_use")
            for capability in agent.get("capabilities", []):
                capability_id = f"capability:{capability}"
                graph.add_node(capability_id, NodeKind.CAPABILITY, capability)
                graph.add_edge(agent_id, capability_id, "holds")
        for delegation in document.get("delegations", []):
            source = f"agent:{delegation['from']}"
            target = f"agent:{delegation['to']}"
            if source not in graph.nodes:
                graph.add_node(source, NodeKind.AGENT, delegation["from"])
            if target not in graph.nodes:
                graph.add_node(target, NodeKind.AGENT, delegation["to"])
            graph.add_edge(source, target, "can_delegate", delegation.get("evidence", ""))
        return graph

    def analyze(self, excessive_resource_limit: int = 5) -> tuple[GraphFinding, ...]:
        findings: list[GraphFinding] = []
        for agent in self.nodes.values():
            if agent.kind != NodeKind.AGENT:
                continue
            resources = self.transitive_permissions(agent.node_id)
            if len(resources) > excessive_resource_limit:
                findings.append(
                    GraphFinding(
                        "GRAPH-001",
                        "high",
                        agent.node_id,
                        "Excessive transitive resource access",
                        (
                            f"{agent.label} reaches {len(resources)} resources through "
                            f"{len(self.reachable(agent.node_id))} graph nodes, exceeding the "
                            f"limit of {excessive_resource_limit}."
                        ),
                        (agent.node_id, *resources[:excessive_resource_limit]),
                    )
                )
            for path in self.escalation_paths(agent.node_id):
                sensitive = self.nodes[path[-1]]
                findings.append(
                    GraphFinding(
                        "GRAPH-002",
                        "high",
                        agent.node_id,
                        "Sensitive-resource exposure",
                        f"{agent.label} can reach sensitive resource {sensitive.label} via "
                        + " -> ".join(path)
                        + "; review the capability and trust boundary before granting access.",
                        path,
                    )
                )
            for edge in self.outgoing(agent.node_id):
                if edge.relation == "can_delegate":
                    path = self.shortest_path(agent.node_id, edge.target) or (
                        agent.node_id,
                        edge.target,
                    )
                    findings.append(
                        GraphFinding(
                            "GRAPH-003",
                            "medium",
                            agent.node_id,
                            "Cross-agent delegation edge",
                            (
                                f"{agent.label} can delegate to {self.nodes[edge.target].label}; "
                                "the receiving agent must have an independently evaluated policy."
                            ),
                            path,
                        )
                    )
            for edge in self.edges:
                if (
                    edge.source.startswith("tool:")
                    and edge.target.startswith("resource:")
                    and edge.target.endswith("*")
                ):
                    findings.append(
                        GraphFinding(
                            "GRAPH-004",
                            "high",
                            edge.source,
                            "Wildcard resource edge",
                            (
                                f"{edge.source} has a wildcard resource edge {edge.target}; "
                                "the graph cannot establish least privilege."
                            ),
                            (edge.source, edge.target),
                        )
                    )
        unique = {(item.rule_id, item.subject, item.path): item for item in findings}
        return tuple(unique.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [
                {
                    "id": node.node_id,
                    "kind": node.kind.value,
                    "label": node.label,
                    "sensitive": node.sensitive,
                }
                for node in self.nodes.values()
            ],
            "edges": [
                {
                    "source": edge.source,
                    "target": edge.target,
                    "relation": edge.relation,
                    "evidence": edge.evidence,
                }
                for edge in self.edges
            ],
            "findings": [finding.to_dict() for finding in self.analyze()],
        }


def merge_documents(documents: Iterable[dict[str, Any]]) -> PermissionGraph:
    merged = PermissionGraph()
    for document in documents:
        current = PermissionGraph.from_document(document)
        for node in current.nodes.values():
            merged.add_node(node.node_id, node.kind, node.label, node.sensitive)
        for edge in current.edges:
            merged.add_edge(edge.source, edge.target, edge.relation, edge.evidence)
    return merged
