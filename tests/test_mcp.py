from __future__ import annotations

import json

from controlplane.enforcement import EnforcementBoundary, LocalToolProvider
from controlplane.mcp import MCPGateway
from controlplane.store import AuditStore


def test_mcp_initialize_and_tools_list(engine, tmp_path) -> None:
    store = AuditStore(tmp_path / "mcp.sqlite3")
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    gateway = MCPGateway(boundary, "researcher")
    assert (
        gateway.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})["result"]["serverInfo"][
            "name"
        ]
        == "ascp"
    )
    tools = gateway.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools["result"]["tools"][0]["name"] == "echo"


def test_mcp_tool_call_returns_auth_metadata(engine, tmp_path) -> None:
    store = AuditStore(tmp_path / "mcp.sqlite3")
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    response = MCPGateway(boundary, "researcher").handle(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "agent_id": "researcher",
                "name": "echo",
                "nonce": "nonce-0060",
                "arguments": {"message": "hi"},
            },
        }
    )
    assert response["result"]["isError"] is False
    assert response["result"]["_meta"]["authorization"]["decision"] == "allow"


def test_mcp_rejects_unbound_agent_before_execution(engine, tmp_path) -> None:
    store = AuditStore(tmp_path / "mcp-identity.sqlite3")
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    response = MCPGateway(boundary, "researcher").handle(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "agent_id": "other",
                "name": "echo",
                "nonce": "nonce-mcp-identity",
                "arguments": {"message": "hi"},
            },
        }
    )
    assert response["error"]["code"] == -32001
    assert store.list_audit() == []


def test_mcp_rejects_non_object_and_oversized_frames(engine, tmp_path) -> None:
    store = AuditStore(tmp_path / "mcp-frame.sqlite3")
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    gateway = MCPGateway(boundary, "researcher")
    assert gateway.handle([])["error"]["code"] == -32600
    assert json.loads(gateway.handle_line("x" * 70_000))["error"]["code"] == -32600
