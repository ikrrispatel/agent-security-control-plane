"""Minimal MCP-compatible JSON-RPC gateway over stdio."""

from __future__ import annotations

import json
from typing import Any

from .enforcement import EnforcementBoundary
from .models import MAX_REQUEST_BYTES, Decision, ToolRequest


class MCPGateway:
    def __init__(self, boundary: EnforcementBoundary, bound_agent_id: str) -> None:
        if not bound_agent_id:
            raise ValueError("bound_agent_id is required for the MCP adapter")
        self.boundary = boundary
        self.bound_agent_id = bound_agent_id

    def handle(self, message: Any) -> dict[str, Any]:
        if not isinstance(message, dict):
            return self._error(None, -32600, "invalid JSON-RPC request")
        message_id = message.get("id")
        if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return self._error(message_id, -32600, "invalid JSON-RPC request")
        method = message["method"]
        params = message.get("params", {})
        if not isinstance(params, dict):
            return self._error(message_id, -32602, "params must be an object")
        if method == "initialize":
            return self._result(
                message_id,
                {
                    "protocolVersion": "2025-06-18",
                    "serverInfo": {"name": "ascp", "version": "0.1.0"},
                },
            )
        if method == "tools/list":
            return self._result(
                message_id,
                {
                    "tools": [
                        {
                            "name": name,
                            "description": "Tool routed through control-plane enforcement",
                            "inputSchema": {"type": "object", "additionalProperties": True},
                        }
                        for name in sorted(self.boundary.providers)
                    ]
                },
            )
        if method == "tools/call":
            return self._call(message_id, params)
        return self._error(message_id, -32601, f"method not found: {method}")

    def _call(self, message_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return self._error(
                message_id, -32602, "tools/call requires string name and object arguments"
            )
        if str(params.get("agent_id", "")) != self.bound_agent_id:
            return self._error(
                message_id,
                -32001,
                "agent identity does not match the bound transport identity",
            )
        try:
            request = ToolRequest(
                request_id=str(params.get("request_id", f"mcp-{message_id}")),
                agent_id=str(params["agent_id"]),
                tool=name,
                action=str(params.get("action", "invoke")),
                resource=str(params.get("resource", f"tool:{name}")),
                arguments=arguments,
                capability_id=params.get("capability_id"),
                nonce=str(params["nonce"]),
            )
        except (KeyError, ValueError) as exc:
            return self._error(message_id, -32602, str(exc))
        result = self.boundary.execute(request)
        payload = {
            "isError": result.authorization.decision != Decision.ALLOW or not result.executed
        }
        if result.executed:
            payload["content"] = [
                {"type": "text", "text": json.dumps(result.output, sort_keys=True, default=str)}
            ]
        else:
            payload["content"] = [
                {"type": "text", "text": result.error or result.authorization.explanation}
            ]
        payload["_meta"] = {
            "authorization": result.authorization.to_dict(),
            "audit_sequence": result.audit_sequence,
        }
        return self._result(message_id, payload)

    @staticmethod
    def _result(message_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": message_id, "result": result}

    @staticmethod
    def _error(message_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}

    def handle_line(self, line: str) -> str:
        if len(line.encode()) > MAX_REQUEST_BYTES:
            return json.dumps(
                self._error(None, -32600, "JSON-RPC frame exceeds the 64 KiB limit"), sort_keys=True
            )
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            return json.dumps(self._error(None, -32700, "parse error"), sort_keys=True)
        return json.dumps(self.handle(message), sort_keys=True)
