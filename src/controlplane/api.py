"""Small local HTTP API backed by the same enforcement and audit objects."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .enforcement import EnforcementBoundary
from .models import ToolRequest
from .scanner import scan_path
from .store import AuditStore


class _Handler(BaseHTTPRequestHandler):
    server_version = "ASCP/0.1"

    def _json(self, status: int, payload: object) -> None:
        encoded = json.dumps(payload, sort_keys=True, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        route = urlparse(self.path).path
        store: AuditStore = self.server.store  # type: ignore[attr-defined]
        boundary: EnforcementBoundary = self.server.boundary  # type: ignore[attr-defined]
        if route == "/health":
            self._json(HTTPStatus.OK, {"status": "ok", "audit": store.verify_chain()})
        elif route == "/agents":
            self._json(HTTPStatus.OK, {"agents": store.list_agents()})
        elif route == "/policies":
            self._json(
                HTTPStatus.OK,
                {"policies": store.list_policies(), "active": boundary.engine.policy.to_dict()},
            )
        elif route == "/capabilities":
            self._json(
                HTTPStatus.OK,
                {"capabilities": [item.to_dict() for item in boundary.engine.capabilities()]},
            )
        elif route == "/audit":
            self._json(HTTPStatus.OK, {"events": store.list_audit()})
        elif route == "/audit/verify":
            result = store.verify_chain()
            self._json(HTTPStatus.OK if result["valid"] else HTTPStatus.CONFLICT, result)
        elif route == "/scan":
            root = self.server.scanner_root  # type: ignore[attr-defined]
            self._json(HTTPStatus.OK, scan_path(root).to_dict())
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "route not found"})

    def do_POST(self) -> None:  # noqa: N802
        route = urlparse(self.path).path
        if route not in {"/authorize", "/tool-call"}:
            self._json(HTTPStatus.NOT_FOUND, {"error": "route not found"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 1 or size > 64 * 1024:
                raise ValueError("request body must be between 1 and 65536 bytes")
            payload = json.loads(self.rfile.read(size))
            request = ToolRequest.from_dict(payload)
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        bound_agent_id = self.server.bound_agent_id  # type: ignore[attr-defined]
        if request.agent_id != bound_agent_id:
            self._json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "agent identity does not match the bound transport identity",
                    "bound_agent_id": bound_agent_id,
                },
            )
            return
        boundary: EnforcementBoundary = self.server.boundary  # type: ignore[attr-defined]
        if route == "/authorize":
            self._json(HTTPStatus.OK, boundary.engine.authorize(request).to_dict())
            return
        result = boundary.execute(request)
        self._json(HTTPStatus.OK if result.executed else HTTPStatus.FORBIDDEN, result.to_dict())

    def log_message(self, format: str, *args: object) -> None:
        return


class ControlPlaneHTTPServer(ThreadingHTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        boundary: EnforcementBoundary,
        store: AuditStore,
        scanner_root: str = ".",
        bound_agent_id: str = "",
    ) -> None:
        if not bound_agent_id:
            raise ValueError("bound_agent_id is required for the HTTP adapter")
        super().__init__(address, _Handler)
        self.boundary = boundary
        self.store = store
        self.scanner_root = scanner_root
        self.bound_agent_id = bound_agent_id
