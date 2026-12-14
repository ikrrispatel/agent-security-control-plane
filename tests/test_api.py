from __future__ import annotations

import json
import threading
from urllib.request import Request, urlopen

from controlplane.api import ControlPlaneHTTPServer
from controlplane.enforcement import EnforcementBoundary, LocalToolProvider
from controlplane.store import AuditStore

from .conftest import request


def test_local_http_api_exposes_live_state_and_enforces_calls(engine, tmp_path) -> None:
    store = AuditStore(tmp_path / "api.sqlite3")
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    server = ControlPlaneHTTPServer(
        ("127.0.0.1", 0), boundary, store, str(tmp_path), "researcher"
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(f"{base}/health") as response:
            health = json.load(response)
        assert health["status"] == "ok"
        payload = json.dumps(request(nonce="nonce-api-1").to_dict()).encode()
        http_request = Request(
            f"{base}/tool-call", data=payload, headers={"Content-Type": "application/json"}
        )
        with urlopen(http_request) as response:
            result = json.load(response)
        assert result["executed"] is True
        with urlopen(f"{base}/audit/verify") as response:
            assert json.load(response)["valid"] is True
    finally:
        server.shutdown()
        server.server_close()
        boundary.close()
        store.close()


def test_local_http_api_rejects_unbound_agent_before_execution(engine, tmp_path) -> None:
    store = AuditStore(tmp_path / "api-identity.sqlite3")
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    server = ControlPlaneHTTPServer(
        ("127.0.0.1", 0), boundary, store, str(tmp_path), "researcher"
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        payload = json.dumps(
            request(agent_id="other", nonce="nonce-api-identity").to_dict()
        ).encode()
        http_request = Request(
            f"{base}/tool-call", data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            urlopen(http_request)
        except Exception as exc:  # urllib exposes HTTP 403 as an exception
            assert getattr(exc, "code", None) == 403
        else:
            raise AssertionError("identity mismatch must be rejected")
    finally:
        server.shutdown()
        server.server_close()
        boundary.close()
        store.close()
