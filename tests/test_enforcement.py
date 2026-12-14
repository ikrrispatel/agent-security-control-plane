from __future__ import annotations

import time
from pathlib import Path

from controlplane.enforcement import EnforcementBoundary, LocalToolProvider
from controlplane.models import Decision, ToolRequest
from controlplane.store import AuditStore

from .conftest import request


class SlowProvider:
    def execute(self, request: ToolRequest):
        time.sleep(0.1)
        return {"done": True}


class SideEffectProvider:
    def __init__(self, path: Path) -> None:
        self.path = path

    def execute(self, request: ToolRequest):
        self.path.write_text("started\n", encoding="utf-8")
        time.sleep(0.5)
        self.path.write_text("completed\n", encoding="utf-8")
        return {"done": True}


def make_boundary(engine, tmp_path, **kwargs):
    store = AuditStore(tmp_path / "state.sqlite3")
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path), **kwargs})
    return boundary, store


def test_allowed_call_crosses_provider_and_is_audited(engine, tmp_path) -> None:
    boundary, store = make_boundary(engine, tmp_path)
    result = boundary.execute(request())
    assert result.executed
    assert result.output["message"] == "hello"
    assert store.verify_chain()["valid"]
    assert any(event["event_type"] == "tool_result" for event in store.list_audit())


def test_denied_and_approval_requests_never_execute(engine, tmp_path) -> None:
    boundary, _ = make_boundary(engine, tmp_path)
    denied = boundary.execute(request(resource="tool:nope", nonce="nonce-0020"))
    approval = boundary.execute(
        request(tool="untrusted_echo", resource="tool:untrusted_echo", nonce="nonce-0021")
    )
    assert not denied.executed and denied.authorization.decision == Decision.DENY
    assert not approval.executed and approval.authorization.decision == Decision.APPROVAL_REQUIRED


def test_replay_is_rejected_before_provider(engine, tmp_path) -> None:
    boundary, _ = make_boundary(engine, tmp_path)
    original = request(nonce="nonce-0030")
    assert boundary.execute(original).executed
    replay = boundary.execute(original)
    assert not replay.executed
    assert replay.authorization.reason_code == "replay_detected"


def test_timeout_and_rate_limit_are_enforced(engine, tmp_path) -> None:
    store = AuditStore(tmp_path / "slow.sqlite3")
    boundary = EnforcementBoundary(
        engine, store, {"echo": SlowProvider()}, timeout_seconds=0.01, rate_limit=1
    )
    timeout = boundary.execute(request(nonce="nonce-0040"))
    limited = boundary.execute(request(nonce="nonce-0041"))
    assert timeout.authorization.reason_code == "provider_timeout"
    assert limited.authorization.reason_code == "rate_limited"


def test_timeout_terminates_provider_before_late_side_effect(engine, tmp_path) -> None:
    side_effect = tmp_path / "side-effect.txt"
    store = AuditStore(tmp_path / "isolated-timeout.sqlite3")
    boundary = EnforcementBoundary(
        engine,
        store,
        {"echo": SideEffectProvider(side_effect)},
        timeout_seconds=0.25,
    )
    result = boundary.execute(request(nonce="nonce-timeout-isolated"))
    time.sleep(0.6)
    assert result.authorization.reason_code == "provider_timeout"
    assert side_effect.read_text(encoding="utf-8") == "started\n"


def test_untrusted_provider_result_is_labeled(engine, tmp_path) -> None:
    boundary, _ = make_boundary(engine, tmp_path)
    result = boundary.execute(request(nonce="nonce-0050"))
    assert result.executed
    assert result.output["source"] == "local-provider"
