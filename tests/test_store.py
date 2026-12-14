from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor

from controlplane.enforcement import EnforcementBoundary, LocalToolProvider
from controlplane.models import isoformat
from controlplane.policy import PolicyEngine
from controlplane.store import AuditStore

from .conftest import NOW, request


def test_audit_chain_detects_modified_event(tmp_path) -> None:
    store = AuditStore(tmp_path / "state.sqlite3")
    store.append_event("test", {"value": 1})
    store.append_event("test", {"value": 2})
    assert store.verify_chain()["valid"]
    store.close()
    connection = sqlite3.connect(tmp_path / "state.sqlite3")
    connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE sequence = 1")
    connection.commit()
    connection.close()
    reopened = AuditStore(tmp_path / "state.sqlite3")
    result = reopened.verify_chain()
    assert not result["valid"]
    assert any("event_hash_mismatch" in error for error in result["errors"])


def test_audit_chain_detects_missing_sequence(tmp_path) -> None:
    store = AuditStore(tmp_path / "state.sqlite3")
    store.append_event("a", {})
    store.append_event("b", {})
    store.close()
    connection = sqlite3.connect(tmp_path / "state.sqlite3")
    connection.execute("DELETE FROM audit_events WHERE sequence = 1")
    connection.commit()
    connection.close()
    reopened = AuditStore(tmp_path / "state.sqlite3")
    assert not reopened.verify_chain()["valid"]
    assert any("sequence_gap" in error for error in reopened.verify_chain()["errors"])


def test_concurrent_audit_writes_are_serialized(tmp_path) -> None:
    store = AuditStore(tmp_path / "state.sqlite3")
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda value: store.append_event("concurrent", {"value": value}), range(80)))
    result = store.verify_chain()
    assert result == {"valid": True, "event_count": 80, "errors": []}


def test_nonce_is_unique_per_agent(tmp_path) -> None:
    store = AuditStore(tmp_path / "state.sqlite3")
    first = request(nonce="nonce-0010")
    second = request(nonce="nonce-0010")
    assert store.consume_nonce(first)
    assert not store.consume_nonce(second)


def test_capability_use_limit_persists_across_restart(engine, demo_policy, tmp_path) -> None:
    path = tmp_path / "capability.sqlite3"
    store = AuditStore(path)
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    first = boundary.execute(request(nonce="nonce-store-1"))
    assert first.executed
    boundary.close()
    store.close()

    reopened = AuditStore(path)
    assert reopened.get_capability("cap-echo").uses == 1
    restarted_engine = PolicyEngine(demo_policy, now=lambda: NOW)
    restarted = EnforcementBoundary(
        restarted_engine, reopened, {"echo": LocalToolProvider(tmp_path)}
    )
    second = restarted.execute(request(nonce="nonce-store-2"))
    assert second.executed
    third = restarted.execute(request(nonce="nonce-store-3"))
    assert not third.executed
    assert third.authorization.reason_code == "capability_exhausted"
    restarted.close()
    reopened.close()


def test_persisted_revocation_is_seen_by_live_boundary(engine, demo_policy, tmp_path) -> None:
    store = AuditStore(tmp_path / "revoke.sqlite3")
    store.save_capability(demo_policy.capabilities[-1])
    store.revoke_capability("cap-echo", isoformat(NOW))
    boundary = EnforcementBoundary(engine, store, {"echo": LocalToolProvider(tmp_path)})
    result = boundary.execute(request(nonce="nonce-store-revoke"))
    assert not result.executed
    assert result.authorization.reason_code == "capability_revoked"


def test_audit_verification_fails_closed_on_malformed_payload(tmp_path) -> None:
    path = tmp_path / "malformed-audit.sqlite3"
    store = AuditStore(path)
    store.append_event("test", {"value": 1})
    store.close()
    connection = sqlite3.connect(path)
    connection.execute("UPDATE audit_events SET payload_json = ? WHERE sequence = 1", ("{",))
    connection.commit()
    connection.close()
    reopened = AuditStore(path)
    result = reopened.verify_chain()
    assert not result["valid"]
    assert any("invalid_payload_json" in error for error in result["errors"])
