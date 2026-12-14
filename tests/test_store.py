from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor

from controlplane.store import AuditStore

from .conftest import request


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
