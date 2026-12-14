"""SQLite state and tamper-evident audit persistence."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import AuthorizationDecision, ToolRequest, canonical_json, isoformat, utc_now
from .policy import Capability, Policy

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    metadata_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    version TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS capabilities (
    capability_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS used_nonces (
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    request_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);
CREATE TABLE IF NOT EXISTS audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class AuditStore:
    """Single-node durable store with serialized local transactions."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=FULL")
        self._connection.execute("PRAGMA busy_timeout=5000")
        self._connection.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def register_agent(self, agent_id: str, metadata: dict[str, Any] | None = None) -> None:
        if not agent_id or len(agent_id) > 256:
            raise ValueError("agent_id must be non-empty and <= 256 characters")
        payload = metadata or {}
        now = isoformat(utc_now())
        with self._transaction():
            self._connection.execute(
                "INSERT OR IGNORE INTO agents(agent_id, metadata_json, created_at) "
                "VALUES (?, ?, ?)",
                (agent_id, canonical_json(payload), now),
            )
            self._append_event_in_transaction(
                "agent_registered", {"agent_id": agent_id, "metadata": payload}
            )

    def list_agents(self) -> list[dict[str, Any]]:
        rows = self._connection.execute("SELECT * FROM agents ORDER BY agent_id").fetchall()
        return [
            {
                "agent_id": row["agent_id"],
                "metadata": json.loads(row["metadata_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def save_policy(self, policy: Policy, active: bool = True) -> None:
        now = isoformat(utc_now())
        with self._transaction():
            if active:
                self._connection.execute("UPDATE policies SET active = 0")
            self._connection.execute(
                "INSERT OR REPLACE INTO policies(version, payload_json, active, created_at) "
                "VALUES (?, ?, ?, ?)",
                (policy.version, canonical_json(policy.to_dict()), int(active), now),
            )
            for capability in policy.capabilities:
                self._connection.execute(
                    "INSERT OR REPLACE INTO capabilities(capability_id, payload_json, revoked_at) "
                    "VALUES (?, ?, ?)",
                    (
                        capability.capability_id,
                        canonical_json(capability.to_dict()),
                        isoformat(capability.revoked_at) if capability.revoked_at else None,
                    ),
                )
            self._append_event_in_transaction(
                "policy_saved", {"version": policy.version, "active": active}
            )

    def load_active_policy(self) -> Policy | None:
        row = self._connection.execute(
            "SELECT payload_json FROM policies WHERE active = 1 ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        return Policy.from_dict(json.loads(row["payload_json"])) if row else None

    def list_policies(self) -> list[dict[str, Any]]:
        rows = self._connection.execute("SELECT * FROM policies ORDER BY created_at").fetchall()
        return [
            {
                "version": row["version"],
                "active": bool(row["active"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def save_capability(self, capability: Capability, emit_event: bool = True) -> None:
        with self._transaction():
            self._connection.execute(
                "INSERT OR REPLACE INTO capabilities(capability_id, payload_json, revoked_at) "
                "VALUES (?, ?, ?)",
                (
                    capability.capability_id,
                    canonical_json(capability.to_dict()),
                    isoformat(capability.revoked_at) if capability.revoked_at else None,
                ),
            )
            if emit_event:
                self._append_event_in_transaction("capability_granted", capability.to_dict())

    def revoke_capability(self, capability_id: str, when: str) -> None:
        with self._transaction():
            row = self._connection.execute(
                "SELECT payload_json FROM capabilities WHERE capability_id = ?", (capability_id,)
            ).fetchone()
            if row is None:
                raise KeyError(capability_id)
            payload = json.loads(row["payload_json"])
            payload["revoked_at"] = when
            self._connection.execute(
                "UPDATE capabilities SET payload_json = ?, revoked_at = ? WHERE capability_id = ?",
                (canonical_json(payload), when, capability_id),
            )
            self._append_event_in_transaction(
                "capability_revoked", {"capability_id": capability_id, "revoked_at": when}
            )

    def list_capabilities(self) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            "SELECT payload_json FROM capabilities ORDER BY capability_id"
        ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def get_capability(self, capability_id: str) -> Capability | None:
        row = self._connection.execute(
            "SELECT payload_json FROM capabilities WHERE capability_id = ?", (capability_id,)
        ).fetchone()
        return Capability.from_dict(json.loads(row["payload_json"])) if row else None

    def consume_capability(
        self,
        capability_id: str,
        request: ToolRequest,
        now,
        fallback: Capability | None = None,
        before_commit: Callable[[], None] | None = None,
    ) -> tuple[bool, str, Capability | None]:
        """Atomically validate, increment, and audit a capability use."""
        with self._transaction():
            row = self._connection.execute(
                "SELECT payload_json FROM capabilities WHERE capability_id = ?", (capability_id,)
            ).fetchone()
            capability = (
                Capability.from_dict(json.loads(row["payload_json"]))
                if row
                else fallback
            )
            if capability is None:
                return False, "capability_unknown", None
            valid, reason = capability.matches(request, now)
            if not valid:
                return False, reason, capability
            if capability.requires_approval:
                return False, "capability_requires_approval", capability
            updated = Capability(
                capability_id=capability.capability_id,
                agent_id=capability.agent_id,
                tool=capability.tool,
                action=capability.action,
                resource=capability.resource,
                issued_at=capability.issued_at,
                expires_at=capability.expires_at,
                max_uses=capability.max_uses,
                uses=capability.uses + 1,
                revoked_at=capability.revoked_at,
                requires_approval=capability.requires_approval,
            )
            self._connection.execute(
                "INSERT OR REPLACE INTO capabilities(capability_id, payload_json, revoked_at) "
                "VALUES (?, ?, ?)",
                (
                    updated.capability_id,
                    canonical_json(updated.to_dict()),
                    isoformat(updated.revoked_at) if updated.revoked_at else None,
                ),
            )
            self._append_event_in_transaction(
                "capability_consumed",
                {
                    "capability_id": updated.capability_id,
                    "request_id": request.request_id,
                    "uses": updated.uses,
                    "max_uses": updated.max_uses,
                },
            )
            if before_commit is not None:
                before_commit()
            return True, "capability_consumed", updated

    def consume_nonce(self, request: ToolRequest) -> bool:
        try:
            with self._transaction():
                self._connection.execute(
                    "INSERT INTO used_nonces(agent_id, nonce, request_id, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (request.agent_id, request.nonce, request.request_id, isoformat(utc_now())),
                )
                self._append_event_in_transaction(
                    "nonce_consumed",
                    {
                        "agent_id": request.agent_id,
                        "nonce": request.nonce,
                        "request_id": request.request_id,
                    },
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def append_event(self, event_type: str, payload: dict[str, Any]) -> int:
        with self._transaction():
            return self._append_event_in_transaction(event_type, payload)

    def _append_event_in_transaction(self, event_type: str, payload: dict[str, Any]) -> int:
        row = self._connection.execute(
            "SELECT sequence, event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        sequence = int(row["sequence"]) + 1 if row else 1
        previous_hash = str(row["event_hash"]) if row else "0" * 64
        created_at = isoformat(utc_now())
        body = {
            "sequence": sequence,
            "event_type": event_type,
            "payload": payload,
            "previous_hash": previous_hash,
            "created_at": created_at,
        }
        event_hash = hashlib.sha256(canonical_json(body).encode()).hexdigest()
        self._connection.execute(
            "INSERT INTO audit_events(sequence, event_type, payload_json, previous_hash, "
            "event_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (sequence, event_type, canonical_json(payload), previous_hash, event_hash, created_at),
        )
        return sequence

    def record_decision(
        self, request: ToolRequest, decision: AuthorizationDecision, executed: bool
    ) -> int:
        return self.append_event(
            "authorization_decision",
            {
                "request": request.to_dict(),
                "decision": decision.to_dict(),
                "executed": executed,
            },
        )

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit < 1 or limit > 10_000:
            raise ValueError("limit must be between 1 and 10000")
        rows = self._connection.execute(
            "SELECT * FROM audit_events ORDER BY sequence DESC LIMIT ?", (limit,)
        ).fetchall()
        return [
            {
                "sequence": row["sequence"],
                "event_type": row["event_type"],
                "payload": json.loads(row["payload_json"]),
                "previous_hash": row["previous_hash"],
                "event_hash": row["event_hash"],
                "created_at": row["created_at"],
            }
            for row in reversed(rows)
        ]

    def verify_chain(self) -> dict[str, Any]:
        rows = self._connection.execute("SELECT * FROM audit_events ORDER BY sequence").fetchall()
        expected_sequence = 1
        previous_hash = "0" * 64
        errors: list[str] = []
        for row in rows:
            try:
                sequence = int(row["sequence"])
            except (TypeError, ValueError):
                errors.append(f"invalid_sequence:{row['sequence']!r}")
                continue
            if sequence != expected_sequence:
                errors.append(f"sequence_gap:expected={expected_sequence}:actual={sequence}")
                expected_sequence = sequence
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                errors.append(f"invalid_payload_json:sequence={sequence}")
                payload = None
            if not isinstance(payload, dict):
                errors.append(f"invalid_payload_object:sequence={sequence}")
            body = {
                "sequence": sequence,
                "event_type": row["event_type"],
                "payload": payload,
                "previous_hash": row["previous_hash"],
                "created_at": row["created_at"],
            }
            computed = hashlib.sha256(canonical_json(body).encode()).hexdigest()
            if row["previous_hash"] != previous_hash:
                errors.append(f"previous_hash_mismatch:sequence={sequence}")
            if row["event_hash"] != computed:
                errors.append(f"event_hash_mismatch:sequence={sequence}")
            previous_hash = row["event_hash"]
            expected_sequence += 1
        return {"valid": not errors, "event_count": len(rows), "errors": errors}

    def _transaction(self):
        class Transaction:
            def __init__(inner_self, outer: AuditStore) -> None:
                inner_self.outer = outer

            def __enter__(inner_self):
                inner_self.outer._lock.acquire()
                inner_self.outer._connection.execute("BEGIN IMMEDIATE")
                return inner_self.outer._connection

            def __exit__(inner_self, exc_type, exc, traceback):
                try:
                    inner_self.outer._connection.execute("ROLLBACK" if exc else "COMMIT")
                finally:
                    inner_self.outer._lock.release()
                return False

        return Transaction(self)
