"""Small immutable contracts shared by scanner, policy, and enforcement code."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

MAX_REQUEST_BYTES = 64 * 1024
NONCE_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


def utc_now() -> datetime:
    return datetime.now(UTC)


def isoformat(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_time(value: str | datetime | None) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO-8601 string")
    normalized = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    APPROVAL_REQUIRED = "approval_required"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class NodeKind(StrEnum):
    AGENT = "agent"
    TOOL = "tool"
    RESOURCE = "resource"
    CAPABILITY = "capability"
    TRUST_BOUNDARY = "trust_boundary"


@dataclass(frozen=True, slots=True)
class Location:
    path: str
    line: int
    column: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    description: str
    path: str
    evidence: str
    remediation: str
    confidence: float
    location: Location | None = None
    category: str = "configuration"

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be in [0, 1]")

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["severity"] = self.severity.value
        return payload


@dataclass(frozen=True, slots=True)
class ToolRequest:
    request_id: str
    agent_id: str
    tool: str
    action: str
    resource: str
    arguments: dict[str, Any] = field(default_factory=dict)
    capability_id: str | None = None
    nonce: str = ""
    timestamp: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        for name in ("request_id", "agent_id", "tool", "action", "resource"):
            value = getattr(self, name)
            if not value or len(value) > 256:
                raise ValueError(f"{name} must be non-empty and <= 256 characters")
        if not NONCE_PATTERN.fullmatch(self.nonce):
            raise ValueError("nonce must be 8-128 characters from [A-Za-z0-9._:-]")
        if not isinstance(self.arguments, dict):
            raise ValueError("arguments must be an object")
        if len(canonical_json(self.arguments).encode()) > MAX_REQUEST_BYTES:
            raise ValueError("arguments exceed the 64 KiB request limit")

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ToolRequest:
        if not isinstance(payload, dict):
            raise ValueError("request must be a JSON object")
        required = {"request_id", "agent_id", "tool", "action", "resource", "nonce"}
        missing = sorted(required - payload.keys())
        if missing:
            raise ValueError(f"missing request fields: {', '.join(missing)}")
        return cls(
            request_id=str(payload["request_id"]),
            agent_id=str(payload["agent_id"]),
            tool=str(payload["tool"]),
            action=str(payload["action"]),
            resource=str(payload["resource"]),
            arguments=payload.get("arguments", {}),
            capability_id=payload.get("capability_id"),
            nonce=str(payload["nonce"]),
            timestamp=parse_time(payload.get("timestamp")) or utc_now(),
        )

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["timestamp"] = isoformat(self.timestamp)
        return payload


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    decision: Decision
    reason_code: str
    explanation: str
    policy_version: str
    matched_rule: str | None = None
    capability_id: str | None = None
    requires_approval: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["decision"] = self.decision.value
        return payload


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    request: ToolRequest
    authorization: AuthorizationDecision
    executed: bool
    output: Any = None
    error: str | None = None
    elapsed_ms: float = 0.0
    audit_sequence: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request": self.request.to_dict(),
            "authorization": self.authorization.to_dict(),
            "executed": self.executed,
            "output": self.output,
            "error": self.error,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "audit_sequence": self.audit_sequence,
        }
