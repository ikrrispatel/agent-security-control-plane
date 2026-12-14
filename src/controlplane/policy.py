"""Versioned default-deny authorization semantics."""

from __future__ import annotations

import fnmatch
import json
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import AuthorizationDecision, Decision, ToolRequest, isoformat, parse_time, utc_now


def _matches(pattern: str, value: str) -> bool:
    return fnmatch.fnmatchcase(value, pattern)


def _specificity(pattern: str) -> int:
    return len(pattern.replace("*", "").replace("?", ""))


@dataclass(frozen=True, slots=True)
class PolicyRule:
    rule_id: str
    effect: Decision
    agent: str = "*"
    tool: str = "*"
    action: str = "*"
    resource: str = "*"
    priority: int = 0
    requires_approval: bool = False
    capability_id: str | None = None
    expires_at: datetime | None = None
    reason: str = ""

    def matches(self, request: ToolRequest, now: datetime | None = None) -> bool:
        current = now or utc_now()
        if self.expires_at is not None and current >= self.expires_at:
            return False
        return all(
            (
                _matches(self.agent, request.agent_id),
                _matches(self.tool, request.tool),
                _matches(self.action, request.action),
                _matches(self.resource, request.resource),
            )
        )

    def specificity(self) -> int:
        return sum(
            _specificity(value) for value in (self.agent, self.tool, self.action, self.resource)
        )

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> PolicyRule:
        if not isinstance(payload, dict):
            raise ValueError("policy rule must be an object")
        rule_id = str(payload.get("id", ""))
        if not rule_id:
            raise ValueError("policy rule id is required")
        try:
            effect = Decision(str(payload.get("effect", "deny")))
        except ValueError as exc:
            raise ValueError(f"invalid effect for policy rule {rule_id}") from exc
        return cls(
            rule_id=rule_id,
            effect=effect,
            agent=str(payload.get("agent", "*")),
            tool=str(payload.get("tool", "*")),
            action=str(payload.get("action", "*")),
            resource=str(payload.get("resource", "*")),
            priority=int(payload.get("priority", 0)),
            requires_approval=bool(payload.get("requires_approval", False)),
            capability_id=str(payload["capability_id"]) if payload.get("capability_id") else None,
            expires_at=parse_time(payload.get("expires_at")),
            reason=str(payload.get("reason", "")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "effect": self.effect.value,
            "agent": self.agent,
            "tool": self.tool,
            "action": self.action,
            "resource": self.resource,
            "priority": self.priority,
            "requires_approval": self.requires_approval,
            "capability_id": self.capability_id,
            "expires_at": isoformat(self.expires_at) if self.expires_at else None,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class Capability:
    capability_id: str
    agent_id: str
    tool: str
    action: str
    resource: str
    issued_at: datetime
    expires_at: datetime | None = None
    max_uses: int | None = None
    uses: int = 0
    revoked_at: datetime | None = None
    requires_approval: bool = False

    def __post_init__(self) -> None:
        if self.max_uses is not None and self.max_uses < 1:
            raise ValueError("max_uses must be positive when specified")
        if self.uses < 0:
            raise ValueError("uses cannot be negative")
        if self.max_uses is not None and self.uses > self.max_uses:
            raise ValueError("uses cannot exceed max_uses")
        if self.expires_at is not None and self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")

    def matches(self, request: ToolRequest, now: datetime | None = None) -> tuple[bool, str]:
        current = now or utc_now()
        if self.revoked_at is not None:
            return False, "capability_revoked"
        if current < self.issued_at:
            return False, "capability_not_yet_valid"
        if self.expires_at is not None and current >= self.expires_at:
            return False, "capability_expired"
        if self.max_uses is not None and self.uses >= self.max_uses:
            return False, "capability_exhausted"
        if self.agent_id != request.agent_id:
            return False, "capability_agent_mismatch"
        if not all(
            (
                _matches(self.tool, request.tool),
                _matches(self.action, request.action),
                _matches(self.resource, request.resource),
            )
        ):
            return False, "capability_scope_mismatch"
        return True, "capability_valid"

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Capability:
        capability_id = str(payload.get("id", payload.get("capability_id", "")))
        if not capability_id:
            raise ValueError("capability id is required")
        return cls(
            capability_id=capability_id,
            agent_id=str(payload["agent_id"]),
            tool=str(payload["tool"]),
            action=str(payload.get("action", "*")),
            resource=str(payload.get("resource", "*")),
            issued_at=parse_time(payload.get("issued_at")) or utc_now(),
            expires_at=parse_time(payload.get("expires_at")),
            max_uses=int(payload["max_uses"]) if payload.get("max_uses") is not None else None,
            uses=int(payload.get("uses", 0)),
            revoked_at=parse_time(payload.get("revoked_at")),
            requires_approval=bool(payload.get("requires_approval", False)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.capability_id,
            "agent_id": self.agent_id,
            "tool": self.tool,
            "action": self.action,
            "resource": self.resource,
            "issued_at": isoformat(self.issued_at),
            "expires_at": isoformat(self.expires_at) if self.expires_at else None,
            "max_uses": self.max_uses,
            "uses": self.uses,
            "revoked_at": isoformat(self.revoked_at) if self.revoked_at else None,
            "requires_approval": self.requires_approval,
        }


@dataclass(frozen=True, slots=True)
class Policy:
    version: str
    default: Decision = Decision.DENY
    rules: tuple[PolicyRule, ...] = ()
    capabilities: tuple[Capability, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Policy:
        if not isinstance(payload, dict):
            raise ValueError("policy must be an object")
        version = str(payload.get("version", ""))
        if not version:
            raise ValueError("policy version is required")
        default = Decision(str(payload.get("default", "deny")))
        if default != Decision.DENY:
            raise ValueError("control-plane policies must use default=deny")
        rules = tuple(PolicyRule.from_dict(item) for item in payload.get("rules", []))
        capabilities = tuple(Capability.from_dict(item) for item in payload.get("capabilities", []))
        return cls(version, default, rules, capabilities, dict(payload.get("metadata", {})))

    @classmethod
    def from_file(cls, path: str | Path) -> Policy:
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "default": self.default.value,
            "rules": [rule.to_dict() for rule in self.rules],
            "capabilities": [capability.to_dict() for capability in self.capabilities],
            "metadata": self.metadata,
        }


class PolicyEngine:
    """Thread-safe deterministic PDP. It never trusts request fields as policy."""

    def __init__(self, policy: Policy, now: callable | None = None) -> None:
        self.policy = policy
        self._now = now or utc_now
        self._capabilities = {item.capability_id: item for item in policy.capabilities}
        self._lock = threading.RLock()

    def _matching_rules(self, request: ToolRequest) -> list[PolicyRule]:
        current = self._now()
        matches = [rule for rule in self.policy.rules if rule.matches(request, current)]
        effect_rank = {Decision.DENY: 3, Decision.APPROVAL_REQUIRED: 2, Decision.ALLOW: 1}
        return sorted(
            matches,
            key=lambda rule: (
                -rule.priority,
                -rule.specificity(),
                -effect_rank[rule.effect],
                rule.rule_id,
            ),
        )

    def authorize(self, request: ToolRequest) -> AuthorizationDecision:
        with self._lock:
            matches = self._matching_rules(request)
            if not matches:
                return AuthorizationDecision(
                    Decision.DENY,
                    "default_deny",
                    "No policy rule matches this agent, tool, action, and resource.",
                    self.policy.version,
                )
            rule = matches[0]
            if rule.effect == Decision.DENY:
                return AuthorizationDecision(
                    Decision.DENY,
                    "explicit_deny",
                    rule.reason or f"Rule {rule.rule_id} explicitly denies this request.",
                    self.policy.version,
                    rule.rule_id,
                )
            if rule.effect == Decision.APPROVAL_REQUIRED or rule.requires_approval:
                return AuthorizationDecision(
                    Decision.APPROVAL_REQUIRED,
                    "human_approval_required",
                    rule.reason or f"Rule {rule.rule_id} requires human approval before execution.",
                    self.policy.version,
                    rule.rule_id,
                    rule.capability_id,
                    True,
                )
            capability_id = rule.capability_id or request.capability_id
            if capability_id is None:
                return AuthorizationDecision(
                    Decision.DENY,
                    "capability_required",
                    f"Rule {rule.rule_id} allows the operation only with a matching capability.",
                    self.policy.version,
                    rule.rule_id,
                )
            capability = self._capabilities.get(capability_id)
            if capability is None:
                return AuthorizationDecision(
                    Decision.DENY,
                    "capability_unknown",
                    f"Capability {capability_id} is not registered in the active policy.",
                    self.policy.version,
                    rule.rule_id,
                    capability_id,
                )
            valid, reason = capability.matches(request, self._now())
            if not valid:
                return AuthorizationDecision(
                    Decision.DENY,
                    reason,
                    f"Capability {capability_id} does not authorize this request ({reason}).",
                    self.policy.version,
                    rule.rule_id,
                    capability_id,
                )
            if capability.requires_approval:
                return AuthorizationDecision(
                    Decision.APPROVAL_REQUIRED,
                    "human_approval_required",
                    f"Capability {capability_id} requires human approval before execution.",
                    self.policy.version,
                    rule.rule_id,
                    capability_id,
                    True,
                )
            return AuthorizationDecision(
                Decision.ALLOW,
                "authorized",
                rule.reason or f"Rule {rule.rule_id} and capability {capability_id} match.",
                self.policy.version,
                rule.rule_id,
                capability_id,
            )

    def consume_capability(self, capability_id: str, request: ToolRequest) -> bool:
        with self._lock:
            capability = self._capabilities.get(capability_id)
            if capability is None:
                return False
            if capability.requires_approval:
                return False
            valid, _ = capability.matches(request, self._now())
            if not valid:
                return False
            self._capabilities[capability_id] = Capability(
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
            return True

    def revoke(self, capability_id: str, when: datetime | None = None) -> None:
        with self._lock:
            capability = self._capabilities.get(capability_id)
            if capability is None:
                raise KeyError(capability_id)
            self._capabilities[capability_id] = Capability(
                capability_id=capability.capability_id,
                agent_id=capability.agent_id,
                tool=capability.tool,
                action=capability.action,
                resource=capability.resource,
                issued_at=capability.issued_at,
                expires_at=capability.expires_at,
                max_uses=capability.max_uses,
                uses=capability.uses,
                revoked_at=when or self._now(),
                requires_approval=capability.requires_approval,
            )

    def capabilities(self) -> tuple[Capability, ...]:
        with self._lock:
            return tuple(self._capabilities.values())

    def capability(self, capability_id: str) -> Capability | None:
        with self._lock:
            return self._capabilities.get(capability_id)

    def set_capability(self, capability: Capability) -> None:
        with self._lock:
            self._capabilities[capability.capability_id] = capability

    def now(self) -> datetime:
        return self._now()
