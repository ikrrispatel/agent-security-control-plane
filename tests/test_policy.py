from __future__ import annotations

from datetime import timedelta

from controlplane.models import Decision, ToolRequest
from controlplane.policy import Capability, Policy, PolicyEngine, PolicyRule

from .conftest import NOW, request


def test_default_deny_and_capability_scoped_allow(engine) -> None:
    assert engine.authorize(request(resource="tool:unknown")).decision == Decision.DENY
    allowed = engine.authorize(request())
    assert allowed.decision == Decision.ALLOW
    assert allowed.reason_code == "authorized"
    assert allowed.capability_id == "cap-echo"


def test_specific_deny_beats_broad_allow(engine) -> None:
    decision = engine.authorize(
        request(
            tool="read_file", action="read", resource="workspace:secret/prod", nonce="nonce-0002"
        )
    )
    assert decision.decision == Decision.DENY
    assert decision.reason_code == "explicit_deny"


def test_approval_is_not_allow(engine) -> None:
    decision = engine.authorize(
        request(tool="untrusted_echo", resource="tool:untrusted_echo", nonce="nonce-0003")
    )
    assert decision.decision == Decision.APPROVAL_REQUIRED
    assert decision.requires_approval


def test_expiry_and_revocation_are_checked_at_decision_time(demo_policy) -> None:
    expired = Capability(
        "cap-expired",
        "researcher",
        "echo",
        "invoke",
        "tool:echo",
        NOW - timedelta(hours=2),
        NOW - timedelta(seconds=1),
    )
    policy = Policy(
        "expiry-v1",
        rules=(
            PolicyRule(
                "allow",
                Decision.ALLOW,
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                capability_id="cap-expired",
            ),
        ),
        capabilities=(expired,),
    )
    engine = PolicyEngine(policy, now=lambda: NOW)
    assert engine.authorize(request()).reason_code == "capability_expired"
    engine = PolicyEngine(demo_policy, now=lambda: NOW)
    engine.revoke("cap-echo")
    assert engine.authorize(request()).reason_code == "capability_revoked"


def test_capability_use_limit_is_atomic(engine) -> None:
    assert engine.consume_capability("cap-echo", request(nonce="nonce-0004"))
    assert engine.consume_capability("cap-echo", request(nonce="nonce-0005"))
    assert not engine.consume_capability("cap-echo", request(nonce="nonce-0006"))


def test_rule_expiry_uses_trusted_engine_time_not_request_timestamp() -> None:
    policy = Policy(
        "rule-expiry-v1",
        rules=(
            PolicyRule(
                "expired-rule",
                Decision.ALLOW,
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                capability_id="cap",
                expires_at=NOW - timedelta(minutes=1),
            ),
        ),
        capabilities=(
            Capability(
                "cap",
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                NOW - timedelta(hours=1),
                NOW + timedelta(hours=1),
            ),
        ),
    )
    decision = PolicyEngine(policy, now=lambda: NOW).authorize(
        request(timestamp=NOW - timedelta(days=1))
    )
    assert decision.reason_code == "default_deny"


def test_capability_approval_and_future_issue_are_enforced() -> None:
    approval = Capability(
        "cap-approval",
        "researcher",
        "echo",
        "invoke",
        "tool:echo",
        NOW - timedelta(hours=1),
        NOW + timedelta(hours=1),
        requires_approval=True,
    )
    future = Capability(
        "cap-future",
        "researcher",
        "echo",
        "invoke",
        "tool:echo",
        NOW + timedelta(hours=1),
        NOW + timedelta(hours=2),
    )
    policy = Policy(
        "capability-state-v1",
        rules=(
            PolicyRule(
                "allow-approval",
                Decision.ALLOW,
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                capability_id="cap-approval",
            ),
        ),
        capabilities=(approval, future),
    )
    engine = PolicyEngine(policy, now=lambda: NOW)
    assert engine.authorize(request()).reason_code == "human_approval_required"
    future_policy = Policy(
        "future-v1",
        rules=(
            PolicyRule(
                "allow-future",
                Decision.ALLOW,
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                capability_id="cap-future",
            ),
        ),
        capabilities=(future,),
    )
    assert PolicyEngine(future_policy, now=lambda: NOW).authorize(request()).reason_code == (
        "capability_not_yet_valid"
    )


def test_malformed_request_rejected() -> None:
    try:
        ToolRequest.from_dict({"agent_id": "a"})
    except ValueError as exc:
        assert "missing request fields" in str(exc)
    else:
        raise AssertionError("invalid request was accepted")
