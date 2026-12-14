from __future__ import annotations

from datetime import UTC, datetime

import pytest

from controlplane.models import Decision, ToolRequest
from controlplane.policy import Capability, Policy, PolicyEngine, PolicyRule

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def request(
    *,
    tool: str = "echo",
    action: str = "invoke",
    resource: str = "tool:echo",
    nonce: str = "nonce-0001",
    agent_id: str = "researcher",
    capability_id: str | None = None,
    timestamp: datetime = NOW,
) -> ToolRequest:
    return ToolRequest(
        request_id=f"request-{nonce}",
        agent_id=agent_id,
        tool=tool,
        action=action,
        resource=resource,
        arguments={"message": "hello"},
        capability_id=capability_id,
        nonce=nonce,
        timestamp=timestamp,
    )


@pytest.fixture
def demo_policy() -> Policy:
    return Policy(
        version="test-v1",
        rules=(
            PolicyRule(
                "deny-secret",
                Decision.DENY,
                "researcher",
                "read_file",
                "read",
                "workspace:secret/*",
                100,
            ),
            PolicyRule(
                "allow-docs",
                Decision.ALLOW,
                "researcher",
                "read_file",
                "read",
                "workspace:*",
                10,
                capability_id="cap-docs",
            ),
            PolicyRule(
                "allow-echo",
                Decision.ALLOW,
                "researcher",
                "echo",
                "invoke",
                "tool:echo",
                10,
                capability_id="cap-echo",
            ),
            PolicyRule(
                "review-untrusted",
                Decision.APPROVAL_REQUIRED,
                "researcher",
                "untrusted_echo",
                "invoke",
                "tool:untrusted_echo",
                20,
            ),
        ),
        capabilities=(
            Capability("cap-docs", "researcher", "read_file", "read", "workspace:docs/*", NOW),
            Capability("cap-echo", "researcher", "echo", "invoke", "tool:echo", NOW, max_uses=2),
        ),
    )


@pytest.fixture
def engine(demo_policy: Policy) -> PolicyEngine:
    return PolicyEngine(demo_policy, now=lambda: NOW)
