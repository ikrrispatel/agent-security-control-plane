from __future__ import annotations

import random

from controlplane.models import Decision

from .conftest import request


def test_default_deny_property_for_unlisted_resources(engine) -> None:
    randomizer = random.Random(20261214)
    for index in range(200):
        resource = f"workspace:{randomizer.choice(['secret', 'tmp', 'foreign'])}/{index}"
        decision = engine.authorize(
            request(tool="read_file", action="read", resource=resource, nonce=f"prop-{index:04d}")
        )
        if resource.startswith("workspace:secret/") or resource.startswith("workspace:tmp/"):
            assert decision.decision == Decision.DENY


def test_request_identity_cannot_change_capability_owner(engine) -> None:
    decision = engine.authorize(request(agent_id="attacker", nonce="prop-attacker"))
    assert decision.decision == Decision.DENY
    assert decision.reason_code == "default_deny"
