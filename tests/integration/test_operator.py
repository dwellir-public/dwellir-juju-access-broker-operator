"""Explicit disposable-model deployment and finite grant/release check."""

import json
import os
from pathlib import Path

import jubilant
import pytest

APP = "dwellir-juju-access-broker"


def required(name: str) -> str:
    """Require an explicit nonproduction integration input."""
    value = os.getenv(name)
    if not value:
        pytest.skip(f"Set {name} for the lab integration test")
    return value


def test_built_charm_grants_then_releases() -> None:
    """Deploy a local artifact and release a short grant on a separate test model."""
    model = required("JUJU_TEST_MODEL")
    if model != required("JUJU_TEST_CONFIRM") or ":" not in model or "/" not in model:
        pytest.fail("Confirm the exact controller-qualified test model")
    controller = required("JUJU_TEST_CONTROLLER")
    recipient = required("JUJU_TEST_RECIPIENT")
    target = required("JUJU_TEST_TARGET_MODEL")
    if not model.startswith(f"{controller}:") or target == model.split(":", 1)[1]:
        pytest.fail("Use one controller and a separate target model")
    charm = Path(required("CHARM_PATH")).resolve()
    resource = Path(required("BROKER_RESOURCE")).resolve()
    secret_id = required("JUJU_SECRET_ID")
    policy = Path(required("JUJU_POLICY_FILE")).read_text()
    juju = jubilant.Juju(model=model, wait_timeout=600)
    if APP in juju.status().apps:
        pytest.fail("Test application already exists; preserve it for manual review")
    juju.deploy(
        charm,
        app=APP,
        resources={"broker-package": str(resource)},
        config={
            "controller-name": controller,
            "controller-auth-secret": secret_id,
            "policy": policy,
            "operator-subject": "operator",
        },
    )
    juju.grant_secret(secret_id, APP)
    juju.wait(lambda status: status.apps[APP].units[APP + "/0"].is_active, timeout=900)
    requested = juju.run(
        APP + "/0",
        "request-access",
        {
            "controller": controller,
            "recipient-user": recipient,
            "model": target,
            "role": "read",
            "ttl": "2m",
            "reason": "Isolated charm integration test",
        },
    )
    assert requested.status == "completed", requested.message
    lease = json.loads(requested.results["result"])
    lease_id = lease["lease_id"]
    try:
        assert lease["state"] == "active"
    finally:
        released = juju.run(APP + "/0", "release-access", {"lease-id": lease_id})
    assert released.status == "completed", released.message
    assert json.loads(released.results["result"])["state"] == "closed"
