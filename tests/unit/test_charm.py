"""Charm event checks without touching a Juju controller."""

import json
from pathlib import Path

import yaml
from ops import ActiveStatus, MaintenanceStatus
from ops.testing import Context, State

import workload
from charm import AccessBrokerCharm


def context() -> Context:
    """Load action and config schemas from the packed source definitions."""
    definitions = yaml.safe_load(Path("charmcraft.yaml").read_text())
    return Context(
        AccessBrokerCharm,
        meta={
            "name": "dwellir-juju-access-broker",
            "provides": definitions["provides"],
        },
        actions=definitions["actions"],
        config=definitions["config"],
    )


def test_refresh_requires_explicit_apply() -> None:
    ctx = context()
    state = ctx.run(ctx.on.upgrade_charm(), State())
    assert isinstance(state.unit_status, MaintenanceStatus)
    assert "apply-workload" in state.unit_status.message


def test_update_status_checks_latest_only_when_unpinned(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(AccessBrokerCharm, "_reconcile", lambda self: calls.append("check"))
    monkeypatch.setattr(workload, "healthy", lambda port: True)
    ctx = context()
    ctx.run(ctx.on.update_status(), State(unit_status=ActiveStatus()))
    assert calls == ["check"]

    calls.clear()
    ctx = context()
    ctx.run(
        ctx.on.update_status(),
        State(config={"workload-version": "0.1.2"}, unit_status=ActiveStatus()),
    )
    assert calls == []


def test_request_action_uses_broker_policy_without_exposing_key(monkeypatch) -> None:
    seen = {}

    def fake_call(name, arguments, port):
        seen.update(name=name, arguments=arguments, port=port)
        return {"lease_id": "lease-1", "state": "active"}

    monkeypatch.setattr(workload, "call_tool", fake_call)
    ctx = context()
    ctx.run(
        ctx.on.action(
            "request-access",
            params={
                "controller": "example-controller",
                "recipient-user": "second-user",
                "model": "operator/example-model",
                "role": "read",
                "ttl": "2m",
                "reason": "Unit test",
            },
        ),
        State(unit_status=ActiveStatus()),
    )
    assert seen["name"] == "request_access"
    assert seen["arguments"]["recipient_user"] == "second-user"
    assert seen["arguments"]["ttl"] == "2m"
    assert json.loads(ctx.action_results["result"])["lease_id"] == "lease-1"
    assert "token" not in ctx.action_results


def test_diagnostics_action_reports_service_even_when_broker_is_down(monkeypatch) -> None:
    monkeypatch.setattr(workload, "service_state", lambda: "inactive")
    monkeypatch.setattr(workload, "healthy", lambda port: False)
    monkeypatch.setattr(
        workload, "call_tool", lambda *args: (_ for _ in ()).throw(RuntimeError("down"))
    )
    ctx = context()
    ctx.run(ctx.on.action("diagnose"), State())
    result = json.loads(ctx.action_results["result"])
    assert result["service"] == "inactive"
    assert result["health_endpoint"] == "degraded"
    assert result["broker_error"] == "down"


def test_renew_action_uses_duration_string(monkeypatch) -> None:
    seen = {}

    def fake_call(name, arguments, port):
        seen.update(name=name, arguments=arguments)
        return {"state": "active"}

    monkeypatch.setattr(workload, "call_tool", fake_call)
    ctx = context()
    ctx.run(
        ctx.on.action("renew-access", params={"lease-id": "lease-1", "ttl": "2h"}),
        State(unit_status=ActiveStatus()),
    )
    assert seen == {
        "name": "renew_access",
        "arguments": {"lease_id": "lease-1", "ttl": "2h"},
    }
