"""Charm event checks without touching a Juju controller."""

import json
import os
import pwd
import re
import tomllib
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import yaml
from ops import ActiveStatus, BlockedStatus, MaintenanceStatus
from ops.testing import Context, Secret, State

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


def test_feedback_secret_lifecycle(tmp_path, monkeypatch, caplog) -> None:
    """Rotate the key independently of TOML and remove it when forwarding stops."""
    key = tmp_path / "secrets/linear.api-key"
    config = tmp_path / "etc/config.toml"
    monkeypatch.setattr(workload, "DATA", tmp_path)
    monkeypatch.setattr(workload, "CONFIG", config)
    monkeypatch.setattr(workload, "LINEAR_KEY", key)
    monkeypatch.setattr(workload, "JUJU_ROOT", tmp_path / "juju")
    monkeypatch.setattr(workload.pwd, "getpwnam", lambda _: pwd.getpwuid(os.getuid()))
    for name in (
        "prepare_host",
        "set_private_host",
        "install_pypi",
        "login",
        "broker_cli",
        "ensure_operator_key",
        "install_unit",
        "set_audit_access",
        "retire_legacy_client",
    ):
        monkeypatch.setattr(workload, name, Mock())
    monkeypatch.setattr(workload, "healthy", lambda port: True)
    run = Mock()
    monkeypatch.setattr(workload, "run", run)
    auth = Secret(
        tracked_content={
            "username": "access-broker",
            "password": "example",
            "controllers-yaml": "controllers: {example-controller: {}}",
        }
    )
    linear = Secret(tracked_content={"api-key": "first-value"})
    options = {
        "controller-name": "example-controller",
        "controller-auth-secret": auth.id,
        "workload-version": "0.1.2",
        "operator-subject": "operator",
        "policy": Path("policy.toml").read_text(),
        "linear-feedback-enabled": True,
        "linear-feedback-api-key-secret": linear.id,
        "linear-feedback-team-id": "example-team",
    }
    ctx = context()
    state = ctx.run(ctx.on.config_changed(), State(config=options, secrets=[auth, linear]))
    assert isinstance(state.unit_status, ActiveStatus)
    original = config.read_text()
    assert tomllib.loads(original)["linear_feedback"]["api_key_file"] == str(key)
    assert "first-value" not in original and linear.id not in original
    assert key.read_text() == "first-value\n"
    assert key.stat().st_mode & 0o777 == 0o600

    key.chmod(0o644)
    state = ctx.run(ctx.on.config_changed(), state)
    assert key.stat().st_mode & 0o777 == 0o600

    run.reset_mock()
    rotated = Secret(
        id=linear.id,
        tracked_content=linear.tracked_content,
        latest_content={"api-key": "next-value\n"},
    )
    state = ctx.run(ctx.on.secret_changed(rotated), replace(state, secrets=[auth, rotated]))
    assert key.read_text() == "next-value\n"
    assert config.read_text() == original
    assert "systemctl" not in str(run.call_args_list)
    assert "next-value" not in caplog.text

    run.side_effect = RuntimeError("Broker rejected candidate")
    rerouted = replace(
        state,
        config={**options, "linear-feedback-api-url": "https://linear.example.org/graphql"},
        secrets=[auth, linear],
    )
    rejected = ctx.run(ctx.on.config_changed(), rerouted)
    assert isinstance(rejected.unit_status, BlockedStatus)
    assert key.read_text() == "next-value\n"
    assert config.read_text() == original
    run.side_effect = None

    workload.broker_cli.side_effect = RuntimeError("Database unavailable")
    failed = ctx.run(ctx.on.config_changed(), rerouted)
    assert isinstance(failed.unit_status, BlockedStatus)
    assert not key.exists()

    def check_restart(argv, **kwargs):
        if argv[0] == "systemctl":
            assert not key.exists()

    workload.broker_cli.side_effect = None
    run.side_effect = check_restart
    state = ctx.run(ctx.on.config_changed(), failed)
    run.assert_called_with(["systemctl", "restart", workload.SERVICE])
    assert key.read_text() == "first-value\n"
    run.side_effect = None

    local = options.copy()
    del local["linear-feedback-api-key-secret"]
    state = ctx.run(ctx.on.config_changed(), replace(state, config=local))
    assert tomllib.loads(config.read_text())["linear_feedback"] == {
        "enabled": True,
        "max_per_hour": 20,
    }
    assert not key.exists()

    state = ctx.run(ctx.on.config_changed(), replace(state, config=options))
    assert key.exists()
    disabled = {**options, "linear-feedback-enabled": False}
    workload.broker_cli.side_effect = RuntimeError("Database unavailable")
    failed = ctx.run(ctx.on.config_changed(), replace(state, config=disabled, secrets=[auth]))
    assert isinstance(failed.unit_status, BlockedStatus)
    workload.broker_cli.side_effect = None
    run.reset_mock()
    state = ctx.run(ctx.on.update_status(), failed)
    run.assert_called_with(["systemctl", "restart", workload.SERVICE])
    assert isinstance(state.unit_status, ActiveStatus)
    assert "linear_feedback" not in tomllib.loads(config.read_text())
    assert not key.exists()

    run.reset_mock()
    ctx.run(ctx.on.update_status(), state)
    run.assert_not_called()


def test_release_publishes_every_platform() -> None:
    """A platform without an upload step is built but never published, and nothing else fails."""
    platforms = set(yaml.safe_load(Path("charmcraft.yaml").read_text())["platforms"])
    workflow = Path(".github/workflows/release.yml").read_text()
    uploaded = re.findall(r"charmcraft upload \S+_(ubuntu@[\d.]+)-amd64\.charm", workflow)
    assert {f"{base}:amd64" for base in uploaded} == platforms
