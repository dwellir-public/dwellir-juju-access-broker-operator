"""Pure policy and secret-boundary checks."""

import json
import os
import subprocess
import tomllib
from io import BytesIO
from urllib.error import HTTPError

import pytest

import workload

POLICY = """
[blacklist]
names = ["example-controller:admin/controller"]
uuids = []

[[subjects]]
name = "operator"
allow_users = ["example-user", "second-user"]
deny_users = ["break-glass"]
controllers = ["example-controller"]
model_patterns = ["example-controller:operator/example-model"]
roles = ["read", "admin"]
max_ttl_seconds = 300
"""


def test_secret_must_contain_exact_controller() -> None:
    content = {
        "username": "access-broker",
        "password": "lab-password",
        "controllers-yaml": (
            "controllers:\n  example-controller:\n    api-endpoints: ['127.0.0.1:17070']\n"
        ),
    }
    assert workload.validate_auth(content, "example-controller")[0] == "access-broker"
    with pytest.raises(ValueError, match="exactly"):
        workload.validate_auth(content, "other")


def test_additional_controllers_need_secret_ids_and_distinct_profiles() -> None:
    assert workload.additional_secrets(
        '{"second-controller":"secret:abc123"}', "first-controller"
    ) == {"second-controller": "secret:abc123"}
    for value in (
        "[]",
        '{"first-controller":"secret:abc123"}',
        '{"second-controller":"plain-password"}',
    ):
        with pytest.raises(ValueError):
            workload.additional_secrets(value, "first-controller")
    primary = workload.controller_paths("first-controller")
    extra = workload.controller_paths("second-controller")
    assert primary[0].name == "broker-first-controller"
    assert primary[1].name == "controller-first-controller.password"
    assert extra[0] != primary[0]
    assert extra[1] != primary[1]


def test_render_config_has_isolated_clients_for_two_controllers() -> None:
    policy = POLICY.replace(
        'controllers = ["example-controller"]',
        'controllers = ["example-controller", "second-controller"]',
    )
    rendered = workload.render_config(
        "example-controller",
        "access-broker",
        policy,
        "operator",
        8765,
        "11111111-2222-4333-8444-555555555555",
        additional_controllers={"second-controller": "second-user"},
    )
    controllers = tomllib.loads(rendered)["controllers"]
    assert set(controllers) == {"example-controller", "second-controller"}
    assert (
        controllers["example-controller"]["juju_data"]
        != controllers["second-controller"]["juju_data"]
    )
    assert (
        controllers["example-controller"]["password_file"]
        != controllers["second-controller"]["password_file"]
    )


def test_log_directory_remains_readable_during_related_reconciliation(
    tmp_path, monkeypatch
) -> None:
    logdir = tmp_path / "audit"
    monkeypatch.setattr(workload, "LOGDIR", logdir)
    monkeypatch.setattr(workload.os, "chown", lambda *_: None)
    monkeypatch.setattr(
        workload.pwd, "getpwnam", lambda _: type("User", (), {"pw_uid": 1, "pw_gid": 1})()
    )
    workload.prepare_log_directory(False)
    assert os.stat(logdir).st_mode & 0o777 == 0o700
    workload.prepare_log_directory(True)
    workload.prepare_log_directory(True)
    assert os.stat(logdir).st_mode & 0o777 == 0o755


def test_render_config_preserves_subject_model_denials() -> None:
    policy = POLICY.replace(
        'model_patterns = ["example-controller:operator/example-model"]',
        'model_patterns = ["example-controller:*"]\n'
        'deny_model_patterns = ["example-controller:operator/infra-*"]',
    )
    rendered = workload.render_config(
        "example-controller",
        "access-broker",
        policy,
        "operator",
        8765,
        "11111111-2222-4333-8444-555555555555",
    )
    assert tomllib.loads(rendered)["subjects"][0]["deny_model_patterns"] == [
        "example-controller:operator/infra-*"
    ]


def test_render_blocks_server_override() -> None:
    host_uuid = "11111111-2222-4333-8444-555555555555"
    rendered = workload.render_config(
        "example-controller", "access-broker", POLICY, "operator", 8765, host_uuid
    )
    config = tomllib.loads(rendered)
    assert config["server"]["host"] == "127.0.0.1"
    assert config["subjects"][0]["allow_users"] == ["example-user", "second-user"]
    assert config["subjects"][0]["deny_users"] == ["break-glass"]
    assert host_uuid in config["blacklist"]["uuids"]
    assert config["server"]["audit_log"] == str(workload.LOGDIR / "audit.jsonl")
    assert config["server"]["juju_bin"] == str(workload.JUJU_BIN)
    with pytest.raises(ValueError, match="only blacklist"):
        workload.render_config(
            "example-controller",
            "access-broker",
            POLICY + "\n[server]\nport=1",
            "operator",
            8765,
            host_uuid,
        )


def test_host_uuid_is_added_when_policy_has_no_blacklist() -> None:
    policy = POLICY[POLICY.index("[[subjects]]") :]
    rendered = workload.render_config(
        "example-controller",
        "access-broker",
        policy,
        "operator",
        8765,
        "11111111-2222-4333-8444-555555555555",
    )
    assert tomllib.loads(rendered)["blacklist"]["uuids"] == ["11111111-2222-4333-8444-555555555555"]


def test_audit_read_setting_is_explicit_and_defaults_private() -> None:
    args = (
        "example-controller",
        "access-broker",
        POLICY,
        "operator",
        8765,
        "11111111-2222-4333-8444-555555555555",
    )
    assert tomllib.loads(workload.render_config(*args))["server"]["audit_public_read"] is False
    assert (
        tomllib.loads(workload.render_config(*args, audit_public_read=True))["server"][
            "audit_public_read"
        ]
        is True
    )


def test_private_host_mapping_is_idempotent_and_removable(tmp_path, monkeypatch) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 localhost\n")
    monkeypatch.setattr(workload, "HOSTS", hosts)
    workload.set_private_host("cos.example.test", "10.0.0.9")
    workload.set_private_host("cos.example.test", "10.0.0.9")
    assert hosts.read_text().count(workload.HOSTS_MARKER) == 1
    assert "10.0.0.9 cos.example.test" in hosts.read_text()
    workload.set_private_host("", "")
    assert hosts.read_text() == "127.0.0.1 localhost\n"


def test_remote_resource_url_must_be_https_mcp() -> None:
    args = (
        "example-controller",
        "access-broker",
        POLICY,
        "operator",
        8765,
        "11111111-2222-4333-8444-555555555555",
    )
    rendered = workload.render_config(*args, "https://broker.example.test/mcp")
    assert tomllib.loads(rendered)["server"]["resource_url"] == "https://broker.example.test/mcp"
    for url in (
        "http://broker.example.test/mcp",
        "https://user:password@broker.example.test/mcp",
        "https://broker.example.test/other",
        "https://broker.example.test/mcp?token=secret",
    ):
        with pytest.raises(ValueError, match="resource-url"):
            workload.render_config(*args, url)


def test_login_uses_broker_profile_and_direct_juju_binary(tmp_path, monkeypatch) -> None:
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(workload, "JUJU_ROOT", tmp_path)
    monkeypatch.setattr(workload.subprocess, "run", fake_run)
    workload.login("example-controller", "access-broker", "example-password")

    argv, options = calls[0]
    assert argv[:5] == ["runuser", "-u", "access-broker", "--", str(workload.JUJU_BIN)]
    assert argv[-1] == "--no-prompt"
    assert options["cwd"] == tmp_path / "broker-example-controller"
    assert options["env"]["JUJU_DATA"] == str(tmp_path / "broker-example-controller")


def test_retire_legacy_client_only_removes_unnamed_paths(tmp_path, monkeypatch) -> None:
    legacy = tmp_path / "broker"
    named = tmp_path / "broker-first-controller"
    legacy.mkdir()
    named.mkdir()
    (legacy / "accounts.yaml").write_text("old cookie")
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "controller.password").write_text("old password")
    (secrets / "controller-first-controller.password").write_text("new password")
    monkeypatch.setattr(workload, "LEGACY_PROFILE", legacy)
    monkeypatch.setattr(workload, "DATA", tmp_path)

    workload.retire_legacy_client()

    assert not legacy.exists()
    assert not (secrets / "controller.password").exists()
    assert named.is_dir()
    assert (secrets / "controller-first-controller.password").exists()


def test_systemd_uses_named_primary_client(tmp_path, monkeypatch) -> None:
    unit = tmp_path / "broker.service"
    monkeypatch.setattr(workload, "UNIT", unit)
    monkeypatch.setattr(workload, "JUJU_ROOT", tmp_path)
    monkeypatch.setattr(workload, "run", lambda *args, **kwargs: "")

    workload.install_unit("first-controller")

    assert f"Environment=JUJU_DATA={tmp_path}/broker-first-controller" in unit.read_text()


def test_pypi_install_requires_exact_version(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(workload, "DATA", tmp_path)
    for version in ("", "latest", "0.1.2;rm", "0.1.2+local", "0.1.02"):
        with pytest.raises(ValueError, match="exact PyPI version"):
            workload.install_pypi(version, 8765)
    assert workload.validate_version("0.1.3rc1") == "0.1.3rc1"


def test_latest_version_reads_pypi_metadata(monkeypatch) -> None:
    payload = {
        "info": {"name": "dwellir-juju-access-broker", "version": "0.1.3"},
        "urls": [{"packagetype": "bdist_wheel"}],
    }

    class Response:
        def __enter__(self):
            return BytesIO(json.dumps(payload).encode())

        def __exit__(self, *_):
            return None

    monkeypatch.setattr(workload, "urlopen", lambda url, timeout: Response())
    assert workload.latest_version() == "0.1.3"
    payload["urls"] = []
    with pytest.raises(workload.PyPIUnavailable, match="Could not check"):
        workload.latest_version()


def test_relocate_venv_scripts_keeps_console_script_executable(tmp_path, monkeypatch) -> None:
    staged = tmp_path / "staged"
    bin_dir = staged / "bin"
    bin_dir.mkdir(parents=True)
    script = bin_dir / "dwellir-juju-access-broker"
    script.write_text(f"#!{staged}/bin/python\nprint('ok')\n")
    script.chmod(0o755)
    monkeypatch.setattr(workload, "VENV", tmp_path / ".venv")
    workload.relocate_venv_scripts(staged)
    assert script.read_text().startswith(f"#!{tmp_path / '.venv'}/bin/python\n")
    assert script.stat().st_mode & 0o111


def test_pypi_install_swaps_staged_venv(tmp_path, monkeypatch) -> None:
    root = tmp_path / "root"
    root.mkdir()
    venv = root / ".venv"
    venv.mkdir()
    (venv / "old").write_text("old")
    monkeypatch.setattr(workload, "ROOT", root)
    monkeypatch.setattr(workload, "VENV", venv)
    monkeypatch.setattr(workload, "DATA", tmp_path)
    monkeypatch.setattr(workload, "UNIT", tmp_path / "missing-unit")

    def fake_run(argv, **kwargs):
        if argv[:3] == [workload.SYSTEM_PYTHON, "-m", "venv"]:
            path = workload.Path(argv[3])
            path.mkdir()
            (path / "bin").mkdir()
            (path / "new").write_text("new")
        if "importlib.metadata" in " ".join(argv):
            return "0.1.2"
        return ""

    monkeypatch.setattr(workload, "run", fake_run)
    monkeypatch.setattr(workload, "write_private", lambda path, value: path.write_text(value))
    assert workload.install_pypi("0.1.2", 8765)
    assert (venv / "new").read_text() == "new"
    assert not (venv / "old").exists()
    assert workload.source_marker().read_text().strip() == "pypi:0.1.2"
    assert not workload.install_pypi("0.1.2", 8765)


def test_pypi_install_restores_old_venv_on_failed_health(tmp_path, monkeypatch) -> None:
    root = tmp_path / "root"
    root.mkdir()
    venv = root / ".venv"
    venv.mkdir()
    (venv / "old").write_text("old")
    unit = tmp_path / "broker.service"
    unit.touch()
    config = tmp_path / "config.toml"
    config.touch()
    monkeypatch.setattr(workload, "ROOT", root)
    monkeypatch.setattr(workload, "VENV", venv)
    monkeypatch.setattr(workload, "DATA", tmp_path)
    monkeypatch.setattr(workload, "UNIT", unit)
    monkeypatch.setattr(workload, "CONFIG", config)
    monkeypatch.setattr(workload, "responsive", lambda port: False)
    monkeypatch.setattr(workload.time, "sleep", lambda seconds: None)
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[:3] == [workload.SYSTEM_PYTHON, "-m", "venv"]:
            path = workload.Path(argv[3])
            path.mkdir()
            (path / "bin").mkdir()
        if "importlib.metadata" in " ".join(argv):
            return "0.1.2"
        return ""

    monkeypatch.setattr(workload, "run", fake_run)
    with pytest.raises(RuntimeError, match="did not become responsive"):
        workload.install_pypi("0.1.2", 8765)
    assert (venv / "old").read_text() == "old"
    assert calls.count(["systemctl", "start", workload.SERVICE]) == 2
    assert not workload.source_marker().exists()


def test_pypi_install_accepts_running_service_with_degraded_reconciliation(
    tmp_path, monkeypatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    venv = root / ".venv"
    venv.mkdir()
    (venv / "old").write_text("old")
    unit = tmp_path / "broker.service"
    unit.touch()
    config = tmp_path / "config.toml"
    config.touch()
    monkeypatch.setattr(workload, "ROOT", root)
    monkeypatch.setattr(workload, "VENV", venv)
    monkeypatch.setattr(workload, "DATA", tmp_path)
    monkeypatch.setattr(workload, "UNIT", unit)
    monkeypatch.setattr(workload, "CONFIG", config)
    monkeypatch.setattr(workload, "healthy", lambda port: False)
    monkeypatch.setattr(workload, "responsive", lambda port: True)

    def fake_run(argv, **kwargs):
        if argv[:3] == [workload.SYSTEM_PYTHON, "-m", "venv"]:
            path = workload.Path(argv[3])
            path.mkdir()
            (path / "bin").mkdir()
            (path / "new").write_text("new")
        if "importlib.metadata" in " ".join(argv):
            return "0.1.2"
        return ""

    monkeypatch.setattr(workload, "run", fake_run)
    monkeypatch.setattr(workload, "write_private", lambda path, value: path.write_text(value))
    assert workload.install_pypi("0.1.2", 8765)
    assert (venv / "new").exists()
    assert workload.source_marker().read_text().strip() == "pypi:0.1.2"


def test_503_health_endpoint_is_responsive_but_not_healthy(monkeypatch) -> None:
    def degraded(*_args, **_kwargs):
        raise HTTPError("http://127.0.0.1:8765/healthz", 503, "degraded", None, None)

    monkeypatch.setattr(workload, "urlopen", degraded)
    assert workload.responsive(8765)
    assert not workload.healthy(8765)


def test_operator_key_has_reserved_name(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(workload, "TOKEN", tmp_path / "operator.token")
    calls = []
    monkeypatch.setattr(workload, "broker_cli", lambda *args: calls.append(args))
    workload.ensure_operator_key("operator")
    assert calls == [
        (
            "create-key",
            "--subject",
            "operator",
            "--name",
            "charm-operator",
            "--output",
            str(tmp_path / "operator.token"),
        )
    ]


def test_linear_feedback_routing() -> None:
    options = {
        "linear-feedback-team-id": "example-team",
        "linear-feedback-project-id": "example-project",
        "linear-feedback-assignee-id": "example-user",
        "linear-feedback-state-id": "example-state",
        "linear-feedback-label-ids": '["label-one", "label-two"]',
        "linear-feedback-api-url": "http://127.0.0.1:8080/graphql",
    }
    feedback = tomllib.loads(workload.render_linear_feedback(1000, options))["linear_feedback"]
    assert feedback == {
        "enabled": True,
        "max_per_hour": 1000,
        "api_key_file": str(workload.LINEAR_KEY),
        "team_id": "example-team",
        "project_id": "example-project",
        "assignee_id": "example-user",
        "state_id": "example-state",
        "label_ids": ["label-one", "label-two"],
        "api_url": "http://127.0.0.1:8080/graphql",
    }
    for option, value in (
        ("team-id", ""),
        ("project-id", "invalid id"),
        ("label-ids", "label-one,label-two"),
        ("label-ids", "[42]"),
        ("api-url", "http://linear.example.org/graphql"),
        ("api-url", "https://linear.example.org/graphql?query=1"),
    ):
        with pytest.raises(ValueError, match=f"linear-feedback-{option}"):
            workload.render_linear_feedback(20, {**options, f"linear-feedback-{option}": value})


def test_linear_feedback_rejects_invalid_limits_and_keys() -> None:
    for limit in (0, 1001):
        with pytest.raises(ValueError, match="linear-feedback-max-per-hour"):
            workload.render_linear_feedback(limit)
    for content in ({}, {"api-key": "  "}, {"api-key": "example\nsecond-line"}):
        with pytest.raises(ValueError, match="api-key") as exc:
            workload.linear_api_key(content)
        assert "example" not in str(exc.value)


@pytest.mark.parametrize("error", [FileNotFoundError(), RuntimeError("Command failed")])
def test_missing_or_old_system_python_is_reported(monkeypatch, error) -> None:
    def fake_run(argv, **kwargs):
        raise error

    monkeypatch.setattr(workload, "run", fake_run)
    with pytest.raises(RuntimeError, match="Python 3.12 or newer is required"):
        workload.check_system_python()


def test_system_python_check_runs_the_base_interpreter(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(workload, "run", lambda argv, **kwargs: calls.append(argv))
    workload.check_system_python()
    assert calls[0][0] == "/usr/bin/python3"
