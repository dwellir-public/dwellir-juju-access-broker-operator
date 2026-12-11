"""Pure policy and secret-boundary checks."""

import io
import subprocess
import tarfile
import tomllib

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


def test_resource_rejects_extra_files_and_paths(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(workload, "ROOT", tmp_path)
    archive = tmp_path / "broker-package.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        data = b"wheel"
        item = tarfile.TarInfo("../../dwellir_juju_access_broker-0.1.0-py3-none-any.whl")
        item.size = len(data)
        tar.addfile(item, io.BytesIO(data))
    with pytest.raises(ValueError, match="flat wheelhouse"):
        workload.extract_wheel(archive)


def test_login_uses_broker_profile_and_direct_juju_binary(tmp_path, monkeypatch) -> None:
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(workload, "PROFILE", tmp_path)
    monkeypatch.setattr(workload.subprocess, "run", fake_run)
    workload.login("example-controller", "access-broker", "example-password")

    argv, options = calls[0]
    assert argv[:5] == ["runuser", "-u", "access-broker", "--", str(workload.JUJU_BIN)]
    assert argv[-1] == "--no-prompt"
    assert options["cwd"] == tmp_path
    assert options["env"]["JUJU_DATA"] == str(tmp_path)


def test_resource_extracts_one_wheel(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(workload, "ROOT", tmp_path)
    archive = tmp_path / "broker-package.tar.gz"
    name = "dwellir_juju_access_broker-0.1.0-py3-none-any.whl"
    with tarfile.open(archive, "w:gz") as tar:
        data = b"wheel"
        item = tarfile.TarInfo(name)
        item.size = len(data)
        tar.addfile(item, io.BytesIO(data))
    wheel, digest = workload.extract_wheel(archive)
    assert wheel.name == name and wheel.read_bytes() == b"wheel" and len(digest) == 64


def test_resource_extracts_dependency_wheels(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(workload, "ROOT", tmp_path)
    archive = tmp_path / "broker-package.tar.gz"
    names = [
        "dwellir_juju_access_broker-0.1.0-py3-none-any.whl",
        "mcp-2.3.0-py3-none-any.whl",
    ]
    with tarfile.open(archive, "w:gz") as tar:
        for name in names:
            data = name.encode()
            item = tarfile.TarInfo(name)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    wheel, _ = workload.extract_wheel(archive)
    assert wheel.name == names[0]
    assert (wheel.parent / names[1]).read_bytes() == names[1].encode()


def test_changed_wheel_reinstalls_same_version(tmp_path, monkeypatch) -> None:
    wheel = tmp_path / "dwellir_juju_access_broker-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"changed wheel")
    monkeypatch.setattr(workload, "DATA", tmp_path)
    monkeypatch.setattr(workload, "VENV", tmp_path / "venv")
    monkeypatch.setattr(workload, "UNIT", tmp_path / "missing-unit")
    commands = []
    monkeypatch.setattr(workload, "run", lambda argv: commands.append(argv))
    monkeypatch.setattr(workload, "write_private", lambda path, text: path.write_text(text))
    assert workload.install_wheel(wheel, "new-digest")
    assert "--force-reinstall" in commands[0]
    assert "--no-index" in commands[0]
    assert commands[1] == ["chmod", "-R", "a+rX", str(tmp_path / "venv")]
    assert not workload.install_wheel(wheel, "new-digest")
    assert len(commands) == 2
    assert workload.install_wheel(wheel, "new-digest", force=True)
    assert len(commands) == 4


def test_pypi_install_requires_exact_version(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(workload, "DATA", tmp_path)
    for version in ("", "latest", "0.1", "0.1.2;rm", "0.1.2rc1"):
        with pytest.raises(ValueError, match="exact X.Y.Z"):
            workload.install_pypi(version, 8765)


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
        if argv[:3] == ["/usr/bin/python3.12", "-m", "venv"]:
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
    monkeypatch.setattr(workload, "healthy", lambda port: False)
    monkeypatch.setattr(workload.time, "sleep", lambda seconds: None)
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[:3] == ["/usr/bin/python3.12", "-m", "venv"]:
            path = workload.Path(argv[3])
            path.mkdir()
            (path / "bin").mkdir()
        if "importlib.metadata" in " ".join(argv):
            return "0.1.2"
        return ""

    monkeypatch.setattr(workload, "run", fake_run)
    with pytest.raises(RuntimeError, match="did not become healthy"):
        workload.install_pypi("0.1.2", 8765)
    assert (venv / "old").read_text() == "old"
    assert calls.count(["systemctl", "start", workload.SERVICE]) == 2
    assert not workload.source_marker().exists()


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
