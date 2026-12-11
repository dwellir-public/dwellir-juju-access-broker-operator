"""Private broker installation, configuration and operator client calls."""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import tomllib
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

import yaml

SERVICE = "dwellir-juju-access-broker"
USER = "access-broker"
ROOT = Path("/opt/dwellir-juju-access-broker")
VENV = ROOT / ".venv"
CONFIG = Path("/etc/dwellir-juju-access-broker/config.toml")
DATA = Path("/var/lib/dwellir-juju-access-broker")
LOGDIR = Path("/var/log/dwellir-juju-access-broker")
TOKEN = DATA / "secrets/operator.token"
PROFILE = Path("/home/access-broker/.local/share/juju/broker")
JUJU_BIN = Path("/snap/juju/current/bin/juju")
UNIT = Path(f"/etc/systemd/system/{SERVICE}.service")
WHEEL_RE = re.compile(r"[A-Za-z0-9_.+-]+\.whl\Z")
BROKER_WHEEL_RE = re.compile(r"dwellir_juju_access_broker-[A-Za-z0-9_.+-]+\.whl\Z")
NAME_RE = re.compile(r"[A-Za-z0-9_.@-]+\Z")
VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")


def source_marker() -> Path:
    """Return the active package source marker in the broker data directory."""
    return DATA / "installed-source"


def run(argv: list[str], *, input_text: str | None = None, user: str | None = None) -> str:
    """Run an argument vector without a shell or secret-bearing error text."""
    if user:
        argv = ["runuser", "-u", user, "--", *argv]
    result = subprocess.run(argv, input=input_text, text=True, capture_output=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"Command failed: {Path(argv[0]).name} (exit {result.returncode})")
    return result.stdout.strip()


def write_private(path: Path, content: str, *, owner: str = USER) -> bool:
    """Atomically replace a private file only when its content changes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    identity = pwd.getpwnam(owner)
    os.chown(path.parent, identity.pw_uid, identity.pw_gid)
    if path.exists() and path.read_text() == content:
        return False
    fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(content)
        os.chmod(temp, 0o600)
        os.chown(temp, identity.pw_uid, identity.pw_gid)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return True


def validate_auth(content: dict[str, str], controller: str) -> tuple[str, str, str]:
    """Check that one Juju controller and a named login were supplied."""
    username, password, controllers_yaml = (
        content.get("username", ""),
        content.get("password", "").rstrip("\n"),
        content.get("controllers-yaml", ""),
    )
    if not NAME_RE.fullmatch(controller) or not NAME_RE.fullmatch(username) or not password:
        raise ValueError("Controller name, login user and password are required")
    parsed = yaml.safe_load(controllers_yaml)
    if not isinstance(parsed, dict) or set(parsed) - {"controllers", "current-controller"}:
        raise ValueError("Secret must contain a minimal controllers.yaml")
    controllers = parsed.get("controllers")
    if not isinstance(controllers, dict) or set(controllers) != {controller}:
        raise ValueError("Secret must register exactly the configured controller")
    if not isinstance(controllers[controller], dict):
        raise ValueError("Invalid controller registration")
    return username, password, controllers_yaml


def _toml_value(value: object) -> str:
    """Render the scalar and string-array values allowed in a broker policy."""
    if type(value) in {str, int, bool}:
        return json.dumps(value)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return json.dumps(value)
    raise ValueError("Unsupported policy value")


def render_config(
    controller: str,
    username: str,
    policy: str,
    subject: str,
    port: int,
    host_model_uuid: str,
    resource_url: str = "",
) -> str:
    """Render a constrained broker config from secret-free charm options."""
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Invalid listener port")
    if not re.fullmatch(r"[a-fA-F0-9-]{36}", host_model_uuid):
        raise ValueError("Hosting model UUID is required")
    if resource_url:
        parts = urlsplit(resource_url)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.path != "/mcp"
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
        ):
            raise ValueError("resource-url must be a private HTTPS URL ending in /mcp")
    else:
        resource_url = f"http://127.0.0.1:{port}/mcp"
    parsed = tomllib.loads(policy)
    if set(parsed) - {"blacklist", "subjects"}:
        raise ValueError("Policy may contain only blacklist and subjects")
    subjects = parsed.get("subjects", [])
    if not isinstance(subjects, list) or not all(isinstance(x, dict) for x in subjects):
        raise ValueError("subjects must be TOML tables")
    if subject not in {x.get("name") for x in subjects}:
        raise ValueError("operator-subject must name a policy subject")
    blacklist = parsed.get("blacklist", {})
    if not isinstance(blacklist, dict) or set(blacklist) - {"names", "uuids"}:
        raise ValueError("blacklist may contain only names and uuids")
    names = blacklist.get("names", [])
    uuids = blacklist.get("uuids", [])
    if not isinstance(names, list) or not all(isinstance(x, str) for x in names):
        raise ValueError("blacklist.names must be a list of strings")
    if not isinstance(uuids, list) or not all(isinstance(x, str) for x in uuids):
        raise ValueError("blacklist.uuids must be a list of strings")
    effective_uuids = list(dict.fromkeys([*uuids, host_model_uuid]))
    rendered_policy = [
        "[blacklist]",
        f"names = {_toml_value(names)}",
        f"uuids = {_toml_value(effective_uuids)}",
    ]
    for item in subjects:
        rendered_policy.append("\n[[subjects]]")
        for key, value in item.items():
            if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
                raise ValueError("Invalid subject policy key")
            rendered_policy.append(f"{key} = {_toml_value(value)}")
    header = (
        "[server]\n"
        f"host = {json.dumps('127.0.0.1')}\n"
        f"port = {port}\n"
        f"database = {json.dumps(str(DATA / 'broker.sqlite3'))}\n"
        f"audit_log = {json.dumps(str(LOGDIR / 'audit.jsonl'))}\n"
        f"juju_bin = {json.dumps(str(JUJU_BIN))}\n"
        f"resource_url = {json.dumps(resource_url)}\n"
        "reconcile_seconds = 30\n\n"
        f"[controllers.{controller}]\n"
        f"juju_data = {json.dumps(str(PROFILE))}\n"
        f"password_file = {json.dumps(str(DATA / 'secrets/controller.password'))}\n"
        f"login_user = {json.dumps(username)}\n\n"
    )
    return header + "\n".join(rendered_policy) + "\n"


def extract_wheel(archive: Path) -> tuple[Path, str]:
    """Extract a flat, bounded wheelhouse with exactly one broker wheel."""
    if archive.stat().st_size > 100_000_000:
        raise ValueError("Broker resource is unexpectedly large")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    directory = ROOT / "packages" / digest
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        names = [member.name for member in members]
        broker_names = [name for name in names if BROKER_WHEEL_RE.fullmatch(name)]
        if (
            not members
            or len(members) > 100
            or len(names) != len(set(names))
            or len(broker_names) != 1
            or sum(member.size for member in members) > 150_000_000
            or any(not member.isfile() or not WHEEL_RE.fullmatch(member.name) for member in members)
        ):
            raise ValueError("Resource must contain a flat wheelhouse and one broker wheel")
        wheel = directory / broker_names[0]
        if not all(
            (directory / member.name).is_file()
            and (directory / member.name).stat().st_size == member.size
            for member in members
        ):
            directory.mkdir(parents=True, exist_ok=True)
            for member in members:
                source = tar.extractfile(member)
                if source is None:
                    raise ValueError("Wheel could not be read")
                with (directory / member.name).open("wb") as output:
                    output.write(source.read())
    return wheel, digest


def prepare_host() -> None:
    """Install the runtime and create a private unprivileged service account."""
    try:
        pwd.getpwnam(USER)
    except KeyError:
        run(["useradd", "--system", "--create-home", "--home-dir", "/home/access-broker", USER])
    if not Path("/snap/bin/juju").exists():
        run(["snap", "install", "juju", "--channel=3.6/stable"])
    if not JUJU_BIN.exists():
        raise RuntimeError("Juju binary is missing from the installed snap")
    if not Path("/usr/bin/python3.12").exists():
        raise RuntimeError("Ubuntu 24.04 Python 3.12 is required")
    ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(ROOT, 0o755)  # noqa: S103 - service needs traversal to its private venv
    DATA.mkdir(parents=True, exist_ok=True)
    os.chmod(DATA, 0o700)
    identity = pwd.getpwnam(USER)
    os.chown(DATA, identity.pw_uid, identity.pw_gid)
    LOGDIR.mkdir(parents=True, exist_ok=True)
    os.chmod(LOGDIR, 0o700)
    os.chown(LOGDIR, identity.pw_uid, identity.pw_gid)
    (DATA / "secrets").mkdir(exist_ok=True)
    os.chmod(DATA / "secrets", 0o700)
    os.chown(DATA / "secrets", identity.pw_uid, identity.pw_gid)
    PROFILE.mkdir(parents=True, exist_ok=True)
    os.chown(PROFILE.parent, identity.pw_uid, identity.pw_gid)
    os.chmod(PROFILE, 0o700)
    os.chown(PROFILE, identity.pw_uid, identity.pw_gid)
    if not (VENV / "bin/pip").exists():
        run(["apt-get", "update"])
        run(["apt-get", "install", "-y", "python3.12-venv"])
        run(["/usr/bin/python3.12", "-m", "venv", str(VENV)])


def install_wheel(wheel: Path, digest: str, *, force: bool = False) -> bool:
    """Install a changed broker wheel while the service is stopped."""
    marker = DATA / "installed-resource-sha256"
    if (
        not force
        and marker.exists()
        and marker.read_text().strip() == digest
        and source_marker().exists()
        and source_marker().read_text().strip() == "resource"
    ):
        return False
    run(["systemctl", "stop", SERVICE]) if UNIT.exists() else None
    run(
        [
            str(VENV / "bin/pip"),
            "install",
            "--no-index",
            "--find-links",
            str(wheel.parent),
            "--force-reinstall",
            "--no-cache-dir",
            str(wheel),
        ]
    )
    # A previous charm revision installed the environment with a root-only umask.
    # The unprivileged service must be able to import its code and dependencies.
    run(["chmod", "-R", "a+rX", str(VENV)])
    write_private(marker, digest + "\n")
    write_private(source_marker(), "resource\n")
    return True


def relocate_venv_scripts(staged: Path) -> None:
    """Point installed console scripts at the final venv before activating it."""
    source = f"#!{staged}/".encode()
    target = f"#!{VENV}/".encode()
    for script in (staged / "bin").iterdir():
        if not script.is_file() or script.is_symlink():
            continue
        content = script.read_bytes()
        if content.startswith(source):
            script.write_bytes(target + content[len(source) :])


def install_pypi(version: str, port: int, *, force: bool = False) -> bool:
    """Install an exact PyPI release in a staged venv, reverting failed activation."""
    if not VERSION_RE.fullmatch(version):
        raise ValueError("workload-version must be an exact X.Y.Z release")
    marker = source_marker()
    if not force and marker.exists() and marker.read_text().strip() == f"pypi:{version}":
        return False
    backup = ROOT / ".venv-previous"
    if backup.exists():
        raise RuntimeError("Previous workload backup exists; inspect it before another upgrade")
    with tempfile.TemporaryDirectory(prefix=".venv-staging-", dir=ROOT) as temporary:
        staged = Path(temporary) / "venv"
        run(["/usr/bin/python3.12", "-m", "venv", str(staged)])
        run(
            [
                str(staged / "bin/pip"),
                "--isolated",
                "install",
                "--only-binary=:all:",
                "--no-cache-dir",
                "--index-url",
                "https://pypi.org/simple",
                f"dwellir-juju-access-broker=={version}",
            ]
        )
        installed = run(
            [
                str(staged / "bin/python"),
                "-c",
                "from importlib.metadata import version; "
                "print(version('dwellir-juju-access-broker'))",
            ]
        )
        if installed != version:
            raise RuntimeError("Installed broker version differs from requested version")
        relocate_venv_scripts(staged)
        run(["chmod", "-R", "a+rX", str(staged)])
        running = UNIT.exists() and CONFIG.exists()
        if running:
            run(["systemctl", "stop", SERVICE])
        try:
            if VENV.exists():
                VENV.rename(backup)
            staged.rename(VENV)
            if running:
                run(["systemctl", "start", SERVICE])
                for _ in range(10):
                    if healthy(port):
                        break
                    time.sleep(1)
                if not healthy(port):
                    raise RuntimeError("New broker version did not become healthy")
        except (OSError, RuntimeError):
            if VENV.exists():
                VENV.rename(staged)
            if backup.exists():
                backup.rename(VENV)
            if running:
                run(["systemctl", "start", SERVICE])
            raise
        if backup.exists():
            shutil.rmtree(backup)
        write_private(marker, f"pypi:{version}\n")
    return True


def login(controller: str, username: str, password: str) -> None:
    """Refresh the isolated Juju login using stdin, not command arguments."""
    result = subprocess.run(
        [
            "runuser",
            "-u",
            USER,
            "--",
            str(JUJU_BIN),
            "login",
            "-c",
            controller,
            "-u",
            username,
            "--no-prompt",
        ],
        input=password + "\n",
        text=True,
        capture_output=True,
        timeout=120,
        env={**os.environ, "JUJU_DATA": str(PROFILE)},
        cwd=PROFILE,
    )
    if result.returncode:
        raise RuntimeError("Broker controller login failed; check the Juju secret and controller")


def install_unit() -> None:
    """Install a systemd unit that runs only the local broker service."""
    text = f"""[Unit]
Description=Dwellir Juju Access Broker
After=network-online.target snapd.seeded.service
Wants=network-online.target

[Service]
Type=simple
User={USER}
Group={USER}
Environment=JUJU_DATA={PROFILE}
ExecStart={VENV}/bin/dwellir-juju-access-broker --config {CONFIG} serve
Restart=on-failure
RestartSec=5
UMask=0077
PrivateTmp=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
"""
    if UNIT.exists() and UNIT.read_text() == text:
        return
    UNIT.write_text(text)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", SERVICE])


def broker_cli(*args: str) -> str:
    """Run the broker's local administrative CLI as its OS user."""
    return run(
        [str(VENV / "bin/dwellir-juju-access-broker"), "--config", str(CONFIG), *args], user=USER
    )


def ensure_operator_key(subject: str) -> None:
    """Create one private bearer key for operator actions, if absent."""
    if not TOKEN.exists():
        broker_cli(
            "create-key",
            "--subject",
            subject,
            "--name",
            "charm-operator",
            "--output",
            str(TOKEN),
        )


def call_tool(name: str, arguments: dict, port: int) -> dict:
    """Use the local client implementation with its token read from disk."""
    from urllib.error import HTTPError, URLError
    from urllib.request import Request
    from uuid import uuid4

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": uuid4().hex,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    ).encode()
    request = Request(
        f"http://127.0.0.1:{port}/mcp",
        data=body,
        headers={
            "Authorization": f"Bearer {TOKEN.read_text().strip()}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=35) as response:
            result = json.load(response)
    except (HTTPError, URLError) as exc:
        raise RuntimeError("Local broker request failed") from exc
    if "error" in result:
        raise RuntimeError(result["error"].get("message", "Broker rejected request"))
    payload = result.get("result", {})
    if payload.get("isError"):
        raise RuntimeError(payload.get("content", [{}])[0].get("text", "Broker rejected request"))
    value = payload.get("structuredContent")
    if value is None:
        value = json.loads(payload["content"][0]["text"])
    return value


def healthy(port: int) -> bool:
    """Check the local reconciliation health endpoint."""
    try:
        with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as response:
            return response.status == 200
    except OSError:
        return False


def service_state() -> str:
    """Return the systemd state without requiring the service to be active."""
    result = subprocess.run(
        ["systemctl", "is-active", SERVICE], capture_output=True, text=True, timeout=5
    )
    return result.stdout.strip() or "unknown"
