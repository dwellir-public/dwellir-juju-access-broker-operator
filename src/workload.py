"""Private broker installation, configuration and operator client calls."""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
import time
import tomllib
from collections.abc import Mapping
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

import yaml
from packaging.version import InvalidVersion, Version

SERVICE = "dwellir-juju-access-broker"
USER = "access-broker"
ROOT = Path("/opt/dwellir-juju-access-broker")
VENV = ROOT / ".venv"
CONFIG = Path("/etc/dwellir-juju-access-broker/config.toml")
DATA = Path("/var/lib/dwellir-juju-access-broker")
LOGDIR = Path("/var/log/dwellir-juju-access-broker")
TOKEN = DATA / "secrets/operator.token"
LINEAR_KEY = DATA / "secrets/linear.api-key"
JUJU_ROOT = Path("/home/access-broker/.local/share/juju")
LEGACY_PROFILE = JUJU_ROOT / "broker"
JUJU_BIN = Path("/snap/juju/current/bin/juju")
SYSTEM_PYTHON = "/usr/bin/python3"
UNIT = Path(f"/etc/systemd/system/{SERVICE}.service")
NAME_RE = re.compile(r"[A-Za-z0-9_.@-]+\Z")
LINEAR_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
PYPI_PROJECT_URL = "https://pypi.org/pypi/dwellir-juju-access-broker/json"
HOSTS = Path("/etc/hosts")
HOSTS_MARKER = "# dwellir-juju-access-broker private endpoint"


class PyPIUnavailable(RuntimeError):
    """The broker's current PyPI release could not be determined."""


def validate_version(value: str) -> str:
    """Accept one canonical PEP 440 version, not a pip specifier or URL."""
    try:
        version = Version(value)
    except InvalidVersion as exc:
        raise ValueError("workload-version must be one exact PyPI version") from exc
    if str(version) != value or version.local is not None:
        raise ValueError("workload-version must be one exact PyPI version")
    return value


def latest_version() -> str:
    """Read the latest published broker version from PyPI's project JSON API."""
    try:
        with urlopen(PYPI_PROJECT_URL, timeout=10) as response:
            data = response.read(2_000_001)
        if len(data) > 2_000_000:
            raise ValueError("PyPI response is too large")
        payload = json.loads(data)
        if payload["info"]["name"].lower().replace("_", "-") != "dwellir-juju-access-broker":
            raise ValueError("PyPI project name mismatch")
        version = validate_version(payload["info"]["version"])
        if not any(item.get("packagetype") == "bdist_wheel" for item in payload["urls"]):
            raise ValueError("Latest PyPI release has no wheel")
        return version
    except (OSError, URLError, ValueError, KeyError, TypeError) as exc:
        raise PyPIUnavailable("Could not check the latest broker release on PyPI") from exc


def source_marker() -> Path:
    """Return the active package source marker in the broker data directory."""
    return DATA / "installed-source"


def restart_marker() -> Path:
    """Track a configuration installed on disk but awaiting broker restart."""
    return DATA / "restart-pending"


def run(argv: list[str], *, input_text: str | None = None, user: str | None = None) -> str:
    """Run an argument vector without a shell or secret-bearing error text."""
    if user:
        argv = ["runuser", "-u", user, "--", *argv]
    result = subprocess.run(argv, input=input_text, text=True, capture_output=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"Command failed: {Path(argv[0]).name} (exit {result.returncode})")
    return result.stdout.strip()


def write_private(path: Path, content: str, *, owner: str = USER) -> bool:
    """Atomically replace a private file when content, owner or permissions differ."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    identity = pwd.getpwnam(owner)
    os.chown(path.parent, identity.pw_uid, identity.pw_gid)
    if (
        path.exists()
        and (info := path.lstat()).st_mode == (stat.S_IFREG | 0o600)
        and info.st_uid == identity.pw_uid
        and path.read_text() == content
    ):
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


def additional_secrets(value: str, primary: str) -> dict[str, str]:
    """Parse secret references for controllers beyond the first one."""
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError("additional-controller-auth-secrets must be a JSON object") from exc
    if not isinstance(parsed, dict):
        raise ValueError("additional-controller-auth-secrets must be a JSON object")
    for controller, secret_id in parsed.items():
        if (
            not isinstance(controller, str)
            or not NAME_RE.fullmatch(controller)
            or controller == primary
            or not isinstance(secret_id, str)
            or not re.fullmatch(r"secret:[A-Za-z0-9]+", secret_id)
        ):
            raise ValueError("Additional controllers need distinct names and Juju secret IDs")
    return parsed


def controller_paths(controller: str) -> tuple[Path, Path]:
    """Name each Juju client and password file after its controller."""
    return (
        JUJU_ROOT / f"broker-{controller}",
        DATA / f"secrets/controller-{controller}.password",
    )


def retire_legacy_client() -> None:
    """Remove the old unnamed client only after the named client is healthy."""
    if LEGACY_PROFILE.is_symlink():
        raise RuntimeError("Legacy Juju client path is a symlink")
    if LEGACY_PROFILE.exists():
        shutil.rmtree(LEGACY_PROFILE)
    (DATA / "secrets/controller.password").unlink(missing_ok=True)


def _toml_value(value: object) -> str:
    """Render the scalar and string-array values allowed in a broker policy."""
    if type(value) in {str, int, bool}:
        return json.dumps(value)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return json.dumps(value)
    raise ValueError("Unsupported policy value")


def linear_api_key(content: dict[str, str]) -> str:
    """Read one nonempty header value without exposing the secret in errors."""
    key = content.get("api-key", "").strip()
    if not key or not key.isascii() or not key.isprintable():
        raise ValueError("Linear secret needs a nonempty, single-line api-key")
    return key


def render_linear_feedback(max_per_hour: int, linear: Mapping[str, object] | None = None) -> str:
    """Render enabled linear feedback with optional Linear routing from charm options."""
    if not 1 <= max_per_hour <= 1000:
        raise ValueError("linear-feedback-max-per-hour must be between 1 and 1000")
    section = f"\n[linear_feedback]\nenabled = true\nmax_per_hour = {max_per_hour}\n"
    if linear is None:
        return section

    section += f"api_key_file = {json.dumps(str(LINEAR_KEY))}\n"
    for field in ("team", "project", "assignee", "state"):
        option = f"linear-feedback-{field}-id"
        value = str(linear[option]).strip()
        if not value and field != "team":
            continue
        if not LINEAR_ID_RE.fullmatch(value):
            raise ValueError(f"{option} must be a Linear identifier")
        section += f"{field}_id = {json.dumps(value)}\n"
    try:
        labels = json.loads(str(linear["linear-feedback-label-ids"]))
    except json.JSONDecodeError:
        raise ValueError("linear-feedback-label-ids must be a JSON array") from None
    if not isinstance(labels, list) or not all(
        isinstance(label, str) and LINEAR_ID_RE.fullmatch(label) for label in labels
    ):
        raise ValueError("linear-feedback-label-ids must be an array of Linear identifiers")
    section += f"label_ids = {json.dumps(labels)}\n"
    url = str(linear["linear-feedback-api-url"]).strip()
    if url:
        parts = urlsplit(url)
        if (
            not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
            or not (
                parts.scheme == "https"
                or (parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1"})
            )
        ):
            raise ValueError("linear-feedback-api-url must use HTTPS or loopback HTTP")
        section += f"api_url = {json.dumps(url)}\n"
    return section


def render_config(
    controller: str,
    username: str,
    policy: str,
    subject: str,
    port: int,
    host_model_uuid: str,
    resource_url: str = "",
    additional_controllers: dict[str, str] | None = None,
    audit_public_read: bool = False,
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
        f"audit_public_read = {'true' if audit_public_read else 'false'}\n"
        f"juju_bin = {json.dumps(str(JUJU_BIN))}\n"
        f"resource_url = {json.dumps(resource_url)}\n"
        "reconcile_seconds = 30\n\n"
    )
    clients = {controller: username, **(additional_controllers or {})}
    for name, login_user in clients.items():
        if not NAME_RE.fullmatch(name) or not NAME_RE.fullmatch(login_user):
            raise ValueError("Invalid controller or login user")
        profile, password_file = controller_paths(name)
        header += (
            f"[controllers.{json.dumps(name)}]\n"
            f"juju_data = {json.dumps(str(profile))}\n"
            f"password_file = {json.dumps(str(password_file))}\n"
            f"login_user = {json.dumps(login_user)}\n\n"
        )
    return header + "\n".join(rendered_policy) + "\n"


def collector_ready() -> bool:
    """Only a running local Alloy collector unlocks read access to audit JSONL."""
    try:
        pwd.getpwnam("alloy")
        return (
            subprocess.run(
                ["systemctl", "is-active", "--quiet", "alloy"],
                capture_output=True,
                timeout=10,
                check=False,
            ).returncode
            == 0
        )
    except (KeyError, OSError, subprocess.TimeoutExpired):
        return False


def set_audit_access(public_read: bool) -> None:
    """Keep the audit file private unless related Alloy is ready to read it."""
    audit = LOGDIR / "audit.jsonl"
    if audit.exists():
        if audit.is_symlink():
            raise RuntimeError("Audit log must not be a symlink")
        os.chmod(audit, 0o644 if public_read else 0o600)  # noqa: S103 - Alloy direct read
    os.chmod(LOGDIR, 0o755 if public_read else 0o700)  # noqa: S103 - Alloy traversal


def set_private_host(hostname: str, address: str) -> None:
    """Maintain one explicitly configured host mapping without changing DNS."""
    if bool(hostname) != bool(address):
        raise ValueError("private-hostname and private-host-ip must be set together")
    if hostname and (
        not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", hostname)
        or hostname.startswith("-")
        or ".." in hostname
    ):
        raise ValueError("Invalid private-hostname")
    if address:
        ipaddress.ip_address(address)
    lines = [line for line in HOSTS.read_text().splitlines() if HOSTS_MARKER not in line]
    if hostname:
        lines.append(f"{address} {hostname} {HOSTS_MARKER}")
    content = "\n".join(lines) + "\n"
    if HOSTS.read_text() != content:
        HOSTS.write_text(content)


def prepare_log_directory(public_read: bool) -> None:
    """Keep Alloy's directory access stable while the charm reconciles."""
    LOGDIR.mkdir(parents=True, exist_ok=True)
    identity = pwd.getpwnam(USER)
    os.chown(LOGDIR, identity.pw_uid, identity.pw_gid)
    os.chmod(LOGDIR, 0o755 if public_read else 0o700)  # noqa: S103 - Alloy traversal


def check_system_python() -> None:
    """Require the base's own Python to be new enough for the broker."""
    try:
        run([SYSTEM_PYTHON, "-c", "import sys; sys.exit(sys.version_info < (3, 12))"])
    except (OSError, RuntimeError) as exc:
        raise RuntimeError(f"Python 3.12 or newer is required at {SYSTEM_PYTHON}") from exc


def prepare_host(*, audit_public_read: bool = False) -> None:
    """Install the runtime and create a private unprivileged service account."""
    try:
        pwd.getpwnam(USER)
    except KeyError:
        run(["useradd", "--system", "--create-home", "--home-dir", "/home/access-broker", USER])
    if not Path("/snap/bin/juju").exists():
        run(["snap", "install", "juju", "--channel=3.6/stable"])
    if not JUJU_BIN.exists():
        raise RuntimeError("Juju binary is missing from the installed snap")
    check_system_python()
    ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(ROOT, 0o755)  # noqa: S103 - service needs traversal to its private venv
    DATA.mkdir(parents=True, exist_ok=True)
    os.chmod(DATA, 0o700)
    identity = pwd.getpwnam(USER)
    os.chown(DATA, identity.pw_uid, identity.pw_gid)
    prepare_log_directory(audit_public_read)
    (DATA / "secrets").mkdir(exist_ok=True)
    os.chmod(DATA / "secrets", 0o700)
    os.chown(DATA / "secrets", identity.pw_uid, identity.pw_gid)
    JUJU_ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(JUJU_ROOT, 0o700)
    os.chown(JUJU_ROOT, identity.pw_uid, identity.pw_gid)
    if not (VENV / "bin/pip").exists():
        run(["apt-get", "update"])
        run(["apt-get", "install", "-y", "python3-venv"])
        run([SYSTEM_PYTHON, "-m", "venv", str(VENV)])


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
    validate_version(version)
    marker = source_marker()
    if not force and marker.exists() and marker.read_text().strip() == f"pypi:{version}":
        return False
    backup = ROOT / ".venv-previous"
    if backup.exists():
        raise RuntimeError("Previous workload backup exists; inspect it before another upgrade")
    with tempfile.TemporaryDirectory(prefix=".venv-staging-", dir=ROOT) as temporary:
        staged = Path(temporary) / "venv"
        run([SYSTEM_PYTHON, "-m", "venv", str(staged)])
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
                    if responsive(port):
                        break
                    time.sleep(1)
                if not responsive(port):
                    raise RuntimeError("New broker version did not become responsive")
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


def login(controller: str, username: str, password: str, profile: Path | None = None) -> None:
    """Refresh the isolated Juju login using stdin, not command arguments."""
    profile = profile or controller_paths(controller)[0]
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
        env={**os.environ, "JUJU_DATA": str(profile)},
        cwd=profile,
    )
    if result.returncode:
        raise RuntimeError("Broker controller login failed; check the Juju secret and controller")


def install_unit(primary_controller: str) -> None:
    """Install a systemd unit that runs only the local broker service."""
    profile, _ = controller_paths(primary_controller)
    text = f"""[Unit]
Description=Dwellir Juju Access Broker
After=network-online.target snapd.seeded.service
Wants=network-online.target

[Service]
Type=simple
User={USER}
Group={USER}
Environment=JUJU_DATA={profile}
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


def responsive(port: int) -> bool:
    """Accept a running broker even when reconciliation makes /healthz degraded."""
    try:
        with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as response:
            return response.status == 200
    except HTTPError as exc:
        return exc.code == 503
    except OSError:
        return False


def service_state() -> str:
    """Return the systemd state without requiring the service to be active."""
    result = subprocess.run(
        ["systemctl", "is-active", SERVICE], capture_output=True, text=True, timeout=5
    )
    return result.stdout.strip() or "unknown"
