"""Build a hash-checked, self-contained broker wheelhouse resource."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import subprocess
import tarfile
import tempfile
from pathlib import Path


def run(*args: str) -> str:
    """Run build commands without passing any credential or shell text."""
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()


def build(source: Path, output: Path, uv: str, python: str) -> None:
    """Export the committed lock, download verified wheels, and archive them."""
    source = source.resolve()
    if run("git", "-C", str(source), "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("Broker source has uncommitted tracked changes")
    revision = run("git", "-C", str(source), "rev-parse", "HEAD")
    if not (source / "uv.lock").is_file():
        raise ValueError("Broker source requires a committed uv.lock")
    run("git", "-C", str(source), "ls-files", "--error-unmatch", "uv.lock")
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="broker-resource-") as temporary:
        workspace = Path(temporary)
        snapshot = workspace / "source"
        snapshot.mkdir()
        archive_bytes = subprocess.run(
            ["git", "-C", str(source), "archive", "--format=tar", "HEAD"],
            check=True,
            capture_output=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(archive_bytes)) as archive:
            archive.extractall(snapshot, filter="data")
        wheelhouse = workspace / "wheels"
        wheelhouse.mkdir()
        requirements = workspace / "requirements.txt"
        run(
            uv,
            "export",
            "--project",
            str(snapshot),
            "--locked",
            "--no-dev",
            "--no-emit-project",
            "--format",
            "requirements.txt",
            "--output-file",
            str(requirements),
        )
        run(
            python,
            "-m",
            "pip",
            "download",
            "--only-binary=:all:",
            "--require-hashes",
            "--dest",
            str(wheelhouse),
            "-r",
            str(requirements),
        )
        run(
            python,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--wheel-dir",
            str(wheelhouse),
            str(snapshot),
        )
        broker_wheels = list(wheelhouse.glob("dwellir_juju_access_broker-*.whl"))
        if len(broker_wheels) != 1:
            raise ValueError("Expected exactly one broker wheel")
        run(
            python,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            str(wheelhouse),
            "--target",
            str(workspace / "verify"),
            str(broker_wheels[0]),
        )
        run(
            python,
            "-c",
            f"import sys; sys.path.insert(0, {str(workspace / 'verify')!r}); "
            "import dwellir_juju_access_broker.config",
        )
        wheels = sorted(wheelhouse.glob("*.whl"))
        wheel_count = len(wheels)
        with output.open("wb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as archive:
                    for wheel in wheels:
                        info = archive.gettarinfo(str(wheel), arcname=wheel.name)
                        info.mtime = 0
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        with wheel.open("rb") as content:
                            archive.addfile(info, content)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(f"broker_revision={revision} resource_sha256={digest} wheels={wheel_count}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broker-source", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=Path(".runtime/broker-package.tar.gz"))
    parser.add_argument("--uv", default="uv")
    parser.add_argument("--python", default="python3.12")
    args = parser.parse_args()
    build(args.broker_source, args.output, args.uv, args.python)


if __name__ == "__main__":
    main()
