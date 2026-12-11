# Development and validation

Use Python 3.12+, `uv`, Charmcraft 4, and a Juju client. The charm targets
Ubuntu 24.04 amd64. Build the broker resource from a clean, reviewed source
revision with a committed `uv.lock`. Set `BROKER_SOURCE` to the checkout path;
do not assume a sibling layout. The build downloads hash-checked runtime
wheels and verifies an offline install before archiving the resource.
On the unit, the broker runs the Juju binary from the installed snap directly
under its own OS user; the snap launcher cannot run through `runuser` there.
CI builds from the broker commit in `broker-revision.txt`; update that file
after reviewing a new broker commit. The builder archives committed source,
so local untracked files cannot enter the published wheel.
The charm's optional `workload-version` config installs an exact broker release
from PyPI without a charm refresh. Test this path only with an explicitly
selected nonproduction model and PyPI egress; the bundled resource remains
the default and offline fallback.
CI uploads the charm, broker resource, and `SHA256SUMS` for release review.
It fetches the pinned broker commit from the public source repository.

```bash
BROKER_SOURCE=/path/to/dwellir-juju-access-broker
python3.12 scripts/build_resource.py --broker-source "$BROKER_SOURCE"
uv sync --locked --group dev
uv run ruff check src tests
uv run ruff format --check src tests
uv run pytest -q tests/unit
charmcraft pack
```

For live validation, supply an explicit disposable Juju model and an isolated
target model. Set `JUJU_TEST_MODEL`, `JUJU_TEST_CONFIRM` (the same exact model),
`JUJU_TEST_CONTROLLER`, `JUJU_TEST_TARGET_MODEL`, `JUJU_TEST_RECIPIENT`,
`JUJU_SECRET_ID`, `JUJU_POLICY_FILE`, `CHARM_PATH`, and `BROKER_RESOURCE` for
`tests/integration`; the suite never removes a model or existing application.
Use a registered test recipient with no prior target-model grant. Request a
short `read` lease, verify Juju grants it, release the lease, and verify Juju
removes it. The broker login should have controller `superuser` but no target
model grant. Inspect `diagnose`, audit, `juju status`, and `juju debug-log`.

Do not run integration tests against production or an unspecified current
model. Keep the test model for review until broker target records are retired.
`tox -e lint,unit` provides the CI-aligned local checks.
