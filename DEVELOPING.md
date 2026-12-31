# Development and validation

Use Python 3.12+, `uv`, Charmcraft 4, and a Juju client. The charm targets
Ubuntu 24.04 and 26.04 amd64. It installs the broker from PyPI over HTTPS. Set an exact
`workload-version` in a lab to test a specific release; an empty value follows
PyPI's latest release on hourly `update-status` checks. The broker runs the
Juju binary from the installed snap directly under its own OS user; the snap
launcher cannot run through `runuser` there.

CI uploads one packed charm and `SHA256SUMS` per base for release review. The manual
release workflow checks that the CI run passed for the same `main` commit,
then publishes both charms to `latest/edge` without a workload resource.

```bash
uv sync --locked --group dev
uv run ruff check src tests
uv run ruff format --check src tests
uv run pytest -q tests/unit
charmcraft pack
```

For live validation, supply an explicit nonproduction Juju model and an
isolated target model. Set `JUJU_TEST_MODEL`, `JUJU_TEST_CONFIRM` (the same
exact model), `JUJU_TEST_CONTROLLER`, `JUJU_TEST_TARGET_MODEL`,
`JUJU_TEST_RECIPIENT`, `JUJU_TEST_WORKLOAD_VERSION`, `JUJU_SECRET_ID`,
`JUJU_POLICY_FILE`, and `CHARM_PATH` for `tests/integration`. The suite never
removes a model or existing application. Use a registered test recipient
without an existing target-model grant. Inspect `diagnose`, audit,
`juju status`, and `juju debug-log` after the test.

Do not run integration tests against production or an unspecified current
model. Keep the test model for review until broker target records are retired.
`tox -e lint,unit` provides the CI-aligned local checks.
