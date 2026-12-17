# Architecture

The charm installs the broker from PyPI into `/opt/dwellir-juju-access-broker/.venv`, and runs one systemd process as the Linux user `access-broker`. That user owns `/var/lib/dwellir-juju-access-broker` (SQLite database, audit, operator key and controller passwords). Every controller has a `broker-NAME` Juju client directory and a `controller-NAME.password` file. On upgrade, the charm logs the primary controller into its named directory, switches the broker to it, then removes the former `broker` directory and `controller.password` file after health checks pass. The broker's controller users are supplied by separate Juju secrets and may have different names. Each needs controller superuser, which permits controller-level access queries and model grants without its own model membership; the policy narrows what a caller can request. Juju itself remains the final permission authority.

Each secret holds a minimal one-controller `controllers.yaml`, password and username. The first controller uses the existing config options; `additional-controller-auth-secrets` maps further aliases to secret IDs. Passwords are piped to `juju login` on stdin, with a different `JUJU_DATA` for each controller. The charm accepts only `[blacklist]` and `[[subjects]]` policy tables in config, adds its hosting model UUID to the deny list, generates the broker's server and controller settings, and binds MCP to `127.0.0.1`. The private operator token is generated on the unit and never enters Juju config, secrets, action parameters or results. Actions call the loopback MCP endpoint using that key. Each request action names one `recipient-user`; the broker checks that name against the subject's allow and deny lists, verifies exact controller login enrollment, and always protects its own login, Juju admin, and `everyone@external`. No SSH keys are managed in this version.

The charm omits `[linear_feedback]` unless `linear-feedback-enabled` is true.
A separate Juju secret (`linear-feedback-api-key-secret`) selects Linear
forwarding. After the broker validates the candidate configuration, the charm
writes the key atomically to
`/var/lib/dwellir-juju-access-broker/secrets/linear.api-key`.
The `access-broker` user owns this file with mode `0600`. The generated
`[linear_feedback]` table contains only the file path and routing options.
The broker reads the key for each submission, so rotation alone requires
no restart. When the configuration changes, the charm removes the key
before replacing the configuration. It installs the new key after the
restart so the previous endpoint cannot receive it. Reports stay local
while the key is absent. The file stays absent when forwarding stops.

Before replacing the configuration, the charm sets a private
`restart-pending` marker in the broker data directory. It clears the marker
after the restart and any key installation. If setup fails, the next
`update-status` retries the change even with a pinned broker version.
A pending charm refresh still requires `apply-workload`.

Charm refresh does not restart the broker. It marks the workload pending until `apply-workload`. Changes to config or secret are validated and applied by the charm. The service has no reload interface, so a valid broker config change restarts it. The model must grant the controller secret to the application before installation completes.

An empty `workload-version` resolves PyPI's latest release at setup and on periodic `update-status` checks, no more than once an hour. An exact version holds that release until the config changes. The charm installs into a staged virtual environment, verifies the version, and swaps it into service. A failed health check restores the previous environment. PyPI installs require outbound HTTPS and resolve dependencies from the index. If a latest-version lookup fails, an already healthy broker stays running and the charm retries at a later check. The service has no public listener. A private HTTPS proxy may expose MCP with bearer authentication; public exposure is unsupported.

The operator action uses a shared broker subject. Individual Juju action invokers are visible in Juju's action history but not individually recorded in the broker's own audit table. Grant action access only to trusted operators of the hosting model. Broker leases continue to be reconciled by one service process. A dead service cannot enforce expiry, so monitor `/healthz` and retain a manual revoke path.

The repository's root `policy.toml` is a restricted example; the charm has no active policy by default. The hosting model is always excluded by UUID, and the broker denies all `admin/*` models and controller models by default. The private audit logfile mirrors SQLite audit events at `/var/log/dwellir-juju-access-broker/audit.jsonl`; SQLite remains authoritative if file append fails. The `diagnose` action combines unit service health with scoped broker controller, model and lease diagnostics. Review the example before every deployment.

The charm publishes a version 3 `machine-observability` relation to `alloy-sub`.
It declares the loopback `/metrics` scrape and the full audit JSONL path with
`log_source=audit`. Alloy adds Juju model, UUID, application, unit, and charm
labels from the principal relation to both streams. The audit file is 0644 and
its directory 0755 only while a related, locally running Alloy service exists;
otherwise both revert to 0600/0700. This permits any local user to read audit
events during collection, including free-text reasons and errors. The database,
keys, and Juju client profiles remain private. COS transport is via the
subordinate's Loki and Prometheus remote-write relations. An optional
`private-hostname`/`private-host-ip` pair maintains one local `/etc/hosts`
mapping for a private COS endpoint; it does not change public DNS.
