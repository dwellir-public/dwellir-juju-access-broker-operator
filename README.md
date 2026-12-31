# Dwellir Juju Access Broker operator

## Configuration

| Option | Purpose |
| --- | --- |
| `controller-name` | Alias of the primary registered Juju controller. Required. |
| `controller-auth-secret` | Juju secret containing `username`, `password`, and `controllers-yaml` for the primary broker login. Required. |
| `additional-controller-auth-secrets` | JSON object mapping extra controller aliases to their Juju secret IDs. Default: `{}`. |
| `policy` | Secret-free TOML `[blacklist]` and `[[subjects]]` policy. Required; see [Policy](POLICY.md). |
| `operator-subject` | Subject used by the charm's Juju actions. Required; its API key stays on the unit. |
| `listen-port` | Broker loopback MCP and metrics listener. Default: `8765`. |
| `resource-url` | Private HTTPS MCP URL ending in `/mcp`; empty uses loopback. |
| `workload-version` | Exact PyPI package version to pin; empty follows the latest release. |
| `private-hostname` | Optional hostname entered in `/etc/hosts` for a private endpoint. Set with `private-host-ip`. |
| `private-host-ip` | IP paired with `private-hostname`; useful when this VM cannot resolve a private COS hostname. |

The broker's generated `[server]` and `[controllers]` fields are documented in
the [package configuration reference](https://github.com/dwellir-public/dwellir-juju-access-broker/blob/HEAD/CONFIGURATION.md).

### Linear feedback

Linear feedback is off by default. Use a broker release that supports
`[linear_feedback]` before you enable it. Older releases reject the new table.

| Option | Purpose |
| --- | --- |
| `linear-feedback-enabled` | Enable the `submit_feedback` MCP tool. Defaults to `false`. |
| `linear-feedback-max-per-hour` | Limit reports per broker API key in a rolling hour. Accepts 1 to 1000. Defaults to 20. |
| `linear-feedback-api-key-secret` | Juju secret ID with an `api-key` field. Leave unset for local storage only. |
| `linear-feedback-team-id` | Linear team UUID. Required when you set the secret ID. |
| `linear-feedback-api-url` | GraphQL endpoint. Defaults to `https://api.linear.app/graphql`. |
| `linear-feedback-project-id` | Optional project UUID. |
| `linear-feedback-assignee-id` | Optional user UUID for the assignee. |
| `linear-feedback-label-ids` | JSON array of label UUIDs. Defaults to `[]`. |
| `linear-feedback-state-id` | Optional workflow state UUID. |

For local storage only, enable linear feedback with no Linear secret configured.
The broker stores each report in its private SQLite database.

```bash
MODEL=example-controller:operator/broker-host
APP=dwellir-juju-access-broker
juju config -m "$MODEL" "$APP" linear-feedback-enabled=true
```

To also create Linear issues, create a dedicated personal API key in Linear:

1. Open **Settings → Account → Security & Access → Personal API keys** at
   [linear.app/settings/account/security](https://linear.app/settings/account/security).
2. Select **Create and update issues** permission and restrict team access to
   the destination team. The broker only calls `issueCreate`.
3. Copy the key once. Keep it out of Git, Juju config, shell history, and logs.

Set `MODEL` to the broker model and `TEAM_ID` to the destination Linear team
UUID. This Bash example prompts for the key without putting it in shell history.
The Juju snap cannot read files under hidden home directories such as
`~/.config`, so it uses a temporary owner-only file directly under `$HOME`.
The file is removed after Juju stores the key as a model-owned secret.

```bash
(
  set -e
  MODEL=example-controller:operator/broker-host
  APP=dwellir-juju-access-broker
  TEAM_ID=REPLACE_WITH_LINEAR_TEAM_UUID
  KEY_FILE=$(mktemp -p "$HOME" broker-linear.XXXXXX)
  trap 'unlink "$KEY_FILE"' EXIT
  read -r -s -p 'Linear API key: ' LINEAR_KEY
  printf '\n'
  test -n "$LINEAR_KEY"
  printf '%s' "$LINEAR_KEY" > "$KEY_FILE"
  unset LINEAR_KEY

  SECRET_ID=$(juju add-secret -m "$MODEL" broker-linear "api-key#file=$KEY_FILE")
  juju grant-secret -m "$MODEL" "$SECRET_ID" "$APP"
  juju config -m "$MODEL" "$APP" \
    linear-feedback-enabled=true \
    linear-feedback-api-key-secret="$SECRET_ID" \
    linear-feedback-team-id="$TEAM_ID"
  juju run -m "$MODEL" "$APP/0" diagnose
)
```

The endpoint receives the API key and report text. Use a trusted HTTPS
endpoint and allow outbound access from the unit. For local tests, HTTP
works on `localhost` and `127.0.0.1`. Omit credentials, queries and fragments
from the URL. If delivery fails, the report remains in SQLite. `diagnose`
checks broker health; a `jab linear-feedback "test message"` call creates a
real Linear issue and verifies delivery. A create-only key rejects read-only
GraphQL probes such as `viewer` with `Invalid scope: read required`; that is
expected and does not test issue creation.

To rotate the key, update the same Juju secret. The broker reads the new key
on the next submission after reconciliation:

```bash
(
  set -e
  MODEL=example-controller:operator/broker-host
  KEY_FILE=$(mktemp -p "$HOME" broker-linear.XXXXXX)
  trap 'unlink "$KEY_FILE"' EXIT
  read -r -s -p 'Replacement Linear API key: ' LINEAR_KEY
  printf '\n'
  test -n "$LINEAR_KEY"
  printf '%s' "$LINEAR_KEY" > "$KEY_FILE"
  unset LINEAR_KEY
  juju update-secret -m "$MODEL" broker-linear "api-key#file=$KEY_FILE"
)
```

Reset the secret option to return to local storage only. Set
`linear-feedback-enabled=false` to disable the tool. Either change removes the
unit's key file on successful reconciliation. Disabling the tool preserves
the Linear options for the next time you enable it.

```bash
juju config -m "$MODEL" "$APP" --reset linear-feedback-api-key-secret
```

## Observability

Relate one `alloy-sub` subordinate to `machine-observability` and `juju-info`,
then relate its `send-loki-logs` and `send-remote-write` endpoints to COS Loki
and Prometheus-compatible remote-write offers. The charm declares its own
loopback `/metrics` scrape and `/var/log/dwellir-juju-access-broker/audit.jsonl`
source. Alloy ships the complete JSON audit events with Juju topology labels.
While the relation and collector are healthy, charm reconciliation preserves
Alloy's read access to the audit directory so the file tail does not restart.
Dashboard tables show the broker's UTC event time, which can differ from Loki
receipt time if an older file is replayed.
Audit log queries also filter by the broker event time and group repeated table
rows by audit sequence.
The log can contain free-text reasons and errors; restrict access in Loki.
The broker database and controller credentials stay private.
The dashboard separates verified grants, denied requests, and the complete
audit log. Its failed-attempt rate counts denied lease requests and invalid
bearer authentication; per-key and per-subject alerting is future work.

For a COS endpoint with private IP but unsuitable DNS on this one machine,
set `private-hostname` and `private-host-ip` together. The charm writes only a
marked `/etc/hosts` entry, preserving the TLS hostname. Recheck the mapping if
the COS machine is replaced. The bundled dashboard is provided through
`grafana-dashboard` and shows lease counts, audit event rates, and the full
audit stream.

For an existing deployment, see [Add a controller](ADDING_CONTROLLERS.md).

This Ubuntu 24.04 and 26.04 machine charm runs the
[Dwellir Juju Access Broker](https://github.com/dwellir-public/dwellir-juju-access-broker).
It stores dedicated controller logins in private files, starts the broker on
loopback, and exposes policy-bound Juju actions for model access leases.

## Deploy

Build the charm as described in [DEVELOPING.md](DEVELOPING.md).
Deploy to a dedicated model. The broker controller user needs `superuser` on
the target controller; it needs no separate target model grant. Create a
model-owned Juju secret containing:

| Key | Value |
| --- | --- |
| `username` | Broker's controller user, for example `access-broker` |
| `password` | Controller password |
| `controllers-yaml` | Minimal `controllers.yaml` with only the target controller |

Supply the password as a file, not a command argument. Replace the example
controller, model, and file paths below. Give the secret only to this charm.

```bash
MODEL=example-controller:operator/broker-host
juju add-secret -m "$MODEL" broker-account \
  username=access-broker \
  password#file=/private/path/controller.password \
  controllers-yaml#file=/private/path/controllers.yaml
```

Edit [policy.toml](policy.toml) to name real recipients and exact eligible
models. The example grants only `read` for at most five minutes on one model.
The charm adds its hosting model UUID to the deny list; the broker also denies
all `admin/*` models and controller models. The `policy` option starts empty
and must be supplied.

```bash
juju deploy -m "$MODEL" ./dwellir-juju-access-broker_ubuntu@26.04-amd64.charm \
  --base ubuntu@26.04 \
  --config controller-name=example-controller \
  --config controller-auth-secret=SECRET_ID \
  --config operator-subject=operator \
  --config policy="$(cat policy.toml)"
juju grant-secret -m "$MODEL" broker-account dwellir-juju-access-broker
juju status -m "$MODEL"
```

The charm installs the broker from PyPI. With `workload-version` empty, it
checks PyPI for the latest release during setup and on the first Juju
`update-status` event after each hour. Set an exact version to hold that release until
the config changes. The unit needs outbound HTTPS access to PyPI and its
package files. Use `apply-workload` after a charm refresh; ordinary config
changes reconcile automatically.

```bash
juju config -m "$MODEL" dwellir-juju-access-broker workload-version=0.1.2
juju status -m "$MODEL"
juju run -m "$MODEL" dwellir-juju-access-broker/0 diagnose
```

Clear the pin to follow the latest release again:

```bash
juju config -m "$MODEL" dwellir-juju-access-broker workload-version=
```

The charm stages installs
in a new virtual environment, checks the exact installed version, and restores
the previous environment if the new service fails its health check. Review
broker release notes and back up the broker database before changing versions.

Replace `SECRET_ID` with the URI returned by `juju add-secret`. The charm
creates an operator key on the unit; it never returns that key through Juju.
`operator-subject` names the broker policy identity for Juju actions, not a
Juju, Linux, or Grafana user. Its policy controls which grants those actions
may request. Direct MCP clients have separate keys and subjects. Restrict
action access to trusted operators of the hosting model. All actions share the
operator subject, so Juju action history identifies the individual invoker.

## Issue MCP access to an operator

The broker's local administrative CLI creates and revokes API keys. Remote MCP
clients can request model leases with a key; they cannot mint more keys. Add a
`[[subjects]]` entry to the policy for the operator's permitted Juju users,
controllers, models, roles, and maximum TTL. Give each operator or agent its
own named key. Several keys may use one subject when they need identical
permissions; a separate subject allows a narrower policy.

For example, add this subject to a reviewed copy of `policy.toml` and apply
it before creating the key:

```toml
[[subjects]]
name = "operator-alice"
allow_users = ["alice@external"]
deny_users = []
controllers = ["example-controller"]
model_patterns = ["example-controller:operator/example-model"]
roles = ["read"]
max_ttl_seconds = 300
allow_forever = false
```

```bash
MODEL=example-controller:operator/broker-host
juju config -m "$MODEL" dwellir-juju-access-broker policy=@policy.toml
```

After a private HTTPS proxy forwards `/mcp` to the unit's loopback port, set
the advertised URL. Keep the proxy private and require the broker bearer key.
The charm continues to listen only on `127.0.0.1`.

```bash
MODEL=example-controller:operator/broker-host
UNIT=dwellir-juju-access-broker/0
MCP_URL=https://broker.example.ts.net/mcp
juju config -m "$MODEL" dwellir-juju-access-broker resource-url="$MCP_URL"
```

Create a key on the unit. Its name must be unique among active keys; the
command prints its ID and file path, not its bearer value. The subject must
already exist in the applied policy.

```bash
KEY_FILE=/var/lib/dwellir-juju-access-broker/secrets/alice-laptop.token
juju ssh -m "$MODEL" "$UNIT" \
  "sudo -u access-broker -H /opt/dwellir-juju-access-broker/.venv/bin/dwellir-juju-access-broker --config /etc/dwellir-juju-access-broker/config.toml create-key --subject operator-alice --name alice-laptop --output $KEY_FILE"
install -d -m 700 "$HOME/.config/juju-access-broker"
(umask 077; juju ssh --pty=false -m "$MODEL" "$UNIT" "sudo cat $KEY_FILE" \
  > "$HOME/.config/juju-access-broker/alice-laptop.token")
juju ssh -m "$MODEL" "$UNIT" "sudo -u access-broker unlink $KEY_FILE"
```

Deliver the local owner-only token file to the operator through a secret
manager. They can then use the [broker client](https://github.com/dwellir-public/dwellir-juju-access-broker#use-the-client)
against `MCP_URL`, or configure an MCP client with the same HTTPS URL and
`Authorization: Bearer <key>`. Do not paste the key into a Juju action,
configuration, issue, or chat.

```bash
dwellir-juju-access-broker-client --url "$MCP_URL" \
  --token-file "$HOME/.config/juju-access-broker/alice-laptop.token" diagnose
```

List key metadata on the unit to find an ID and check use. The output shows
name, subject, creation, last successful authentication, and revocation time
in UTC; it does not show bearer values or hashes. Older keys appear as
`legacy-<key-id>`.

```bash
juju ssh -m "$MODEL" "$UNIT" \
  'sudo -u access-broker -H /opt/dwellir-juju-access-broker/.venv/bin/dwellir-juju-access-broker --config /etc/dwellir-juju-access-broker/config.toml list-keys'
```

To revoke a key, stop the broker, run `revoke-key --key-id KEY_ID` as the
`access-broker` OS user, then start the service. This prevents a request from
overlapping revocation. The command marks that key's leases for release and
reconciles them before returning. If the controller is unavailable, inspect
`diagnose` and the audit log until cleanup succeeds. Never distribute the
charm's own `charm-operator` key.

```bash
juju ssh -m "$MODEL" "$UNIT" 'sudo systemctl stop dwellir-juju-access-broker'
juju ssh -m "$MODEL" "$UNIT" \
  'sudo -u access-broker -H /opt/dwellir-juju-access-broker/.venv/bin/dwellir-juju-access-broker --config /etc/dwellir-juju-access-broker/config.toml revoke-key --key-id KEY_ID'
juju ssh -m "$MODEL" "$UNIT" 'sudo systemctl start dwellir-juju-access-broker'
```

Run the final `start` command even if revocation reports an error.

## Operator actions

```bash
juju run -m "$MODEL" dwellir-juju-access-broker/0 request-access \
  controller=example-controller recipient-user=example-user \
  model=operator/example-model role=read ttl=3m \
  reason='Investigate service issue'
juju run -m "$MODEL" dwellir-juju-access-broker/0 list-leases
juju run -m "$MODEL" dwellir-juju-access-broker/0 diagnose \
  controller=example-controller model=operator/example-model
juju run -m "$MODEL" dwellir-juju-access-broker/0 release-access \
  lease-id=LEASE_ID
```

`ttl` accepts positive whole durations such as `30s`, `5m`, `2h`, and `1d`.
The action result contains the lease ID and state. Releasing verifies Juju
revocation. Expiry is checked on the next broker sweep and can be delayed by a
controller outage; monitor `/healthz` and keep a manual revoke procedure.

The private audit logfile is
`/var/log/dwellir-juju-access-broker/audit.jsonl`; SQLite remains authoritative.
The `diagnose` action reports service, controller, model, lease and audit health.
After a charm refresh, run `apply-workload` to reconcile the PyPI workload.
Release active leases before removing the application, and back up the private
SQLite database. See [POLICY.md](POLICY.md) and [SECURITY.md](SECURITY.md).

Licensed under [Apache-2.0](LICENSE).
