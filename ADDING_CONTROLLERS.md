# Add a controller to an existing broker

The charm keeps its first controller in `controller-name` and
`controller-auth-secret`. Add further controllers through
`additional-controller-auth-secrets`, a JSON object mapping each controller
alias to a Juju secret ID. Each controller gets its own Juju client directory
and password file, named after the controller. Existing leases and keys stay
in place. Upgrading an older deployment recreates the first controller's client
to the named layout after the new login and broker health checks pass.

## 1. Check connectivity and the controller login

From the broker machine, confirm TCP access to **every** Juju API address the
controller advertises on port `17070`. A successful connection to one DNS name
is insufficient: Juju refreshes its client address list after login. If a
private address is advertised, route it to the broker or make the controller
advertise a reachable address. Do not change the controller's internal API
addresses just to satisfy this check.

Create a dedicated broker user on the target controller with controller
`superuser` access. It needs no separate model grant. Confirm its exact name
with `juju show-user -c CONTROLLER access-broker`. Keep its password in an
owner-only file outside Git.

## 2. Create and grant a model-owned secret

Export **only the new controller** from a trusted Juju client. The following
creates a minimal `controllers.yaml` (JSON is valid YAML) without exporting
account cookies or cloud credentials:

```bash
CONTROLLER=example-controller
MODEL=hosting-controller:owner/broker-model
umask 077
mkdir -p "$HOME/juju-access-broker-setup"
python3 - "$CONTROLLER" "$HOME/juju-access-broker-setup" <<'PY'
import json
import pathlib
import subprocess
import sys

name, directory = sys.argv[1:]
source = json.loads(subprocess.check_output(["juju", "controllers", "--format", "json"]))
entry = source["controllers"][name]
controller = {key: entry[key] for key in ("uuid", "api-endpoints", "ca-cert")}
output = {"controllers": {name: controller}, "current-controller": name}
(pathlib.Path(directory) / "controllers.yaml").write_text(json.dumps(output))
PY
```

Inspect the exported endpoints and verify they are reachable from the broker
machine. Then create a secret in the **broker's hosting model**. Supply the
password from a file, never a command argument:

```bash
juju add-secret -m "$MODEL" broker-example-controller \
  username=access-broker \
  password#file=/private/path/to/controller.password \
  controllers-yaml#file="$HOME/juju-access-broker-setup/controllers.yaml"
juju grant-secret -m "$MODEL" broker-example-controller dwellir-juju-access-broker
```

Record the returned `secret:...` ID. Delete the temporary controller export
after the charm has reconciled; it contains the controller CA and addresses,
though no account password.

Keep the temporary export in a non-hidden directory under your home directory:
strictly confined Juju snap clients may be unable to read a custom `.local`
directory for `key#file`.

## 3. Add the controller without replacing existing entries

If the deployed charm predates `additional-controller-auth-secrets`, refresh
it and run `juju run -m "$MODEL" dwellir-juju-access-broker/0 apply-workload`
before setting the new option. The refresh waits for this action.

Read the current setting first. Build the new JSON object with all existing
additional controllers plus the new one; setting the option replaces the
whole object. The first controller remains in the two original options.

```bash
juju config -m "$MODEL" dwellir-juju-access-broker additional-controller-auth-secrets
juju config -m "$MODEL" dwellir-juju-access-broker \
  additional-controller-auth-secrets='{"example-controller":"secret:REPLACE_WITH_ID"}'
juju status -m "$MODEL"
```

The charm validates each secret, writes an isolated client profile, logs in,
validates the combined broker config and restarts the service.

## 4. Extend policy and verify

Add the new controller to the appropriate policy subject's `controllers` and
`model_patterns`. Keep `admin/controller` denied. Use a separate subject and
key when an agent needs narrower roles or models than the Juju action's
`operator-subject`. For example:

```toml
[[subjects]]
name = "agent-reader"
allow_users = ["agent-reader"]
deny_users = []
controllers = ["example-controller"]
model_patterns = ["example-controller:owner/*"]
roles = ["read"]
max_ttl_seconds = 300
allow_forever = false
```

Apply the **complete** policy, retaining existing subjects and deny entries:

```bash
juju config -m "$MODEL" dwellir-juju-access-broker policy=@/private/path/policy.toml
juju run -m "$MODEL" dwellir-juju-access-broker/0 diagnose controller=example-controller
```

The `diagnose` action uses `operator-subject`; it can inspect the new controller
only if that subject's policy includes it. Otherwise check the isolated Juju
client directly as `access-broker` on the unit, or use a key for the new subject
to call MCP `diagnostics`. Revoke a temporary MCP key with the local broker CLI
while the broker service is stopped, then restart it. Verify the old controller
and the broker health endpoint too. Test a lease only against an isolated model
where the recipient has no standing grant: the broker refuses to take over
access granted outside its own lease records.

Do not remove a controller while it has active leases. Release or expire them
and verify the audit log before removing its config and secret grant.
