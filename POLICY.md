# Broker policy

The charm's `policy` option accepts TOML with `[blacklist]` and `[[subjects]]`
only. Edit the restricted [example](policy.toml) for your controller. The charm
generates server and credential settings separately; do not put secrets in
policy text.

`blacklist.names` contains controller-qualified `controller:owner/model` glob
patterns. `blacklist.uuids` contains exact model UUIDs. The broker always
denies each controller's `admin/controller` model, and the charm adds its own
hosting model UUID. A policy cannot override either protection.

Each subject represents one requester/API key. `allow_users` lists exact
recipient Juju users or `["*"]` for all registered controller users;
`deny_users` overrides it. The broker's own login, Juju `admin`, and
`everyone@external` are always protected. Recipients must have controller
login access. `controllers` lists aliases; `model_patterns` lists eligible
controller-qualified model globs; `roles` lists allowed `read`, `write`, or
`admin` model grants. Prefer exact models and users for production.

`max_ttl_seconds` caps finite leases at no more than one day.
`allow_forever = true` permits indefinite leases through direct MCP requests;
the charm action always requests a finite TTL. Several subjects can lease
the same recipient and model; the broker keeps the highest active role.

The `operator-subject` charm option selects one subject for all Juju actions.
Anyone who can run those actions in the hosting model can use that subject's
policy. The broker audit records the shared subject and key ID; Juju action
history identifies the action invoker. Give hosting-model action access only
to trusted operators. The broker login itself needs controller `superuser`;
it needs no separate model grant.

Apply a reviewed policy file to an explicitly selected model:

```bash
MODEL=example-controller:operator/broker-host
juju config -m "$MODEL" dwellir-juju-access-broker policy=@policy.toml
juju status -m "$MODEL"
```

A policy change can release leases that are no longer authorized. Inspect
`diagnose`, audit events, and Juju model users after changing it. The charm
rejects unknown policy fields so a misspelled deny rule cannot be ignored.
