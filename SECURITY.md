# Security

The charm runs the [broker](https://github.com/dwellir-public/dwellir-juju-access-broker)
under a dedicated Linux user and binds its MCP endpoint to loopback. Its
Juju controller login has `superuser` access; compromise of the unit or its
hosting model can expose that credential. Restrict host and model access,
encrypt persistent storage, and monitor the service and audit stream.

Each controller password enters through its own Juju secret and is written only
to a private file. Each controller has an isolated, named Juju client directory.
The old unnamed client and password files are removed only after the new client
is logged in and the broker is healthy. The locally generated
operator key never appears in Juju config
or action results. The charm adds its hosting model UUID to the deny list, and
the broker always denies controller models and protected users. All Juju
actions use one operator subject; correlate Juju action history with broker
audit events for individual attribution.

Additional MCP keys are issued through the host-only administrative CLI, one
named key per operator or agent. The key listing contains metadata and last
successful authentication time, never bearer values. Key creation and
revocation are not exposed as MCP tools. Revoke a key while the service is
stopped so in-flight requests cannot outlive revocation.

The service relies on a reachable controller to revoke expired grants.
Expiry is best-effort, so keep an emergency manual `juju revoke` path. The
unit downloads the broker and dependencies from PyPI over HTTPS. An empty
`workload-version` follows the latest release and can upgrade automatically
on a periodic check; set an exact version to hold a reviewed release. Review
[the broker security model](https://github.com/dwellir-public/dwellir-juju-access-broker/blob/main/SECURITY.md)
before widening policy or exposing MCP through a private HTTPS proxy.

Report vulnerabilities through the repository's private GitHub security
advisory channel. Do not put credentials or exploit details in public issues.
