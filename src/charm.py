"""Juju machine operator for the Dwellir Juju Access Broker."""

from __future__ import annotations

import json
import logging
import time
from uuid import uuid4

import ops
from charms.dwellir_observability.v0.machine_observability import (
    LogFileSource,
    MachineObservabilityPayload,
    MachineObservabilityProvider,
    MetricsEndpoint,
    SourceTopology,
)
from charms.grafana_k8s.v0.grafana_dashboard import GrafanaDashboardProvider
from ops.framework import StoredState

import workload

logger = logging.getLogger(__name__)
LATEST_CHECK_SECONDS = 3600


class AccessBrokerCharm(ops.CharmBase):
    """Install the broker and expose policy-bound Juju operator actions."""

    _stored = StoredState()

    def __init__(self, framework: ops.Framework):
        super().__init__(framework)
        self._stored.set_default(pending_refresh=False, last_version_check=0.0)
        self.observability = MachineObservabilityProvider(
            self, payload_factory=self._observability_payload
        )
        self.grafana_dashboards = GrafanaDashboardProvider(self)
        framework.observe(self.on.install, self._on_install)
        framework.observe(self.on.config_changed, self._on_config_changed)
        framework.observe(self.on.start, self._on_config_changed)
        framework.observe(self.on.secret_changed, self._on_secret_changed)
        framework.observe(self.on.upgrade_charm, self._on_upgrade_charm)
        framework.observe(self.on.update_status, self._on_update_status)
        relation_events = self.on["machine-observability"]
        framework.observe(relation_events.relation_joined, self._on_observability_changed)
        framework.observe(relation_events.relation_changed, self._on_observability_changed)
        framework.observe(relation_events.relation_broken, self._on_observability_changed)
        framework.observe(self.on.request_access_action, self._request_access)
        framework.observe(self.on.renew_access_action, self._renew_access)
        framework.observe(self.on.release_access_action, self._release_access)
        framework.observe(self.on.list_leases_action, self._list_leases)
        framework.observe(self.on.diagnose_action, self._diagnose)
        framework.observe(self.on.apply_workload_action, self._apply_workload)

    def _on_install(self, _: ops.InstallEvent) -> None:
        try:
            workload.prepare_host()
        except (OSError, RuntimeError) as exc:
            logger.exception("Broker host preparation failed")
            self.unit.status = ops.BlockedStatus(str(exc))

    def _on_upgrade_charm(self, _: ops.UpgradeCharmEvent) -> None:
        self._stored.pending_refresh = True
        logger.warning("Charm refreshed; use apply-workload action to apply pending broker changes")
        self.unit.status = ops.MaintenanceStatus("Charm refreshed; run apply-workload")

    def _on_config_changed(self, _: ops.EventBase) -> None:
        if self._stored.pending_refresh:
            self.unit.status = ops.MaintenanceStatus("Charm refreshed; run apply-workload")
            return
        self._reconcile()

    def _on_secret_changed(self, _: ops.SecretChangedEvent) -> None:
        if self._stored.pending_refresh:
            self.unit.status = ops.MaintenanceStatus("Charm refreshed; run apply-workload")
            return
        self._reconcile()

    def _apply_workload(self, event: ops.ActionEvent) -> None:
        self._stored.pending_refresh = False
        applied = self._reconcile()
        if applied:
            event.set_results({"status": "applied"})
        else:
            self._stored.pending_refresh = True
            event.fail(self.unit.status.message)

    def _observability_payload(self) -> MachineObservabilityPayload:
        return MachineObservabilityPayload(
            schema_version=3,
            charm_name=self.meta.name,
            source_topology=SourceTopology(
                model=self.model.name,
                model_uuid=self.model.uuid,
                application=self.app.name,
                unit=self.unit.name,
                charm_name=self.meta.name,
            ),
            metrics_endpoints=[
                MetricsEndpoint(targets=[f"localhost:{self.config['listen-port']}"])
            ],
            log_files=[
                LogFileSource(
                    include=[str(workload.LOGDIR / "audit.jsonl")],
                    attributes={"log_source": "audit"},
                )
            ],
        )

    def _audit_public_read(self) -> bool:
        related = bool(self.model.relations.get("machine-observability"))
        return related and workload.collector_ready()

    def _on_observability_changed(self, event: ops.EventBase) -> None:
        if isinstance(event, ops.RelationBrokenEvent):
            workload.set_audit_access(False)
            self._reconcile(audit_public_read=False)
        elif not self._stored.pending_refresh:
            self._reconcile()

    def _reconcile(self, *, audit_public_read: bool | None = None) -> bool:
        """Validate inputs, install the package, refresh login and start service."""
        controller = str(self.config["controller-name"])
        secret_id = str(self.config["controller-auth-secret"])
        policy = str(self.config["policy"])
        subject = str(self.config["operator-subject"])
        port = int(self.config["listen-port"])
        if audit_public_read is None:
            audit_public_read = self._audit_public_read()
        if not (controller and secret_id and policy and subject):
            self.unit.status = ops.BlockedStatus(
                "Set controller-name, controller-auth-secret, policy and operator-subject"
            )
            return False
        try:
            additional = workload.additional_secrets(
                str(self.config["additional-controller-auth-secrets"]), controller
            )
            credentials = []
            for name, auth_secret in [(controller, secret_id), *sorted(additional.items())]:
                auth = self.model.get_secret(id=auth_secret).get_content(refresh=True)
                credentials.append((name, *workload.validate_auth(auth, name)))
            username = credentials[0][1]
            config = workload.render_config(
                controller,
                username,
                policy,
                subject,
                port,
                self.model.uuid,
                str(self.config["resource-url"]),
                {name: login_user for name, login_user, _, _ in credentials[1:]},
                audit_public_read,
            )
            linear_key = None
            if self.config["linear-feedback-enabled"]:
                linear_secret = str(self.config.get("linear-feedback-api-key-secret") or "")
                config += workload.render_linear_feedback(
                    int(self.config["linear-feedback-max-per-hour"]),
                    self.config if linear_secret else None,
                )
                if linear_secret:
                    content = self.model.get_secret(id=linear_secret).get_content(refresh=True)
                    linear_key = workload.linear_api_key(content)
            workload.prepare_host(audit_public_read=audit_public_read)
            workload.set_private_host(
                str(self.config["private-hostname"]), str(self.config["private-host-ip"])
            )
            requested_version = str(self.config["workload-version"]).strip()
            version = requested_version or workload.latest_version()
            try:
                workload.install_pypi(version, port, force=not workload.healthy(port))
            except (OSError, RuntimeError) as exc:
                if requested_version or not workload.healthy(port):
                    raise
                logger.warning("Latest broker upgrade failed: %s", exc)
                self.unit.status = ops.ActiveStatus("Broker healthy; latest upgrade failed")
                return False
            for name, login_user, password, controllers_yaml in credentials:
                profile, password_file = workload.controller_paths(name)
                workload.write_private(profile / "controllers.yaml", controllers_yaml)
                workload.write_private(password_file, password + "\n")
                workload.login(name, login_user, password, profile)
            subject_file = workload.DATA / "operator-subject"
            if subject_file.exists() and subject_file.read_text().strip() != subject:
                raise ValueError("operator-subject cannot change without a key rotation")
            candidate = workload.CONFIG.with_suffix(".candidate")
            changed = not workload.CONFIG.exists() or workload.CONFIG.read_text() != config
            workload.write_private(candidate, config)
            validate = (
                "from pathlib import Path; "
                "from dwellir_juju_access_broker.config import load_config; "
                "import sys; load_config(Path(sys.argv[1]))"
            )
            workload.run(
                [
                    str(workload.VENV / "bin/python"),
                    "-c",
                    validate,
                    str(candidate),
                ],
                user=workload.USER,
            )
            # Neither process may read a key intended for the other endpoint.
            if changed or linear_key is None:
                workload.LINEAR_KEY.unlink(missing_ok=True)
            restart_marker = workload.restart_marker()
            if changed:
                workload.write_private(restart_marker, "")
                candidate.replace(workload.CONFIG)
            else:
                candidate.unlink()
            workload.broker_cli("init-db")
            workload.ensure_operator_key(subject)
            workload.write_private(subject_file, subject + "\n")
            workload.install_unit(controller)
            if restart_marker.exists() or not workload.healthy(port):
                workload.run(["systemctl", "restart", workload.SERVICE])
            if linear_key is not None:
                workload.write_private(workload.LINEAR_KEY, linear_key + "\n")
            restart_marker.unlink(missing_ok=True)
            for _ in range(10):
                if workload.healthy(port):
                    break
                time.sleep(1)
            if not workload.healthy(port):
                self.unit.status = ops.WaitingStatus("Broker starting or reconciliation unhealthy")
                return False
            workload.set_audit_access(audit_public_read)
            workload.retire_legacy_client()
            self.unit.status = ops.ActiveStatus("Broker healthy on loopback")
            if not requested_version:
                self._stored.last_version_check = time.time()
            return True
        except workload.PyPIUnavailable:
            logger.warning("Could not check the latest broker release on PyPI")
            if workload.healthy(port):
                self.unit.status = ops.ActiveStatus("Broker healthy; PyPI lookup unavailable")
            else:
                self.unit.status = ops.WaitingStatus("PyPI lookup unavailable")
            return False
        except (ops.ModelError, OSError, RuntimeError, ValueError, KeyError) as exc:
            logger.exception("Broker reconciliation failed")
            self.unit.status = ops.BlockedStatus(str(exc)[:160])
            return False

    def _on_update_status(self, _: ops.UpdateStatusEvent) -> None:
        if self._stored.pending_refresh:
            self.unit.status = ops.MaintenanceStatus("Charm refreshed; run apply-workload")
        elif workload.restart_marker().exists() or (
            self._audit_public_read() != self._configured_audit_public_read()
        ):
            self._reconcile()
        elif (
            not str(self.config["workload-version"]).strip()
            and time.time() - self._stored.last_version_check >= LATEST_CHECK_SECONDS
        ):
            self._stored.last_version_check = time.time()
            self._reconcile()
        elif workload.healthy(int(self.config["listen-port"])):
            self.unit.status = ops.ActiveStatus("Broker healthy on loopback")
        elif isinstance(self.unit.status, ops.ActiveStatus):
            self.unit.status = ops.WaitingStatus("Broker unavailable or reconciliation unhealthy")

    def _configured_audit_public_read(self) -> bool:
        if not workload.CONFIG.exists():
            return False
        return "audit_public_read = true" in workload.CONFIG.read_text()

    def _tool_action(self, event: ops.ActionEvent, tool: str, arguments: dict) -> None:
        if not isinstance(self.unit.status, ops.ActiveStatus):
            event.fail("Broker is not healthy")
            return
        try:
            result = workload.call_tool(tool, arguments, int(self.config["listen-port"]))
            event.set_results({"result": json.dumps(result, sort_keys=True)})
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            event.fail(str(exc)[:200])

    def _request_access(self, event: ops.ActionEvent) -> None:
        params = event.params
        self._tool_action(
            event,
            "request_access",
            {
                "controller": params["controller"],
                "recipient_user": params["recipient-user"],
                "model": params["model"],
                "role": params["role"],
                "ttl": params["ttl"],
                "reason": params["reason"],
                "request_id": params.get("request-id") or uuid4().hex,
            },
        )

    def _renew_access(self, event: ops.ActionEvent) -> None:
        self._tool_action(
            event,
            "renew_access",
            {"lease_id": event.params["lease-id"], "ttl": event.params["ttl"]},
        )

    def _release_access(self, event: ops.ActionEvent) -> None:
        self._tool_action(event, "release_access", {"lease_id": event.params["lease-id"]})

    def _list_leases(self, event: ops.ActionEvent) -> None:
        self._tool_action(event, "my_leases", {})

    def _diagnose(self, event: ops.ActionEvent) -> None:
        """Return service and broker diagnostics even when the unit is degraded."""
        port = int(self.config["listen-port"])
        result: dict = {
            "service": workload.service_state(),
            "health_endpoint": "ok" if workload.healthy(port) else "degraded",
        }
        try:
            result["broker"] = workload.call_tool(
                "diagnostics",
                {"controller": event.params.get("controller"), "model": event.params.get("model")},
                port,
            )
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            result["broker_error"] = str(exc)[:200]
        event.set_results({"result": json.dumps(result, sort_keys=True)})


if __name__ == "__main__":
    ops.main(AccessBrokerCharm)
