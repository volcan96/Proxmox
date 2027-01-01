#!/usr/bin/env python3
"""Extracted Melodious and Arcane HTTP route handlers for the Web UI server.

This module is mixed into ``StatusHandler`` in ``web-ui/server.py`` as a first
modularization slice.  It resolves ``server`` module globals dynamically via
``sys.modules[type(self).__module__]`` so existing tests that dynamically load
``web-ui/server.py`` and monkeypatch attributes on it continue to work without
modification.
"""

from __future__ import annotations

from http import HTTPStatus
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from urllib.parse import parse_qs


class _ModuleGlobalsProxy:
    """Attribute proxy over a module's live ``__dict__``."""

    def __init__(self, mapping: dict):
        self._mapping = mapping

    def __getattr__(self, name: str):
        try:
            return self._mapping[name]
        except KeyError as error:
            raise AttributeError(name) from error


class IntegrationRoutesMixin:
    """Route handler mixin for Melodious Hub and Arcane Docker integrations."""

    def _server_module(self):
        mapping = getattr(type(self), "_server_module_globals", None)
        if isinstance(mapping, dict):
            return _ModuleGlobalsProxy(mapping)
        return sys.modules[type(self).__module__]

    def _require_melodious_mod(self):
        srv = self._server_module()
        mod = getattr(srv, "melodious_mod", None)
        if mod is None:
            self.send_json(
                srv.error_payload(
                    "MELODIOUS_MODULE_MISSING",
                    "Melodious integration is unavailable because web-ui/melodious_hubs.py could not be loaded. "
                    "Restore the file or re-run install.sh, then restart ultimate-updater-web.service.",
                ),
                HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return None
        return mod

    def _require_arcane_mod(self):
        srv = self._server_module()
        mod = getattr(srv, "arcane_mod", None)
        if mod is None:
            self.send_json(
                srv.error_payload(
                    "ARCANE_MODULE_MISSING",
                    "Arcane integration is unavailable because web-ui/arcane_client.py could not be loaded. "
                    "Restore the file or re-run install.sh, then restart ultimate-updater-web.service.",
                ),
                HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return None
        return mod

    def _melodious_paths(self):
        srv = self._server_module()
        config = Path(getattr(self.server, "config_file", srv.DEFAULT_ARCANE_CONFIG_FILE)).parent / "melodious.json"
        state = Path(getattr(self.server, "jobs_dir", srv.DEFAULT_JOBS_DIR)).parent / "melodious"
        return config, state

    def handle_melodious_get(self, parts, query):
        srv = self._server_module()
        melodious_mod = self._require_melodious_mod()
        if melodious_mod is None:
            return
        config, state = self._melodious_paths()
        try:
            if parts == ["api", "melodious"]:
                force = parse_qs(query).get("force", ["0"])[0] == "1"
                self.send_json({**melodious_mod.summary(config, force=force), "jobs": melodious_mod.list_jobs(state)})
            elif parts == ["api", "melodious", "ssh-setup.sh"]:
                script = melodious_mod.build_ssh_setup_script(
                    config,
                    server_host=self.headers.get("Host") or socket.gethostname(),
                )
                self.send_attachment(
                    script.encode("utf-8"),
                    "porkmox-melodious-ssh-setup.sh",
                    content_type="text/x-shellscript; charset=utf-8",
                )
            elif parts == ["api", "melodious", "jobs"]:
                self.send_json({"jobs": melodious_mod.list_jobs(state)})
            elif len(parts) == 5 and parts[2] == "jobs" and parts[4] == "log":
                self.send_json({"log": melodious_mod.job_log(state, parts[3])})
            else:
                self.send_json(srv.error_payload("NOT_FOUND", "Not found."), HTTPStatus.NOT_FOUND)
        except melodious_mod.MelodiousError as error:
            self.send_json(srv.error_payload("MELODIOUS_UNAVAILABLE", str(error)), HTTPStatus.UNPROCESSABLE_ENTITY)
        except OSError:
            self.send_json(srv.error_payload("MELODIOUS_UNAVAILABLE", "Melodious data is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)

    def handle_melodious_post(self, action, payload):
        srv = self._server_module()
        melodious_mod = self._require_melodious_mod()
        if melodious_mod is None:
            return
        config, state = self._melodious_paths()
        payload = payload if isinstance(payload, dict) else {}
        try:
            if action == "hubs":
                self.send_json({"hubs": melodious_mod.save_hubs(config, payload.get("hubs"))})
            elif action == "key":
                self.send_json({"public_key": melodious_mod.create_key(config)})
            elif action == "update":
                force = payload.get("force") is True
                allow_in_use = (payload.get("allow_in_use") is True) or force
                job = melodious_mod.start_job(
                    config,
                    state,
                    payload.get("hubs"),
                    allow_in_use=allow_in_use,
                    force=force,
                )
                self.send_json({"job": job}, HTTPStatus.ACCEPTED)
            else:
                self.send_json(srv.error_payload("NOT_FOUND", "Not found."), HTTPStatus.NOT_FOUND)
        except melodious_mod.MelodiousError as error:
            self.send_json(srv.error_payload("MELODIOUS_REJECTED", str(error)), HTTPStatus.UNPROCESSABLE_ENTITY)
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(srv.error_payload("MELODIOUS_FAILED", "The Melodious request could not be completed."), HTTPStatus.BAD_GATEWAY)

    def _arcane_config_path(self):
        srv = self._server_module()
        path = getattr(self.server, "arcane_config_file", None)
        if path is None:
            env_path = os.environ.get("UU_ARCANE_CONFIG_FILE", "").strip()
            path = Path(env_path) if env_path else (getattr(self.server, "config_file", srv.DEFAULT_CONFIG_FILE).parent / "arcane.conf")
        return Path(path)

    def _arcane_status_targets(self):
        try:
            with self.server.status_file.open(encoding="utf-8") as source:
                data = json.load(source)
            return data.get("targets") if isinstance(data, dict) and isinstance(data.get("targets"), list) else []
        except (OSError, UnicodeError, json.JSONDecodeError):
            return []

    def handle_arcane_config_get(self):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        view = arcane_mod.public_config_view(cfg)
        resources = srv.proxmox_inventory_snapshot() or []
        status_targets = self._arcane_status_targets()
        available_targets = []
        seen = set()
        for res in resources:
            if not isinstance(res, dict):
                continue
            rtype = str(res.get("type") or "")
            if rtype in {"lxc", "qemu"} and not res.get("template") and res.get("vmid") is not None:
                tid = str(res["vmid"])
                if tid not in seen:
                    seen.add(tid)
                    available_targets.append({
                        "id": tid,
                        "name": str(res.get("name") or tid),
                        "type": "lxc" if rtype == "lxc" else "vm",
                        "node": str(res.get("node") or ""),
                    })
            elif rtype == "node" and res.get("node"):
                tid = f"host:{res['node']}"
                if tid not in seen:
                    seen.add(tid)
                    available_targets.append({
                        "id": tid,
                        "name": str(res["node"]),
                        "type": "host",
                        "node": str(res["node"]),
                    })
        for rec in status_targets:
            if not isinstance(rec, dict):
                continue
            tid = str(rec.get("id") or "")
            if tid and tid not in seen:
                seen.add(tid)
                available_targets.append({
                    "id": tid,
                    "name": str(rec.get("name") or tid),
                    "type": str(rec.get("type") or "unknown"),
                    "node": str(rec.get("node") or ""),
                })
        view["available_targets"] = available_targets
        self.send_json(view)

    def handle_arcane_config_save(self, payload):
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        if not isinstance(payload, dict):
            raise arcane_mod.ArcaneConfigError("Invalid Arcane configuration payload.")
        saved = arcane_mod.save_config(self._arcane_config_path(), payload)
        view = arcane_mod.public_config_view(saved)
        view["message"] = "Arcane configuration saved (mode 0600)."
        self.send_json(view)

    def handle_arcane_test(self, payload):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        test_url = str((payload or {}).get("url") or cfg.get("url") or "").strip()
        test_port = (
            payload.get("port")
            if isinstance(payload, dict) and "port" in payload
            else cfg.get("port")
        )
        test_key = str((payload or {}).get("api_key") or "").strip() or str(cfg.get("api_key") or "")
        verify_tls = (
            arcane_mod._parse_bool(payload.get("verify_tls"), True)
            if isinstance(payload, dict) and "verify_tls" in payload
            else bool(cfg.get("verify_tls", True))
        )
        client = arcane_mod.ArcaneClient(test_url, test_key, verify_tls=verify_tls, port=test_port)
        agents = client.list_agents(force=True)
        try:
            permissions = client.get_permissions(force=True)
        except arcane_mod.ArcaneAPIError:
            permissions = []
        resources = srv.proxmox_inventory_snapshot() or []
        suggestions = arcane_mod.suggest_agent_mappings(agents, resources, self._arcane_status_targets())
        self.send_json({
            "ok": True,
            "url": client.base_url,
            "api_mode": client._resource_prefix,
            "agents_count": len(agents),
            "agents": suggestions,
            "permissions": permissions,
            "message": f"Connected to Arcane Manager at {client.base_url} ({len(agents)} agent{'s' if len(agents) != 1 else ''} discovered).",
        })

    def _arcane_job_manager(self):
        srv = self._server_module()
        manager = getattr(self.server, "arcane_jobs", None)
        if manager is None:
            arcane_mod = getattr(srv, "arcane_mod", None)
            if arcane_mod is None:
                return None
            jobs_dir = Path(getattr(self.server, "jobs_dir", srv.DEFAULT_JOBS_DIR))
            manager = arcane_mod.ArcaneJobManager(jobs_dir / "arcane")
            self.server.arcane_jobs = manager
        return manager

    def _arcane_ignores_path(self):
        srv = self._server_module()
        arcane_mod = getattr(srv, "arcane_mod", None)
        if arcane_mod is None:
            return self._arcane_config_path().parent / "arcane-cve-ignores.json"
        return arcane_mod.cve_ignores_path(self._arcane_config_path())

    def handle_arcane_ignores_get(self):
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        rules = arcane_mod.load_cve_ignores(self._arcane_ignores_path())
        self.send_json({"ok": True, "rules": rules})

    def handle_arcane_ignores_add(self, payload):
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        if not isinstance(payload, dict):
            raise arcane_mod.ArcaneConfigError("Invalid CVE acknowledgement payload.")
        rule, rules = arcane_mod.add_cve_ignore_rule(self._arcane_ignores_path(), payload)
        self.send_json({
            "ok": True,
            "rule": rule,
            "rules": rules,
            "message": "Acknowledged — PorkMox will automatically reopen this alert if a fix version, upstream image update, or new CVE arrives.",
        })

    def handle_arcane_ignores_remove(self, payload):
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        if not isinstance(payload, dict):
            raise arcane_mod.ArcaneConfigError("Invalid remove payload.")
        rid = str(payload.get("id") or payload.get("rule_id") or "").strip()
        removed, rules = arcane_mod.remove_cve_ignore_rule(self._arcane_ignores_path(), rid)
        self.send_json({
            "ok": True,
            "removed": removed,
            "rules": rules,
            "message": "Acknowledgement removed." if removed else "Acknowledgement rule was already removed.",
        })

    def handle_arcane_summary_get(self, force=False):
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        ignore_rules = arcane_mod.load_cve_ignores(self._arcane_ignores_path())
        if not cfg.get("enabled"):
            self.send_json({"enabled": False, "configured": False, "agents": [], "targets": {}, "totals": {}, "cve_ignores": ignore_rules})
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json({
                "enabled": True,
                "configured": False,
                "agents": [],
                "targets": {},
                "totals": {},
                "cve_ignores": ignore_rules,
                "error": "Arcane Manager URL and API key must be configured above.",
            })
            return
        client = arcane_mod.ArcaneClient.from_config(cfg)
        try:
            summary = client.summarize_mapped_targets(cfg, force=force, ignore_rules=ignore_rules)
        except Exception as error:
            self.send_json({
                "enabled": True,
                "configured": True,
                "url": client.base_url,
                "agents": [],
                "targets": {},
                "totals": {},
                "cve_ignores": ignore_rules,
                "error": str(error) or "Could not reach Arcane Manager.",
            })
            return
        # Keep status.json docker blocks fresh for API v1 / Home Assistant & notifications
        for tid, info in summary.get("targets", {}).items():
            try:
                arcane_mod.record_docker_status(self.server.status_file, tid, info)
            except OSError:
                pass
        self.send_json(summary)

    def handle_arcane_check_target(self, target_id):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(srv.error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        canonical = str(target_id).removeprefix("guest:")
        agent_id = (cfg.get("mappings") or {}).get(canonical)
        if not agent_id:
            self.send_json(srv.error_payload("ARCANE_NOT_MAPPED", "That target is not mapped to an Arcane agent."), HTTPStatus.NOT_FOUND)
            return
        session = self.current_session()
        initiator = session.get("user", "webui") if isinstance(session, dict) else "webui"
        client = arcane_mod.ArcaneClient.from_config(cfg)
        agents = {str(a.get("id")): a for a in client.list_agents(force=True)}
        check_res = client.check_agent_updates(agent_id, initiator=initiator)
        summary = client.summarize_agent(agent_id, agents.get(agent_id), force=True)
        arcane_mod.record_docker_status(self.server.status_file, canonical, summary)
        self.send_json({
            "target": canonical,
            "docker": summary,
            "check": check_res,
            "message": f"Docker image check completed ({summary['updates_available']} update(s) available).",
        })

    def handle_arcane_job_run(self, payload):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(srv.error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(srv.error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(srv.error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        action = str(payload.get("action") or "").strip().lower()
        if action not in arcane_mod.ARCANE_JOB_ACTIONS:
            self.send_json(srv.error_payload("INVALID_ACTION", "Action must be check, update, scan, patch, rebuild, remediate, or prune."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        raw_agents = payload.get("agent_ids")
        agent_names = payload.get("agent_names") if isinstance(payload.get("agent_names"), dict) else {}
        if raw_agents == "all" or raw_agents is None or (isinstance(raw_agents, list) and not raw_agents):
            client = arcane_mod.ArcaneClient.from_config(cfg)
            discovered = client.list_agents(force=True)
            agent_ids = [str(a.get("id")) for a in discovered if a.get("id") is not None]
            for a in discovered:
                aid = str(a.get("id") or "")
                if aid and aid not in agent_names:
                    agent_names[aid] = str(a.get("name") or aid)
        elif isinstance(raw_agents, list):
            agent_ids = []
            seen = set()
            for item in raw_agents:
                aid = str(item or "").strip()
                if aid and aid not in seen:
                    seen.add(aid)
                    agent_ids.append(aid)
        else:
            self.send_json(srv.error_payload("INVALID_AGENTS", "agent_ids must be a list of Arcane agent IDs or 'all'."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not agent_ids:
            self.send_json(srv.error_payload("NO_ARCANE_AGENTS", "No Arcane agents were found to run this action on."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        project_backup = payload.get("project_backup", "auto")
        if not isinstance(project_backup, bool):
            project_backup = "auto"
        bypass_security_gate = bool(payload.get("bypass_security_gate") is True)
        no_cache = payload.get("no_cache", True) is not False
        pull = payload.get("pull", True) is not False
        target_specs_by_agent = {}
        if action in ("update", "rebuild", "remediate"):
            mappings = cfg.get("mappings") or {}
            agent_to_target = {str(aid).strip(): str(tid) for tid, aid in mappings.items() if str(aid or "").strip()}
            for aid in agent_ids:
                mapped_tid = agent_to_target.get(aid)
                if not mapped_tid:
                    continue
                try:
                    target_specs_by_agent[aid] = self._resolve_arcane_target_transport(mapped_tid)
                except Exception:
                    pass
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        manager = self._arcane_job_manager()
        job = manager.start_job(
            cfg,
            action=action,
            agent_ids=agent_ids,
            agent_names=agent_names,
            initiator=initiator,
            project_backup=project_backup,
            bypass_security_gate=bypass_security_gate,
            no_cache=no_cache,
            pull=pull,
            target_specs_by_agent=target_specs_by_agent,
            status_file=self.server.status_file,
        )
        self.send_json({
            "job": job,
            "message": f"Started Arcane {job.get('action_label', action)} for {job.get('target_summary', f'{len(agent_ids)} agent(s)')}.",
        }, HTTPStatus.ACCEPTED)

    def handle_arcane_job_log(self, job_id):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        manager = self._arcane_job_manager()
        if arcane_mod.ARCANE_JOB_ID_RE.fullmatch(job_id):
            text = manager.read_log(job_id, tail_lines=500)
            if text is None:
                self.send_json(srv.error_payload("JOB_LOG_UNAVAILABLE", "The requested Arcane job log is not available."), HTTPStatus.NOT_FOUND)
                return
            self.send_json({"id": job_id, "unit": job_id, "log": srv.strip_ansi(text)})
            return
        if srv.JOB_RE.fullmatch(job_id) and "arcane" in job_id:
            try:
                local_log = self.read_local_job_log(job_id, tail_lines=500)
                if local_log.strip():
                    self.send_json({"id": job_id, "unit": job_id, "log": srv.strip_ansi(local_log)})
                    return
                result = self.run_command(["journalctl", "-u", job_id, "-n", "500", "--no-pager", "-o", "cat"], timeout=15, encoding="utf-8")
                if result.returncode == 0 and result.stdout:
                    self.send_json({"id": job_id, "unit": job_id, "log": srv.strip_ansi(result.stdout)})
                    return
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                pass
        self.send_json(srv.error_payload("JOB_LOG_UNAVAILABLE", "The requested Arcane job log is not available."), HTTPStatus.NOT_FOUND)

    def handle_arcane_job_download(self, job_id):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        manager = self._arcane_job_manager()
        if arcane_mod.ARCANE_JOB_ID_RE.fullmatch(job_id):
            text = manager.read_log(job_id, tail_lines=None)
            if text is None:
                self.send_json(srv.error_payload("JOB_LOG_UNAVAILABLE", "Full log is no longer available."), HTTPStatus.NOT_FOUND)
                return
            self.send_attachment(srv.strip_ansi(text).encode("utf-8"), f"porkmox-{job_id}.log")
            return
        if srv.JOB_RE.fullmatch(job_id) and "arcane" in job_id:
            try:
                local_log = self.read_local_job_log(job_id, tail_lines=None)
                if local_log.strip():
                    self.send_attachment(srv.strip_ansi(local_log).encode("utf-8"), f"ultimate-updater-{job_id}.log")
                    return
                result = self.run_command(["journalctl", "-u", job_id, "--no-pager", "-o", "cat"], timeout=60, encoding="utf-8")
                if result.returncode == 0 and result.stdout:
                    self.send_attachment(srv.strip_ansi(result.stdout).encode("utf-8"), f"ultimate-updater-{job_id}.log")
                    return
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                pass
        self.send_json(srv.error_payload("JOB_LOG_UNAVAILABLE", "Full log is no longer available."), HTTPStatus.NOT_FOUND)

    def handle_arcane_job_cancel(self, job_id):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        manager = self._arcane_job_manager()
        if arcane_mod.ARCANE_JOB_ID_RE.fullmatch(job_id):
            job = manager.cancel_job(job_id)
            if not job:
                self.send_json(srv.error_payload("JOB_NOT_FOUND", "That Arcane job does not exist."), HTTPStatus.NOT_FOUND)
                return
            self.send_json({"job": job, "message": f"Cancellation requested for {job_id}."})
            return
        if srv.JOB_RE.fullmatch(job_id) and "arcane" in job_id:
            result = self.run_command([str(self.server.job_runner), "cancel", job_id], timeout=15)
            if result.returncode == 0:
                self.send_json({"id": job_id, "message": f"Stopped {job_id}."})
                return
        self.send_json(srv.error_payload("JOB_NOT_FOUND", "That Arcane job does not exist."), HTTPStatus.NOT_FOUND)

    def handle_arcane_jobs_clear(self, payload):
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        include_running = bool(isinstance(payload, dict) and payload.get("include_running") is True)
        manager = self._arcane_job_manager()
        result = manager.clear_jobs(include_running=include_running)
        self.send_json(result)

    def _resolve_arcane_target_transport(self, target_id):
        srv = self._server_module()
        canonical = str(target_id or "").strip().removeprefix("guest:")
        if not canonical:
            raise ValueError("Select a Proxmox container, VM, host, or external target first.")
        target = self.reboot_target_record(canonical)
        if not target:
            for res in (srv.proxmox_inventory_snapshot() or []):
                if not isinstance(res, dict):
                    continue
                rtype = str(res.get("type") or "")
                if rtype in {"lxc", "qemu"} and not res.get("template") and str(res.get("vmid") or "") == canonical:
                    target = {
                        "id": canonical,
                        "name": str(res.get("name") or canonical),
                        "type": "lxc" if rtype == "lxc" else "vm",
                        "node": str(res.get("node") or ""),
                    }
                    break
                if rtype == "node" and f"host:{res.get('node')}" == canonical:
                    target = {
                        "id": canonical,
                        "name": str(res.get("node") or canonical),
                        "type": "host",
                        "node": str(res.get("node") or ""),
                    }
                    break
        if not target:
            raise ValueError(f"Target '{canonical}' was not found in Proxmox or External inventory.")
        kind = str(target.get("type") or "")
        if kind not in {"host", "lxc", "vm", "external"}:
            raise ValueError("Automated Arcane agent installation is only supported on Linux LXCs, VMs, hosts, and external targets.")
        os_hint = " ".join(str(target.get(key) or "") for key in ("os", "os_display", "os_detail_display", "updater"))
        if re.search(r"windows", os_hint, re.IGNORECASE):
            raise ValueError("Automated Arcane agent installation requires a Linux Docker target. Use the Manual / Custom Host tab for Windows.")
        tname = str(target.get("name") or canonical)
        display_name = f"{canonical} ({tname})" if tname and tname != canonical else canonical
        if kind == "external":
            ext_entry = next((item for item in self.inventory_data() if item.get("id") == canonical), None)
            if not ext_entry or not ext_entry.get("host"):
                raise ValueError("The external target's SSH configuration is unavailable.")
            return {
                "canonical_id": canonical,
                "target_id": canonical,
                "display_name": display_name,
                "runner_kind": "external",
                "host": str(ext_entry.get("host") or ""),
                "user": str(ext_entry.get("user") or "root"),
                "port": int(ext_entry.get("port") or 22),
                "identity_file": str(ext_entry.get("identity_file") or ""),
                "local_target": False,
            }
        catalog, _ = self.internal_ssh_catalog()
        local_node = socket.gethostname().split(".", 1)[0]
        vm_ssh = None
        if kind == "vm":
            vm_ssh = next((
                item for item in catalog
                if item.get("kind") == "vm" and str(item.get("id")) == canonical
                and item.get("enabled", True) and item.get("host")
            ), None)
        if vm_ssh:
            return {
                "canonical_id": canonical,
                "target_id": canonical,
                "display_name": display_name,
                "runner_kind": "vm-ssh",
                "host": str(vm_ssh.get("host") or ""),
                "user": str(vm_ssh.get("user") or "root"),
                "port": int(vm_ssh.get("port") or 22),
                "identity_file": str(vm_ssh.get("identity_file") or ""),
                "local_target": False,
            }
        owner_node = str(target.get("node") or "") if kind != "host" else str(target.get("name") or canonical).removeprefix("host:")
        node_config = next((item for item in catalog if item.get("kind") == "node" and item.get("id") == owner_node), None)
        if owner_node and owner_node.casefold() == local_node.casefold() and not node_config:
            node_config = {"host": "", "user": "root", "port": 22, "identity_file": "", "local": True}
        elif kind == "host" and owner_node and owner_node.casefold() == local_node.casefold():
            node_config = {"host": "", "user": "root", "port": 22, "identity_file": "", "local": True}
        if not node_config or not node_config.get("enabled", True):
            raise ValueError(f"Could not resolve Proxmox node SSH transport for {display_name}.")
        return {
            "canonical_id": canonical,
            "target_id": self.node_action_target(canonical) if kind == "host" else canonical,
            "display_name": display_name,
            "runner_kind": kind,
            "host": str(node_config.get("host") or ""),
            "user": str(node_config.get("user") or "root"),
            "port": int(node_config.get("port") or 22),
            "identity_file": str(node_config.get("identity_file") or ""),
            "local_target": bool(node_config.get("local")),
        }

    def handle_arcane_enroll_token(self, payload):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(srv.error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(srv.error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(srv.error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        agent_name = arcane_mod.validate_agent_name(payload.get("agent_name") or "")
        transport = arcane_mod.validate_agent_transport(payload.get("transport") or "auto")
        raw_mgr_url = str(payload.get("manager_url") or "").strip()
        manager_url = (
            arcane_mod.validate_arcane_url(raw_mgr_url)
            if raw_mgr_url
            else arcane_mod.resolve_arcane_base_url(str(cfg.get("url") or ""), cfg.get("port"))
        )
        manual_token = str(payload.get("enrollment_token") or "").strip()
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        agent_id = ""
        if manual_token:
            token = arcane_mod.validate_enrollment_token(manual_token)
        else:
            client = arcane_mod.ArcaneClient.from_config(cfg)
            token_info = client.create_enrollment_token(agent_name, manager_url=manager_url, initiator=initiator)
            token = token_info["token"]
            agent_id = str(token_info.get("agent_id") or "")
        artifacts = arcane_mod.build_agent_install_artifacts(
            manager_url,
            token,
            agent_name=agent_name,
            transport=transport,
            agent_image=cfg.get("agent_image"),
        )
        self.send_json({
            "agent_name": agent_name,
            "agent_id": agent_id,
            "manager_url": manager_url,
            "transport": transport,
            "docker_compose_yaml": artifacts["docker_compose_yaml"],
            "docker_run_cmd": artifacts["docker_run_cmd"],
            "message": f"Generated Arcane agent install commands for '{agent_name}'.",
        })

    def handle_arcane_enroll(self, payload):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(srv.error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(srv.error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(srv.error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        target_id = str(payload.get("target_id") or "").strip()
        target_spec = self._resolve_arcane_target_transport(target_id)
        default_name = re.sub(r"[^A-Za-z0-9._-]+", "-", str(target_spec.get("display_name") or target_id).split("(", 1)[-1].rstrip(")")).strip("-.") or f"agent-{target_id}"
        agent_name = arcane_mod.validate_agent_name(payload.get("agent_name") or default_name)
        transport = arcane_mod.validate_agent_transport(payload.get("transport") or "auto")
        manager_url = str(payload.get("manager_url") or "").strip()
        enrollment_token = str(payload.get("enrollment_token") or "").strip()
        install_docker = bool(payload.get("install_docker") is True)
        replace_existing = bool(payload.get("replace_existing", True))
        auto_map = bool(payload.get("auto_map", True))
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"

        manager = self._arcane_job_manager()
        job = manager.start_enroll_job(
            cfg,
            target_spec,
            agent_name=agent_name,
            manager_url=manager_url,
            enrollment_token=enrollment_token,
            transport=transport,
            install_docker=install_docker,
            replace_existing=replace_existing,
            auto_map=auto_map,
            config_path=self._arcane_config_path(),
            status_file=self.server.status_file,
            initiator=initiator,
        )
        self.send_json({
            "job": job,
            "message": f"Started Arcane agent installation on {target_spec['display_name']} (connecting as '{agent_name}').",
        }, HTTPStatus.ACCEPTED)

    def handle_arcane_agent_remove(self, payload):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(srv.error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(srv.error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(srv.error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        raw_id = str(payload.get("agent_id") or "").strip()
        if not raw_id:
            self.send_json(srv.error_payload("BAD_REQUEST", "agent_id is required."), HTTPStatus.BAD_REQUEST)
            return
        allow_online = bool(payload.get("allow_online") is True)
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        client = arcane_mod.ArcaneClient.from_config(cfg)
        result = client.delete_offline_agent(
            raw_id,
            allow_online=allow_online,
            config_path=self._arcane_config_path(),
            initiator=initiator,
        )
        self.send_json(result)

    def action_arcane_update(self, target_id, payload):
        srv = self._server_module()
        arcane_mod = self._require_arcane_mod()
        if arcane_mod is None:
            return
        try:
            cfg = arcane_mod.load_config(self._arcane_config_path())
        except arcane_mod.ArcaneConfigError as error:
            self.send_json(srv.error_payload("ARCANE_CONFIG_INVALID", str(error)), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if not cfg.get("enabled"):
            self.send_json(srv.error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        canonical = str(target_id).removeprefix("guest:")
        agent_id = (cfg.get("mappings") or {}).get(canonical)
        if not agent_id:
            self.send_json(srv.error_payload("ARCANE_NOT_MAPPED", "That target is not mapped to an Arcane agent."), HTTPStatus.NOT_FOUND)
            return
        target = self.reboot_target_record(canonical) or {"id": canonical, "type": "lxc", "node": ""}
        kind = str(target.get("type") or "lxc")
        if kind not in {"host", "lxc", "vm", "external"}:
            kind = "external"
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        with_guest_os = "true" if isinstance(payload, dict) and payload.get("with_guest_os") is True else "false"
        raw_backup = payload.get("project_backup") if isinstance(payload, dict) else None
        project_backup = "true" if raw_backup is True else "false" if raw_backup is False else "auto"

        conn = {"host": "", "user": "root", "port": 22, "identity_file": ""}
        local_target = True
        try:
            if kind in {"lxc", "vm"}:
                catalog, _ = self.internal_ssh_catalog()
                local_node = socket.gethostname().split(".", 1)[0]
                owner_node = str(target.get("node") or "")
                node_config = next((item for item in catalog if item.get("kind") == "node" and item.get("id") == owner_node), None)
                if owner_node and owner_node.casefold() != local_node.casefold() and node_config and node_config.get("host"):
                    conn = node_config
                    local_target = bool(node_config.get("local"))
            result = self.run_command([
                str(self.server.job_runner), "start-arcane-update", canonical, kind,
                str(conn.get("host", "")), str(conn.get("user", "root")),
                str(conn.get("port", 22)), str(conn.get("identity_file", "")),
                "true" if local_target else "false", initiator, with_guest_os, project_backup,
                str(getattr(self.server, "update_script", srv.DEFAULT_UPDATE_SCRIPT)),
            ], timeout=15, extra_env={
                "UU_ARCANE_CONFIG_FILE": str(self._arcane_config_path()),
                "UU_STATUS_MODEL_FILE": str(self.server.status_file),
                "UU_UPDATE_CONFIG_FILE": str(self.server.config_file),
            })
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            self.send_json(srv.error_payload("ARCANE_START_FAILED", str(error) or "Could not start Arcane update job."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(srv.error_payload("JOB_ALREADY_RUNNING", "A job is already running for this target."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not srv.JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(srv.error_payload("ARCANE_START_FAILED", "The Arcane update job could not be started."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({
            "target": canonical,
            "agent_id": agent_id,
            "job": job_match.group(1),
            "type": "arcane",
            "state": "running",
            "message": f"Arcane Docker update started for {canonical}.",
        }, HTTPStatus.ACCEPTED)
