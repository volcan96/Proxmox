#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import unittest
from http import HTTPStatus
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("uu_web_server_force_test", ROOT / "web-ui" / "server.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class _DummyHandler:
    """Minimal harness invoking StatusHandler methods without binding a socket."""

    action_check_all = MOD.StatusHandler.action_check_all
    action_check_stale = MOD.StatusHandler.action_check_stale
    action_update_all = MOD.StatusHandler.action_update_all

    def __init__(self, stdout="Job: ultimate-updater-check-all-systems-20261228-120000-1\n", returncode=0):
        self.server = SimpleNamespace(
            job_runner=Path("/usr/local/bin/job-runner.sh"),
            cli=Path("/usr/local/bin/ultimate-updater"),
        )
        self.calls = []
        self.responses = []
        self._stdout = stdout
        self._returncode = returncode

    def run_command(self, cmd, timeout=15, extra_env=None):
        self.calls.append((list(cmd), timeout, dict(extra_env or {})))
        return subprocess.CompletedProcess(cmd, self._returncode, self._stdout, "")

    def send_json(self, payload, status=HTTPStatus.OK):
        self.responses.append((status, payload))


class TestWebForceActions(unittest.TestCase):
    def test_page_contains_force_controls_and_preserves_action_group_count(self):
        page = MOD.PAGE
        overview = page.split('id="overview-page"', 1)[1].split('id="settings-page"', 1)[0]
        self.assertEqual(overview.count('class="global-action-group"'), 2)
        for token in (
            'id="check-stale"',
            'id="force-check-all"',
            'id="force-update-all"',
            'id="force-include-stopped"',
            'id="global-force-status"',
            '/api/check-stale',
        ):
            self.assertIn(token, page)

    def test_action_check_all_force_env_propagation(self):
        handler = _DummyHandler()
        handler.action_check_all(remote_trace=False, force_all=True, include_stopped=True)
        self.assertEqual(len(handler.calls), 1)
        cmd, _, env = handler.calls[0]
        self.assertEqual(cmd, ["/usr/local/bin/job-runner.sh", "start-check", "all-systems", "/usr/local/bin/ultimate-updater", "all"])
        self.assertEqual(env.get("UU_FORCE_ALL"), "true")
        self.assertEqual(env.get("UU_FORCE_INCLUDE_STOPPED"), "true")
        status, body = handler.responses[0]
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertTrue(body["force_all"])
        self.assertTrue(body["include_stopped"])
        self.assertIn("bypassing include/exclude", body["message"])

    def test_action_check_stale_env_and_mode(self):
        handler = _DummyHandler()
        handler.action_check_stale(max_age_hours=48, include_stopped=False)
        self.assertEqual(len(handler.calls), 1)
        cmd, _, env = handler.calls[0]
        self.assertEqual(cmd, ["/usr/local/bin/job-runner.sh", "start-check", "all-systems", "/usr/local/bin/ultimate-updater", "stale"])
        self.assertEqual(env.get("UU_STALE_MAX_AGE_HOURS"), "48")
        self.assertNotIn("UU_FORCE_INCLUDE_STOPPED", env)
        status, body = handler.responses[0]
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertEqual(body["mode"], "stale")
        self.assertEqual(body["max_age_hours"], 48)
        self.assertIn("48h", body["message"])

    def test_action_update_all_force_flags_and_env(self):
        handler = _DummyHandler(stdout="Job: ultimate-updater-update-all-systems-20261228-120000-1\n")
        handler.action_update_all(force_all=True, include_stopped=True)
        self.assertEqual(len(handler.calls), 1)
        cmd, _, env = handler.calls[0]
        self.assertEqual(cmd, ["/usr/local/bin/ultimate-updater", "update-all", "--force-all", "--include-stopped"])
        self.assertEqual(env.get("UU_FORCE_ALL"), "true")
        self.assertEqual(env.get("UU_FORCE_INCLUDE_STOPPED"), "true")
        status, body = handler.responses[0]
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertTrue(body["force_all"])
        self.assertTrue(body["include_stopped"])
        self.assertIn("safety rules remain active", body["message"])

    def test_action_update_all_default_unchanged(self):
        handler = _DummyHandler(stdout="Job: ultimate-updater-update-all-systems-20261228-120000-1\n")
        handler.action_update_all()
        cmd, _, env = handler.calls[0]
        self.assertEqual(cmd, ["/usr/local/bin/ultimate-updater", "update-all"])
        self.assertNotIn("UU_FORCE_ALL", env)
        status, body = handler.responses[0]
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertFalse(body["force_all"])
        self.assertEqual(body["message"], "Full update job started.")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestWebForceActions)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
