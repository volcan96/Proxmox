#!/usr/bin/env python3
"""Regression tests for Web UI hardening, pinned Arcane image, and route extraction."""

from __future__ import annotations

from http import HTTPStatus
import importlib.util
import os
from pathlib import Path
import tempfile
import types
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


arcane = _load_module("test_hardening_arcane", REPO_ROOT / "web-ui" / "arcane_client.py")
integration_routes = _load_module(
    "test_hardening_integration_routes", REPO_ROOT / "web-ui" / "integration_routes.py"
)
server = _load_module("test_hardening_server", REPO_ROOT / "web-ui" / "server.py")


class TestWebUiHardening(unittest.TestCase):
    def test_sibling_loader_missing_optional_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod = server._load_sibling_module(
                "missing_optional_mod", "does_not_exist.py", required=False, base_dir=tmp
            )
            self.assertIsNone(mod)

    def test_sibling_loader_missing_required_raises_actionable_runtime_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError) as ctx:
                server._load_sibling_module(
                    "missing_required_mod", "api_tokens.py", required=True, base_dir=tmp
                )
            msg = str(ctx.exception)
            self.assertIn("api_tokens.py", msg)
            self.assertIn("file not found", msg)
            self.assertIn("install.sh", msg)

    def test_sibling_loader_null_spec_and_syntax_error_handled_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Non-.py extension causes spec_from_file_location to return None
            bad_ext = tmp_path / "not_a_python_file.txt"
            bad_ext.write_text("hello = 1\n", encoding="utf-8")
            self.assertIsNone(
                server._load_sibling_module(
                    "bad_ext_opt", "not_a_python_file.txt", required=False, base_dir=tmp_path
                )
            )
            with self.assertRaises(RuntimeError) as ctx_spec:
                server._load_sibling_module(
                    "bad_ext_req", "not_a_python_file.txt", required=True, base_dir=tmp_path
                )
            self.assertIn("not_a_python_file.txt", str(ctx_spec.exception))
            self.assertIn("module loader", str(ctx_spec.exception))

            # Broken syntax in optional sibling returns None instead of crashing startup
            broken = tmp_path / "broken_optional.py"
            broken.write_text("def broken(:\n", encoding="utf-8")
            self.assertIsNone(
                server._load_sibling_module(
                    "broken_opt", "broken_optional.py", required=False, base_dir=tmp_path
                )
            )
            with self.assertRaises(RuntimeError) as ctx_syn:
                server._load_sibling_module(
                    "broken_req", "broken_optional.py", required=True, base_dir=tmp_path
                )
            self.assertIn("SyntaxError", str(ctx_syn.exception))
            self.assertIn("broken_optional.py", str(ctx_syn.exception))

    def test_arcane_agent_image_is_pinned_and_overridable_via_config(self):
        self.assertNotIn(":latest", arcane.ARCANE_AGENT_IMAGE)
        self.assertRegex(arcane.ARCANE_AGENT_IMAGE, r"^ghcr\.io/getarcaneapp/agent:v\d+\.\d+\.\d+")

        with tempfile.TemporaryDirectory() as tmp:
            conf_file = Path(tmp) / "arcane.conf"
            custom_img = "registry.internal.lan/mirror/arcane-agent:v1.18.0"
            saved = arcane.save_config(
                conf_file,
                {
                    "enabled": True,
                    "url": "http://192.168.1.50:3552",
                    "api_key": "arc_test_key_1234567890",
                    "agent_image": custom_img,
                },
            )
            self.assertEqual(saved["agent_image"], custom_img)
            self.assertIn(f'ARCANE_AGENT_IMAGE="{custom_img}"', conf_file.read_text(encoding="utf-8"))

            reloaded = arcane.load_config(conf_file)
            self.assertEqual(reloaded["agent_image"], custom_img)
            pub = arcane.public_config_view(reloaded)
            self.assertEqual(pub["agent_image"], custom_img)
            self.assertEqual(pub["effective_agent_image"], custom_img)

            artifacts = arcane.build_agent_install_artifacts(
                "http://192.168.1.50:3552",
                "arc_etkn_valid_token_0123456789",
                agent_name="docker-host",
                agent_image=reloaded["agent_image"],
            )
            self.assertEqual(artifacts["image"], custom_img)
            self.assertIn(f"image: {custom_img}", artifacts["docker_compose_yaml"])
            self.assertIn(custom_img, artifacts["docker_run_cmd"])
            self.assertIn(custom_img, artifacts["install_script"])

            # Digest-pinned image is also accepted
            digest_img = "ghcr.io/getarcaneapp/agent@sha256:" + ("a" * 64)
            self.assertEqual(arcane.validate_agent_image(digest_img), digest_img)

    def test_arcane_agent_image_validation_rejects_untagged_and_injection(self):
        for bad in (
            "ghcr.io/getarcaneapp/agent",
            "ghcr.io/getarcaneapp/agent:v1;rm -rf /",
            "ghcr.io/getarcaneapp/agent:$(whoami)",
            "ghcr.io/getarcaneapp/agent:v1\nmalicious",
            "ghcr.io/getarcaneapp/agent@sha256:nothex",
            "../evil:v1",
        ):
            with self.assertRaises(arcane.ArcaneConfigError, msg=f"Expected rejection for {bad!r}"):
                arcane.validate_agent_image(bad)

    def test_integration_routes_mixin_wired_and_degrades_gracefully(self):
        self.assertTrue(
            issubclass(server.StatusHandler, server.IntegrationRoutesMixin),
            "StatusHandler must inherit IntegrationRoutesMixin",
        )
        # Verify extracted handlers live on IntegrationRoutesMixin rather than duplicated in server.py
        for method_name in (
            "handle_melodious_get",
            "handle_melodious_post",
            "handle_arcane_config_get",
            "handle_arcane_summary_get",
            "handle_arcane_job_run",
            "handle_arcane_enroll_token",
            "action_arcane_update",
        ):
            self.assertTrue(
                hasattr(integration_routes.IntegrationRoutesMixin, method_name),
                f"Expected {method_name} on IntegrationRoutesMixin",
            )

        # Simulate optional modules unavailable -> structured 503 error instead of AttributeError
        sent = []
        handler = object.__new__(server.StatusHandler)
        handler.server = types.SimpleNamespace(
            config_file=Path("/tmp/nonexistent/update.conf"),
            jobs_dir=Path("/tmp/nonexistent/jobs"),
            status_file=Path("/tmp/nonexistent/status.json"),
        )
        handler.send_json = lambda payload, status=HTTPStatus.OK: sent.append((status, payload))

        orig_arcane = server.arcane_mod
        orig_melodious = server.melodious_mod
        try:
            server.arcane_mod = None
            server.melodious_mod = None
            handler.handle_arcane_config_get()
            handler.handle_arcane_jobs_list()
            handler.handle_melodious_get(["api", "melodious"], "")
        finally:
            server.arcane_mod = orig_arcane
            server.melodious_mod = orig_melodious

        self.assertEqual(len(sent), 3)
        for status, payload in sent:
            self.assertEqual(status, HTTPStatus.SERVICE_UNAVAILABLE)
            self.assertIn("error", payload)
            self.assertIn("install.sh", payload["error"]["message"])


if __name__ == "__main__":
    unittest.main()
