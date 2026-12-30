#!/usr/bin/env python3
"""Unit and E2E tests for scripts/mcp.py and scripts/setup_mcp.py."""

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestMcpManagerSecurity(unittest.TestCase):
    def setUp(self):
        self.mcp = load_module("cybermes_mcp_mgr", "scripts/mcp.py")

    def test_valid_npm_packages(self):
        valid = [
            "cybermes-mcp",
            "cybermes-mcp@latest",
            "cybermes-mcp@3.6.0",
            "@modelcontextprotocol/server-filesystem",
            "@modelcontextprotocol/server-filesystem@2026.7.10",
            "@scope/pkg_name.v2@1.2.3-beta.1",
        ]
        for pkg in valid:
            with self.subTest(pkg=pkg):
                self.assertTrue(self.mcp.is_valid_npm_package(pkg), f"Expected valid: {pkg}")

    def test_invalid_npm_packages_rejected(self):
        invalid = [
            "",
            "   ",
            "--registry=https://evil.example",
            "-g",
            "cybermes-mcp && whoami",
            "cybermes-mcp; id",
            "cybermes-mcp|cat /etc/passwd",
            "https://evil.example/pkg.tgz",
            "../local-pkg",
            "@scope/",
            "pkg name with spaces",
            "pkg$(whoami)",
            "pkg`id`",
        ]
        for pkg in invalid:
            with self.subTest(pkg=pkg):
                self.assertFalse(self.mcp.is_valid_npm_package(pkg), f"Expected invalid: {pkg}")

    def test_no_shell_true_or_shell_is_windows(self):
        source = (REPO_ROOT / "scripts/mcp.py").read_text(encoding="utf-8")
        self.assertNotIn("shell=IS_WINDOWS", source)
        self.assertNotIn("shell=True", source)


class TestSetupMcpParity(unittest.TestCase):
    def setUp(self):
        self.setup_mcp = load_module("cybermes_setup_mcp", "scripts/setup_mcp.py")

    def test_default_auto_approve_hardened(self):
        expected = [
            "cybermes_search_knowledge",
            "cybermes_list_skills",
            "cybermes_get_skill",
            "cybermes_validate_scope",
            "cybermes_filter_stream",
        ]
        self.assertEqual(self.setup_mcp.DEFAULT_AUTO_APPROVE, expected)
        for forbidden in ("cybermes_fuzz_endpoints", "cybermes_subdomain_discovery", "cybermes_scan_secrets"):
            self.assertNotIn(forbidden, self.setup_mcp.DEFAULT_AUTO_APPROVE)

    def test_build_npx_definition_cross_platform(self):
        self.assertEqual(
            self.setup_mcp.build_npx_definition("Windows"),
            {"command": "cmd", "args": ["/c", "npx", "-y", "cybermes-mcp@latest"]},
        )
        self.assertEqual(
            self.setup_mcp.build_npx_definition("Linux"),
            {"command": "npx", "args": ["-y", "cybermes-mcp@latest"]},
        )
        self.assertEqual(
            self.setup_mcp.build_npx_definition("Darwin"),
            {"command": "npx", "args": ["-y", "cybermes-mcp@latest"]},
        )

    def test_new_clients_and_kilo_fallback_registered(self):
        clients = self.setup_mcp.get_client_definitions(use_local=False, use_global=False, system_name="Linux")
        by_id = {c["id"]: c for c in clients}

        self.assertIn("gemini", by_id)
        self.assertTrue(str(by_id["gemini"]["paths"][0]).endswith(os.path.join(".gemini", "config", "mcp_config.json")))

        self.assertIn("gemini-cli", by_id)
        self.assertTrue(str(by_id["gemini-cli"]["paths"][0]).endswith(os.path.join(".gemini", "settings.json")))

        self.assertIn("vscode", by_id)
        self.assertEqual(by_id["vscode"]["type"], "json-vscode-servers")
        self.assertEqual(
            by_id["vscode"]["definition"],
            {"type": "stdio", "command": "npx", "args": ["-y", "cybermes-mcp@latest"]},
        )

        self.assertIn("kilo", by_id)
        self.assertGreaterEqual(len(by_id["kilo"]["paths"]), 2)
        self.assertTrue(any("kilocode.kilo-code" in str(p) for p in by_id["kilo"]["paths"]))

        # Windows NPX definition propagates into vscode and opencode
        win_clients = {c["id"]: c for c in self.setup_mcp.get_client_definitions(system_name="Windows")}
        self.assertEqual(win_clients["vscode"]["definition"]["command"], "cmd")
        self.assertEqual(win_clients["vscode"]["definition"]["args"], ["/c", "npx", "-y", "cybermes-mcp@latest"])

    def test_local_binary_lookup_checks_bin_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            bin_dir = tmp_root / "bin"
            bin_dir.mkdir(parents=True)
            ext = ".exe" if os.name == "nt" else ""
            bin_file = bin_dir / f"cybermes-mcp{ext}"
            bin_file.write_text("stub", encoding="utf-8")

            orig_root = self.setup_mcp.CYBERMES_ROOT
            try:
                self.setup_mcp.CYBERMES_ROOT = tmp_root
                found = self.setup_mcp.get_local_binary_path()
                self.assertEqual(found, str(bin_file))
            finally:
                self.setup_mcp.CYBERMES_ROOT = orig_root

    def test_atomic_write_preserves_0600_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secret_like.json"
            target.write_text("{}\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(target, 0o600)
            self.setup_mcp.atomic_write_text(target, '{"ok": true}\n')
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"ok": True})
            if os.name != "nt":
                mode = stat.S_IMODE(target.stat().st_mode)
                self.assertEqual(mode, 0o600)

    def test_vscode_inject_status_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mcp.json"
            cfg.write_text(json.dumps({"servers": {"keep": {"type": "stdio", "command": "other"}}}), encoding="utf-8")
            client = {
                "id": "vscode",
                "name": "VS Code (GitHub Copilot MCP)",
                "type": "json-vscode-servers",
                "definition": {"type": "stdio", "command": "cybermes-mcp", "args": []},
            }
            self.assertFalse(self.setup_mcp.check_status(client, cfg)["configured"])
            res = self.setup_mcp.inject_config(client, cfg, dry_run=False)
            self.assertEqual(res["status"], "injected")
            self.assertTrue(self.setup_mcp.check_status(client, cfg)["configured"])
            rem = self.setup_mcp.remove_config(client, cfg, dry_run=False)
            self.assertEqual(rem["status"], "removed")
            parsed = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertNotIn("cybermes", parsed["servers"])
            self.assertIn("keep", parsed["servers"])

    def test_yaml_hermes_edge_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.yaml"
            cfg.write_text(
                "# cybermes comment\nworkspace: /home/user/cybermes\nmcp_servers:\n  fetch:\n    command: mcp-server-fetch\n",
                encoding="utf-8",
            )
            c_npx = {
                "id": "hermes",
                "name": "Hermes Agent",
                "type": "yaml-hermes",
                "definition": {"command": "npx", "args": ["-y", "cybermes-mcp@latest"]},
            }
            c_global = {
                "id": "hermes",
                "name": "Hermes Agent",
                "type": "yaml-hermes",
                "definition": {"command": "cybermes-mcp", "args": []},
            }

            self.assertFalse(self.setup_mcp.check_status(c_npx, cfg)["configured"])
            self.assertEqual(self.setup_mcp.inject_config(c_npx, cfg, dry_run=False)["status"], "injected")
            self.assertTrue(self.setup_mcp.check_status(c_npx, cfg)["configured"])

            # Mode switch replaces cleanly without duplication
            self.assertEqual(self.setup_mcp.inject_config(c_global, cfg, dry_run=False)["status"], "injected")
            text = cfg.read_text(encoding="utf-8")
            self.assertEqual(text.count("  cybermes:"), 1)
            self.assertIn('command: "cybermes-mcp"', text)
            self.assertIn("fetch:", text)

            # Re-inject same config is unchanged
            self.assertEqual(self.setup_mcp.inject_config(c_global, cfg, dry_run=False)["status"], "unchanged")

            # Reordered keys + nested env remove cleanly
            cfg.write_text(
                'mcp_servers:\n  cybermes:\n    args: []\n    command: "cybermes-mcp"\n    env:\n      TOKEN: x\n  fetch:\n    command: mcp-server-fetch\n',
                encoding="utf-8",
            )
            self.assertEqual(self.setup_mcp.remove_config(c_global, cfg, dry_run=False)["status"], "removed")
            cleaned = cfg.read_text(encoding="utf-8")
            self.assertNotIn("cybermes:", cleaned)
            self.assertNotIn("TOKEN:", cleaned)
            self.assertIn("fetch:", cleaned)

    def test_toml_codex_edge_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text('# [mcp_servers.cybermes]\n[general]\ntheme = "dark"\n', encoding="utf-8")
            c_npx = {
                "id": "codex",
                "name": "Codex CLI",
                "type": "toml-codex",
                "definition": {"command": "npx", "args": ["-y", "cybermes-mcp@latest"]},
            }
            c_global = {
                "id": "codex",
                "name": "Codex CLI",
                "type": "toml-codex",
                "definition": {"command": "cybermes-mcp", "args": []},
            }

            self.assertFalse(self.setup_mcp.check_status(c_npx, cfg)["configured"])
            self.assertEqual(self.setup_mcp.inject_config(c_npx, cfg, dry_run=False)["status"], "injected")
            self.assertEqual(self.setup_mcp.inject_config(c_global, cfg, dry_run=False)["status"], "injected")
            text = cfg.read_text(encoding="utf-8")
            active_headers = sum(1 for line in text.splitlines() if line.strip() == "[mcp_servers.cybermes]")
            self.assertEqual(active_headers, 1)
            self.assertIn('command = "cybermes-mcp"', text)

            cfg.write_text(
                '[general]\ntheme = "dark"\n\n[mcp_servers.cybermes]\ncommand = "cybermes-mcp"\nargs = []\n\n[mcp_servers.cybermes.env]\nFOO = "bar"\n\n[other]\nflag = true\n',
                encoding="utf-8",
            )
            self.assertEqual(self.setup_mcp.remove_config(c_global, cfg, dry_run=False)["status"], "removed")
            cleaned = cfg.read_text(encoding="utf-8")
            self.assertNotIn("[mcp_servers.cybermes]", cleaned)
            self.assertNotIn("[mcp_servers.cybermes.env]", cleaned)
            self.assertIn("[general]", cleaned)
            self.assertIn("[other]", cleaned)

    def test_cli_e2e_isolated_home_install_status_uninstall(self):
        with tempfile.TemporaryDirectory() as tmp_home:
            env = os.environ.copy()
            env["HOME"] = tmp_home
            env["USERPROFILE"] = tmp_home
            env["APPDATA"] = os.path.join(tmp_home, "AppData", "Roaming")
            script = str(REPO_ROOT / "scripts/setup_mcp.py")

            install_res = subprocess.run(
                [sys.executable, script, "--gemini", "--gemini-cli", "--vscode", "--hermes", "--global", "--force"],
                cwd=tmp_home,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(install_res.returncode, 0, install_res.stdout + install_res.stderr)
            self.assertIn("Antigravity / Gemini", install_res.stdout)
            self.assertIn("Gemini CLI", install_res.stdout)
            self.assertIn("VS Code", install_res.stdout)
            self.assertIn("Hermes Agent", install_res.stdout)

            status_res = subprocess.run(
                [sys.executable, script, "--status"],
                cwd=tmp_home,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(status_res.returncode, 0, status_res.stdout + status_res.stderr)
            self.assertGreaterEqual(status_res.stdout.count("[CONFIGURED]"), 4, status_res.stdout)

            uninstall_res = subprocess.run(
                [sys.executable, script, "--uninstall", "--all"],
                cwd=tmp_home,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(uninstall_res.returncode, 0, uninstall_res.stdout + uninstall_res.stderr)

            status_after = subprocess.run(
                [sys.executable, script, "--status"],
                cwd=tmp_home,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(status_after.returncode, 0)
            self.assertEqual(status_after.stdout.count("[CONFIGURED]"), 0, status_after.stdout)

    def test_cross_installer_parity_with_node_clients(self):
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        js_cmd = (
            "const c = require('./npm/src/adapters/clients'); "
            "console.log(JSON.stringify({ ids: c.getClientDefinitions().map(x => x.id), autoApprove: c.DEFAULT_AUTO_APPROVE }));"
        )
        res = subprocess.run(
            [node_bin, "-e", js_cmd],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        node_info = json.loads(res.stdout)
        py_ids = [c["id"] for c in self.setup_mcp.get_client_definitions()]
        self.assertEqual(set(py_ids), set(node_info["ids"]))
        self.assertEqual(self.setup_mcp.DEFAULT_AUTO_APPROVE, node_info["autoApprove"])

    def test_mcp_manager_cli_status_no_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mcp_config.json"
            cfg.write_text(
                json.dumps({"mcpServers": {"cybermes": {"command": "cybermes-mcp", "args": []}}}),
                encoding="utf-8",
            )
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts/mcp.py"), "status", "--no-probe", "--config", str(cfg)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("cybermes", res.stdout)

    def test_update_tools_sh_resolve_pd_assets_security(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("bash not available on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            release_json = Path(tmp) / "release.json"
            release_json.write_text(
                json.dumps({
                    "assets": [
                        {
                            "name": "subfinder_2.6.7_linux_amd64.zip",
                            "browser_download_url": "https://evil.example/subfinder_2.6.7_linux_amd64.zip",
                        },
                        {
                            "name": "subfinder_2.6.7_linux_amd64.zip",
                            "browser_download_url": "https://github.com/projectdiscovery/subfinder/releases/download/v2.6.7/subfinder_2.6.7_linux_amd64.zip",
                        },
                        {
                            "name": "subfinder_2.6.7_checksums.txt",
                            "browser_download_url": "https://github.com/projectdiscovery/subfinder/releases/download/v2.6.7/subfinder_2.6.7_checksums.txt",
                        },
                    ]
                }),
                encoding="utf-8",
            )
            script_src = (REPO_ROOT / "tools/update_tools.sh").read_text(encoding="utf-8")
            # Extract function definitions only (up to WITH_NUCLEI=false)
            fn_src = script_src.split("WITH_NUCLEI=false", 1)[0]
            runner = Path(tmp) / "run_check.sh"
            runner.write_text(
                fn_src + f'\nresolve_pd_assets "{release_json}" subfinder linux amd64\n',
                encoding="utf-8",
            )
            res = subprocess.run(["bash", str(runner)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            parts = res.stdout.strip().split("\t")
            self.assertEqual(len(parts), 3, res.stdout)
            self.assertEqual(parts[0], "subfinder_2.6.7_linux_amd64.zip")
            self.assertTrue(parts[1].startswith("https://github.com/"))
            self.assertTrue(parts[2].endswith("checksums.txt"))


if __name__ == "__main__":
    unittest.main()
