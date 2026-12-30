#!/usr/bin/env python3
"""
scripts/setup_mcp.py — Cybermes MCP Server Multi-Client Auto-Installer & Config Injector

Instantly detects and wires Cybermes MCP Server into 15+ AI Clients:
Antigravity/Gemini, Gemini CLI, VS Code (GitHub Copilot), Claude Desktop, Cursor,
OpenCode, Windsurf, Cline, Roo Code, Claude Code, Continue, Zed, Kilo Code, Hermes, Codex.

Usage:
  python scripts/setup_mcp.py [--all] [--global|-g] [--local] [--dry-run] [--force] [--status] [--uninstall]
"""

import argparse
import datetime
import json
import os
import platform
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path

# Safe Unicode output on Windows PowerShell/CMD
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

VERSION = "3.6.0"
CYBERMES_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_AUTO_APPROVE = [
    "cybermes_search_knowledge",
    "cybermes_list_skills",
    "cybermes_get_skill",
    "cybermes_validate_scope",
    "cybermes_filter_stream",
]


def get_local_binary_path():
    is_win = platform.system() == "Windows"
    ext = ".exe" if is_win else ""
    candidates = [
        CYBERMES_ROOT / "tools" / "bin" / f"cybermes-mcp{ext}",
        CYBERMES_ROOT / "bin" / f"cybermes-mcp{ext}",
        CYBERMES_ROOT / f"cybermes-mcp{ext}",
    ]
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def build_npx_definition(system_name=None):
    sys_name = (system_name or platform.system()).lower()
    if sys_name in ("windows", "win32"):
        return {
            "command": "cmd",
            "args": ["/c", "npx", "-y", "cybermes-mcp@latest"],
        }
    return {
        "command": "npx",
        "args": ["-y", "cybermes-mcp@latest"],
    }


def create_backup(file_path: Path):
    if file_path.is_file():
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        bak = file_path.with_name(f"{file_path.name}.bak-{ts}")
        shutil.copy2(file_path, bak)
        return str(bak)
    return None


def atomic_write_text(file_path: Path, content: str):
    file_path.parent.mkdir(parents=True, exist_ok=True)
    existing_mode = None
    if file_path.is_file():
        try:
            existing_mode = stat.S_IMODE(file_path.stat().st_mode)
        except OSError:
            existing_mode = None

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{file_path.name}.tmp.",
        dir=str(file_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        if existing_mode is not None and platform.system() != "Windows":
            os.chmod(tmp_path, existing_mode)
        os.replace(tmp_path, file_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def safe_read_json(file_path: Path):
    if not file_path.is_file():
        return None
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read().strip()
            if not content:
                return {}
            try:
                return json.loads(content)
            except Exception:
                # Strip comments while preserving strings with quotes
                cleaned = re.sub(
                    r'("(?:\\.|[^"\\])*")|//.*$|/\*[\s\S]*?\*/',
                    lambda m: m.group(1) or "",
                    content,
                    flags=re.MULTILINE,
                )
                cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
                return json.loads(cleaned)
    except Exception as e:
        return {"_parseError": str(e)}


def safe_write_json(file_path: Path, data: dict, dry_run: bool):
    if dry_run:
        return True
    atomic_write_text(file_path, json.dumps(data, indent=2) + "\n")
    return True


def _get_indent_width(line: str) -> int:
    m = re.match(r"^([ \t]*)", line)
    return len(m.group(1)) if m else 0


def _find_yaml_mcp_servers_section(lines: list[str]):
    for i, line in enumerate(lines):
        if re.match(r"^mcp_servers:\s*(?:\{\s*\}|\[\s*\])?\s*(?:#.*)?$", line):
            end = len(lines)
            for j in range(i + 1, len(lines)):
                cur = lines[j]
                if not cur.strip() or re.match(r"^\s*#", cur):
                    continue
                if _get_indent_width(cur) == 0:
                    end = j
                    break
            return (i, end)
    return None


def _find_yaml_cybermes_range(lines: list[str]):
    section = _find_yaml_mcp_servers_section(lines)
    if not section:
        return None
    header_idx, end_idx = section
    for i in range(header_idx + 1, end_idx):
        m = re.match(r"^([ \t]+)cybermes:\s*(?:#.*)?$", lines[i])
        if not m:
            continue
        indent = m.group(1)
        key_indent = len(indent)
        end = end_idx
        for j in range(i + 1, end_idx):
            cur = lines[j]
            if not cur.strip() or re.match(r"^\s*#", cur):
                continue
            if _get_indent_width(cur) <= key_indent:
                end = j
                break
        while end > i + 1 and not lines[end - 1].strip():
            end -= 1
        return (i, end, indent)
    return None


def _build_yaml_cybermes_lines(cdef: dict, indent: str = "  ") -> list[str]:
    cmd_str = json.dumps(cdef["command"])
    args_str = json.dumps(cdef["args"])
    return [
        f"{indent}cybermes:",
        f"{indent}  command: {cmd_str}",
        f"{indent}  args: {args_str}",
    ]


def _find_toml_cybermes_range(lines: list[str]):
    for i, line in enumerate(lines):
        if re.match(r"^\s*\[mcp_servers\.cybermes\]\s*(?:#.*)?$", line):
            end = len(lines)
            for j in range(i + 1, len(lines)):
                if re.match(r"^\s*\[", lines[j]):
                    end = j
                    break
            while end > i + 1 and not lines[end - 1].strip():
                end -= 1
            return (i, end)
    return None


def _build_toml_cybermes_lines(cdef: dict) -> list[str]:
    cmd_json = json.dumps(cdef["command"])
    args_json = ", ".join(json.dumps(a) for a in cdef["args"])
    return [
        "[mcp_servers.cybermes]",
        f"command = {cmd_json}",
        f"args = [{args_json}]",
    ]


def _remove_toml_cybermes(content: str) -> tuple[bool, str]:
    lines = content.splitlines()
    kept = []
    skipping = False
    removed_any = False

    for line in lines:
        if re.match(r"^\s*\[mcp_servers\.cybermes(?:\.[^\]]+)?\]\s*(?:#.*)?$", line):
            skipping = True
            removed_any = True
            continue
        if skipping and re.match(r"^\s*\[", line):
            skipping = False
        if not skipping:
            kept.append(line)

    if not removed_any:
        return False, content

    collapsed = re.sub(r"\n{3,}", "\n\n", "\n".join(kept)).strip()
    return True, (f"{collapsed}\n" if collapsed else "")


def get_client_definitions(use_local=False, local_bin=None, use_global=False, system_name=None):
    home = Path.home()
    sys_name = (system_name or platform.system()).lower()
    is_win = sys_name in ("windows", "win32")
    is_mac = sys_name == "darwin"

    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming")) if is_win else home

    vscode_user_dir = (
        appdata / "Code" / "User"
        if is_win
        else (home / "Library" / "Application Support" / "Code" / "User" if is_mac else home / ".config" / "Code" / "User")
    )

    if use_local and local_bin:
        default_def = {
            "command": str(local_bin),
            "args": ["-workspace", str(CYBERMES_ROOT)],
        }
    elif use_global:
        default_def = {
            "command": "cybermes-mcp",
            "args": [],
        }
    else:
        default_def = build_npx_definition(sys_name)

    return [
        {
            "id": "gemini",
            "name": "Antigravity / Gemini",
            "paths": [
                home / ".gemini" / "config" / "mcp_config.json",
            ],
            "type": "json-mcpServers",
            "definition": default_def,
        },
        {
            "id": "gemini-cli",
            "name": "Gemini CLI",
            "paths": [
                home / ".gemini" / "settings.json",
            ],
            "type": "json-mcpServers",
            "definition": default_def,
        },
        {
            "id": "vscode",
            "name": "VS Code (GitHub Copilot MCP)",
            "paths": [
                vscode_user_dir / "mcp.json",
            ],
            "type": "json-vscode-servers",
            "definition": {
                "type": "stdio",
                "command": default_def["command"],
                "args": default_def["args"],
            },
        },
        {
            "id": "claude-desktop",
            "name": "Claude Desktop",
            "paths": [
                appdata / "Claude" / "claude_desktop_config.json"
                if is_win
                else (home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json" if is_mac else home / ".config" / "Claude" / "claude_desktop_config.json")
            ],
            "type": "json-mcpServers",
            "definition": default_def,
        },
        {
            "id": "cursor",
            "name": "Cursor IDE",
            "paths": [
                home / ".cursor" / "mcp.json",
                Path.cwd() / ".cursor" / "mcp.json",
            ],
            "type": "json-mcpServers",
            "definition": default_def,
        },
        {
            "id": "opencode",
            "name": "OpenCode Interpreter",
            "paths": [
                p for p in [
                    home / ".config" / "opencode" / "opencode.json",
                    home / ".config" / "opencode" / "opencode.jsonc",
                    home / ".config" / "opencode" / "config.json",
                    appdata / "opencode" / "opencode.json" if is_win else None,
                    Path.cwd() / "opencode.json",
                    Path.cwd() / "opencode.jsonc",
                ] if p is not None
            ],
            "type": "json-mcp_servers",
            "definition": default_def,
        },
        {
            "id": "windsurf",
            "name": "Windsurf IDE (Codeium)",
            "paths": [
                home / ".codeium" / "windsurf" / "mcp_config.json",
            ],
            "type": "json-mcpServers",
            "definition": default_def,
        },
        {
            "id": "cline",
            "name": "Cline (VS Code Extension)",
            "paths": [
                vscode_user_dir / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json"
            ],
            "type": "json-cline",
            "definition": {
                **default_def,
                "disabled": False,
                "autoApprove": list(DEFAULT_AUTO_APPROVE),
            },
        },
        {
            "id": "roo-code",
            "name": "Roo Code (VS Code Extension)",
            "paths": [
                vscode_user_dir / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json"
            ],
            "type": "json-cline",
            "definition": {
                **default_def,
                "disabled": False,
                "autoApprove": list(DEFAULT_AUTO_APPROVE),
            },
        },
        {
            "id": "claude-code",
            "name": "Claude Code CLI",
            "paths": [
                home / ".claude.json",
            ],
            "type": "json-mcpServers",
            "definition": default_def,
        },
        {
            "id": "continue",
            "name": "Continue.dev",
            "paths": [
                home / ".continue" / "config.json",
            ],
            "type": "json-continue",
            "definition": {
                "name": "cybermes",
                "transport": {
                    "type": "stdio",
                    "command": default_def["command"],
                    "args": default_def["args"],
                },
            },
        },
        {
            "id": "zed",
            "name": "Zed Editor",
            "paths": [
                p for p in [
                    home / ".config" / "zed" / "settings.json",
                    appdata / "Zed" / "settings.json" if is_win else None,
                ] if p is not None
            ],
            "type": "json-zed",
            "definition": default_def,
        },
        {
            "id": "kilo",
            "name": "Kilo Code",
            "paths": [
                home / ".kilo" / "mcp.json",
                vscode_user_dir / "globalStorage" / "kilocode.kilo-code" / "settings" / "mcp_settings.json",
            ],
            "type": "json-mcpServers",
            "definition": default_def,
        },
        {
            "id": "hermes",
            "name": "Hermes Agent",
            "paths": [
                home / ".hermes" / "config.yaml",
                Path.cwd() / ".hermes" / "config.yaml",
            ],
            "type": "yaml-hermes",
            "definition": default_def,
        },
        {
            "id": "codex",
            "name": "Codex CLI",
            "paths": [
                home / ".codex" / "config.toml",
            ],
            "type": "toml-codex",
            "definition": default_def,
        },
    ]


def inject_config(client: dict, file_path: Path, dry_run: bool):
    ctype = client["type"]
    cdef = client["definition"]

    if ctype in ("json-mcpServers", "json-cline"):
        data = safe_read_json(file_path)
        if data and "_parseError" in data:
            return {"status": "error", "details": f"Invalid JSON: {data['_parseError']}"}
        if data is None:
            data = {}

        data.setdefault("mcpServers", {})
        if data["mcpServers"].get("cybermes") == cdef:
            return {"status": "unchanged", "details": "Already up-to-date"}

        data["mcpServers"]["cybermes"] = cdef
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "injected", "details": f"Updated (backup: {Path(bak).name})" if bak else "Created config"}
        return {"status": "dry-run", "details": "Would inject mcpServers.cybermes"}

    if ctype == "json-vscode-servers":
        data = safe_read_json(file_path)
        if data and "_parseError" in data:
            return {"status": "error", "details": f"Invalid JSON: {data['_parseError']}"}
        if data is None:
            data = {}

        data.setdefault("servers", {})
        if data["servers"].get("cybermes") == cdef:
            return {"status": "unchanged", "details": "Already up-to-date"}

        data["servers"]["cybermes"] = cdef
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "injected", "details": f"Updated (backup: {Path(bak).name})" if bak else "Created config"}
        return {"status": "dry-run", "details": "Would inject servers.cybermes"}

    if ctype == "json-mcp_servers":
        data = safe_read_json(file_path)
        if data and "_parseError" in data:
            return {"status": "error", "details": f"Invalid JSON: {data['_parseError']}"}
        if data is None:
            data = {}

        opencode_entry = {
            "type": "local",
            "command": [cdef["command"]] + cdef["args"],
            "enabled": True,
        }

        if "mcp" in data or ("mcp_servers" not in data and "mcpServers" not in data):
            data.setdefault("mcp", {})
            if data["mcp"].get("cybermes") == opencode_entry:
                return {"status": "unchanged", "details": "Already up-to-date in mcp"}
            data["mcp"]["cybermes"] = opencode_entry
        else:
            data.setdefault("mcp_servers", {})
            if data["mcp_servers"].get("cybermes") == cdef:
                return {"status": "unchanged", "details": "Already up-to-date in mcp_servers"}
            data["mcp_servers"]["cybermes"] = cdef

        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "injected", "details": f"Updated (backup: {Path(bak).name})" if bak else "Created config"}
        return {"status": "dry-run", "details": "Would inject mcp.cybermes"}

    if ctype == "json-continue":
        data = safe_read_json(file_path)
        if data and "_parseError" in data:
            return {"status": "error", "details": f"Invalid JSON: {data['_parseError']}"}
        if data is None:
            data = {}

        exp = data.setdefault("experimental", {})
        srvs = exp.setdefault("modelContextProtocolServers", [])

        idx = next((i for i, s in enumerate(srvs) if s.get("name") == "cybermes"), -1)
        if idx >= 0 and srvs[idx] == cdef:
            return {"status": "unchanged", "details": "Already up-to-date"}

        if idx >= 0:
            srvs[idx] = cdef
        else:
            srvs.append(cdef)

        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "injected", "details": f"Updated (backup: {Path(bak).name})" if bak else "Created config"}
        return {"status": "dry-run", "details": "Would inject experimental.modelContextProtocolServers"}

    if ctype == "json-zed":
        data = safe_read_json(file_path)
        if data and "_parseError" in data:
            return {"status": "error", "details": f"Invalid JSON: {data['_parseError']}"}
        if data is None:
            data = {}

        ctx = data.setdefault("context_servers", {})
        if ctx.get("cybermes") == cdef:
            return {"status": "unchanged", "details": "Already up-to-date"}

        ctx["cybermes"] = cdef
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "injected", "details": f"Updated (backup: {Path(bak).name})" if bak else "Created config"}
        return {"status": "dry-run", "details": "Would inject context_servers.cybermes"}

    if ctype == "yaml-hermes":
        content = file_path.read_text(encoding="utf-8") if file_path.is_file() else ""
        lines = content.splitlines() if content else []
        existing_range = _find_yaml_cybermes_range(lines)
        section = _find_yaml_mcp_servers_section(lines)
        indent = existing_range[2] if existing_range else "  "
        target_lines = _build_yaml_cybermes_lines(cdef, indent)

        if existing_range:
            start, end, _ = existing_range
            current_block = "\n".join(line.rstrip() for line in lines[start:end])
            target_block = "\n".join(target_lines)
            if current_block == target_block:
                return {"status": "unchanged", "details": "Already up-to-date in YAML"}
            updated = lines[:start] + target_lines + lines[end:]
            new_content = "\n".join(updated).rstrip("\n") + "\n"
        elif section:
            header_idx, _ = section
            updated = list(lines)
            if re.match(r"^mcp_servers:\s*(?:\{\s*\}|\[\s*\])", updated[header_idx]):
                updated[header_idx] = "mcp_servers:"
            updated[header_idx + 1:header_idx + 1] = target_lines
            new_content = "\n".join(updated).rstrip("\n") + "\n"
        else:
            prefix = "" if not content else ("\n" if content.endswith("\n") else "\n\n")
            new_content = content + prefix + "mcp_servers:\n" + "\n".join(target_lines) + "\n"

        if not dry_run:
            bak = create_backup(file_path)
            atomic_write_text(file_path, new_content)
            return {"status": "injected", "details": f"Updated (backup: {Path(bak).name})" if bak else "Created config"}
        return {"status": "dry-run", "details": "Would inject cybermes into YAML"}

    if ctype == "toml-codex":
        content = file_path.read_text(encoding="utf-8") if file_path.is_file() else ""
        lines = content.splitlines() if content else []
        existing_range = _find_toml_cybermes_range(lines)
        target_lines = _build_toml_cybermes_lines(cdef)

        if existing_range:
            start, end = existing_range
            current_block = "\n".join(line.rstrip() for line in lines[start:end])
            target_block = "\n".join(target_lines)
            if current_block == target_block:
                return {"status": "unchanged", "details": "Already up-to-date in TOML"}
            updated = lines[:start] + target_lines + lines[end:]
            new_content = "\n".join(updated).rstrip("\n") + "\n"
        else:
            prefix = "" if not content else ("\n" if content.endswith("\n") else "\n\n")
            new_content = content + prefix + "\n".join(target_lines) + "\n"

        if not dry_run:
            bak = create_backup(file_path)
            atomic_write_text(file_path, new_content)
            return {"status": "injected", "details": f"Updated (backup: {Path(bak).name})" if bak else "Created config"}
        return {"status": "dry-run", "details": "Would inject TOML block"}

    return {"status": "skipped", "details": "Unsupported format"}


def remove_config(client: dict, file_path: Path, dry_run: bool):
    if not file_path.is_file():
        return {"status": "not_found", "details": "File does not exist"}

    ctype = client["type"]
    if ctype in ("json-mcpServers", "json-cline"):
        data = safe_read_json(file_path)
        if not data or "_parseError" in data or not data.get("mcpServers", {}).get("cybermes"):
            return {"status": "unchanged", "details": "Cybermes not present"}
        del data["mcpServers"]["cybermes"]
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "removed", "details": f"Cleaned (backup: {Path(bak).name})" if bak else "Removed"}
        return {"status": "dry-run", "details": "Would remove mcpServers.cybermes"}

    if ctype == "json-vscode-servers":
        data = safe_read_json(file_path)
        if not data or "_parseError" in data or not data.get("servers", {}).get("cybermes"):
            return {"status": "unchanged", "details": "Cybermes not present"}
        del data["servers"]["cybermes"]
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "removed", "details": f"Cleaned (backup: {Path(bak).name})" if bak else "Removed"}
        return {"status": "dry-run", "details": "Would remove servers.cybermes"}

    if ctype == "json-mcp_servers":
        data = safe_read_json(file_path)
        if not data or "_parseError" in data:
            return {"status": "unchanged", "details": "Cybermes not present"}
        has_removed = False
        if "mcp" in data and isinstance(data["mcp"], dict) and "cybermes" in data["mcp"]:
            del data["mcp"]["cybermes"]
            has_removed = True
        if "mcp_servers" in data and isinstance(data["mcp_servers"], dict) and "cybermes" in data["mcp_servers"]:
            del data["mcp_servers"]["cybermes"]
            has_removed = True
        if not has_removed:
            return {"status": "unchanged", "details": "Cybermes not present"}
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "removed", "details": f"Cleaned (backup: {Path(bak).name})" if bak else "Removed"}
        return {"status": "dry-run", "details": "Would remove mcp.cybermes"}

    if ctype == "json-continue":
        data = safe_read_json(file_path)
        srvs = (data or {}).get("experimental", {}).get("modelContextProtocolServers")
        if not data or "_parseError" in data or not isinstance(srvs, list):
            return {"status": "unchanged", "details": "Cybermes not present"}
        filtered = [s for s in srvs if s.get("name") != "cybermes"]
        if len(filtered) == len(srvs):
            return {"status": "unchanged", "details": "Cybermes not present"}
        data["experimental"]["modelContextProtocolServers"] = filtered
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "removed", "details": f"Cleaned (backup: {Path(bak).name})" if bak else "Removed"}
        return {"status": "dry-run", "details": "Would remove from experimental.modelContextProtocolServers"}

    if ctype == "json-zed":
        data = safe_read_json(file_path)
        if not data or "_parseError" in data or not data.get("context_servers", {}).get("cybermes"):
            return {"status": "unchanged", "details": "Cybermes not present"}
        del data["context_servers"]["cybermes"]
        if not dry_run:
            bak = create_backup(file_path)
            safe_write_json(file_path, data, False)
            return {"status": "removed", "details": f"Cleaned (backup: {Path(bak).name})" if bak else "Removed"}
        return {"status": "dry-run", "details": "Would remove context_servers.cybermes"}

    if ctype == "yaml-hermes":
        content = file_path.read_text(encoding="utf-8") if file_path.is_file() else ""
        lines = content.splitlines()
        existing_range = _find_yaml_cybermes_range(lines)
        if not existing_range:
            return {"status": "unchanged", "details": "Cybermes not present"}
        start, end, _ = existing_range
        remaining = lines[:start] + lines[end:]
        cleaned = re.sub(r"\n{3,}", "\n\n", "\n".join(remaining)).strip()
        if not dry_run:
            bak = create_backup(file_path)
            atomic_write_text(file_path, f"{cleaned}\n" if cleaned else "")
            return {"status": "removed", "details": f"Cleaned (backup: {Path(bak).name})" if bak else "Removed"}
        return {"status": "dry-run", "details": "Would remove cybermes block from YAML"}

    if ctype == "toml-codex":
        content = file_path.read_text(encoding="utf-8") if file_path.is_file() else ""
        removed_any, cleaned = _remove_toml_cybermes(content)
        if not removed_any:
            return {"status": "unchanged", "details": "Cybermes not present"}
        if not dry_run:
            bak = create_backup(file_path)
            atomic_write_text(file_path, cleaned)
            return {"status": "removed", "details": f"Cleaned (backup: {Path(bak).name})" if bak else "Removed"}
        return {"status": "dry-run", "details": "Would remove [mcp_servers.cybermes] from TOML"}

    return {"status": "skipped", "details": "Unsupported config format"}


def check_status(client: dict, file_path: Path):
    if not file_path or not file_path.is_file():
        return {"installed": False, "configured": False, "details": "Not detected"}

    ctype = client["type"]
    if ctype in ("json-mcpServers", "json-cline"):
        data = safe_read_json(file_path)
        has_cb = bool(data and "_parseError" not in data and data.get("mcpServers", {}).get("cybermes"))
        return {"installed": True, "configured": has_cb, "details": "Configured" if has_cb else "Detected (Missing Cybermes)"}

    if ctype == "json-vscode-servers":
        data = safe_read_json(file_path)
        has_cb = bool(data and "_parseError" not in data and data.get("servers", {}).get("cybermes"))
        return {"installed": True, "configured": has_cb, "details": "Configured" if has_cb else "Detected (Missing Cybermes)"}

    if ctype == "json-mcp_servers":
        data = safe_read_json(file_path)
        has_cb = bool(
            data
            and "_parseError" not in data
            and (
                (isinstance(data.get("mcp"), dict) and "cybermes" in data["mcp"])
                or (isinstance(data.get("mcp_servers"), dict) and "cybermes" in data["mcp_servers"])
            )
        )
        return {"installed": True, "configured": has_cb, "details": "Configured" if has_cb else "Detected (Missing Cybermes)"}

    if ctype == "json-continue":
        data = safe_read_json(file_path)
        srvs = (data or {}).get("experimental", {}).get("modelContextProtocolServers", [])
        has_cb = bool(data and "_parseError" not in data and isinstance(srvs, list) and any(s.get("name") == "cybermes" for s in srvs))
        return {"installed": True, "configured": has_cb, "details": "Configured" if has_cb else "Detected (Missing Cybermes)"}

    if ctype == "json-zed":
        data = safe_read_json(file_path)
        has_cb = bool(data and "_parseError" not in data and data.get("context_servers", {}).get("cybermes"))
        return {"installed": True, "configured": has_cb, "details": "Configured" if has_cb else "Detected (Missing Cybermes)"}

    if ctype == "yaml-hermes":
        content = file_path.read_text(encoding="utf-8")
        has_cb = _find_yaml_cybermes_range(content.splitlines()) is not None
        return {"installed": True, "configured": has_cb, "details": "Configured" if has_cb else "Detected (Missing Cybermes)"}

    if ctype == "toml-codex":
        content = file_path.read_text(encoding="utf-8")
        has_cb = _find_toml_cybermes_range(content.splitlines()) is not None
        return {"installed": True, "configured": has_cb, "details": "Configured" if has_cb else "Detected (Missing Cybermes)"}

    return {"installed": True, "configured": False, "details": "Detected"}


def main():
    parser = argparse.ArgumentParser(description=f"Cybermes MCP Universal Multi-Client Auto-Installer v{VERSION}")
    parser.add_argument("--all", action="store_true", help="Target all detected clients")
    parser.add_argument("--dry-run", action="store_true", help="Simulate execution without modifying files")
    parser.add_argument("--local", action="store_true", help="Use local compiled binary (tools/bin/cybermes-mcp or bin/cybermes-mcp)")
    parser.add_argument("--global", "-g", dest="use_global", action="store_true", help="Wire clients to global 'cybermes-mcp' command")
    parser.add_argument("--force", action="store_true", help="Generate config files even if client not detected")
    parser.add_argument("--status", action="store_true", help="Display client discovery and configuration matrix")
    parser.add_argument("--uninstall", action="store_true", help="Cleanly remove Cybermes MCP configuration")
    parser.add_argument("--clients", type=str, help="Comma-separated client IDs to target")
    parser.add_argument("--opencode", action="store_true", help="Target only OpenCode Interpreter")
    parser.add_argument("--gemini", action="store_true", help="Target only Antigravity / Gemini")
    parser.add_argument("--gemini-cli", dest="gemini_cli", action="store_true", help="Target only Gemini CLI")
    parser.add_argument("--vscode", "--copilot", dest="vscode", action="store_true", help="Target only VS Code (GitHub Copilot MCP)")
    parser.add_argument("--cursor", action="store_true", help="Target only Cursor IDE")
    parser.add_argument("--claude", action="store_true", help="Target only Claude Desktop")
    parser.add_argument("--claude-code", dest="claude_code", action="store_true", help="Target only Claude Code CLI")
    parser.add_argument("--windsurf", action="store_true", help="Target only Windsurf IDE")
    parser.add_argument("--cline", action="store_true", help="Target only Cline")
    parser.add_argument("--roo", action="store_true", help="Target only Roo Code")
    parser.add_argument("--continue", dest="continue_dev", action="store_true", help="Target only Continue.dev")
    parser.add_argument("--zed", action="store_true", help="Target only Zed Editor")
    parser.add_argument("--kilo", action="store_true", help="Target only Kilo Code")
    parser.add_argument("--hermes", action="store_true", help="Target only Hermes Agent")
    parser.add_argument("--codex", action="store_true", help="Target only Codex CLI")

    args = parser.parse_args()

    has_node = bool(shutil.which("node") or (sys.platform == "win32" and shutil.which("node.exe")))
    has_npx = bool(shutil.which("npx") or (sys.platform == "win32" and shutil.which("npx.cmd")))
    if not args.local and not args.use_global and not args.uninstall and not args.status and not (has_node and has_npx):
        missing = [label for label, found in (("node", has_node), ("npx", has_npx)) if not found]
        print(f"⚠️  Missing {' and '.join(missing)} on PATH — MCP clients will be configured with 'npx -y cybermes-mcp@latest'")
        print("    and will fail to start until Node.js (v18+, with npx) is installed: https://nodejs.org/")
        print("    Install Node.js, or re-run with --local or --global to use a compiled/global binary instead.\n")

    local_bin = get_local_binary_path() if args.local else None
    clients = get_client_definitions(use_local=args.local, local_bin=local_bin, use_global=args.use_global)

    direct_targets = []
    if args.opencode:
        direct_targets.append("opencode")
    if args.gemini:
        direct_targets.append("gemini")
    if args.gemini_cli:
        direct_targets.append("gemini-cli")
    if args.vscode:
        direct_targets.append("vscode")
    if args.cursor:
        direct_targets.append("cursor")
    if args.claude:
        direct_targets.append("claude-desktop")
    if args.claude_code:
        direct_targets.append("claude-code")
    if args.windsurf:
        direct_targets.append("windsurf")
    if args.cline:
        direct_targets.append("cline")
    if args.roo:
        direct_targets.append("roo-code")
    if args.continue_dev:
        direct_targets.append("continue")
    if args.zed:
        direct_targets.append("zed")
    if args.kilo:
        direct_targets.append("kilo")
    if args.hermes:
        direct_targets.append("hermes")
    if args.codex:
        direct_targets.append("codex")

    if direct_targets and not args.all:
        filter_list = direct_targets
    elif args.clients and not args.all:
        filter_list = [c.strip().lower() for c in args.clients.split(",")]
    else:
        filter_list = None

    if args.status:
        print(f"\n📊 Cybermes MCP Server — Client Discovery Matrix v{VERSION}")
        print("=" * 70)
        for client in clients:
            valid_paths = [p for p in client["paths"] if p]
            target_path = next((p for p in valid_paths if p.is_file()), valid_paths[0] if valid_paths else None)
            st = check_status(client, target_path)
            mark = "✓" if st["configured"] else ("!" if st["installed"] else "-")
            state_str = "[CONFIGURED]" if st["configured"] else ("[NOT WIRED]" if st["installed"] else "[NOT DETECTED]")
            print(f"  {mark} {client['name']:<28} {state_str:<16} {target_path}")
        print("=" * 70)
        print("💡 Run `python scripts/setup_mcp.py` to auto-inject into all un-wired clients.\n")
        return 0

    if args.uninstall:
        print(f"\n🗑️  Cybermes MCP Server — Uninstaller v{VERSION}")
        print("=" * 70)
        if args.dry_run:
            print("🔍 DRY RUN MODE ACTIVATED — No configuration files will be modified.\n")

        removed = 0
        for client in clients:
            if filter_list and client["id"] not in filter_list and client["name"].lower() not in filter_list:
                continue
            valid_paths = [p for p in client["paths"] if p]
            target_path = next((p for p in valid_paths if p.is_file()), None)
            if not target_path:
                continue
            res = remove_config(client, target_path, args.dry_run)
            if res["status"] in ("removed", "dry-run"):
                removed += 1
                print(f"  ✓ {client['name']:<28} -> [{res['status'].upper()}] {target_path} ({res['details']})")
        print("=" * 70)
        print(f"✨ Cleanup completed! Removed from {removed} client(s).\n")
        return 0

    # Default: Install / Auto-Inject
    print(f"\n🛡️  Cybermes MCP Server — Universal Auto-Installer v{VERSION}")
    print("=" * 70)
    if args.dry_run:
        print("🔍 DRY RUN MODE ACTIVATED — No configuration files will be modified.\n")

    injected = 0
    detected = 0

    for client in clients:
        if filter_list and client["id"] not in filter_list and client["name"].lower() not in filter_list:
            continue

        valid_paths = [p for p in client["paths"] if p]
        target_path = next((p for p in valid_paths if p.is_file()), None)
        if not target_path:
            if args.force and valid_paths:
                target_path = valid_paths[0]
            else:
                continue

        detected += 1
        res = inject_config(client, target_path, args.dry_run)

        if res["status"] in ("injected", "dry-run"):
            injected += 1
            print(f"  ✓ {client['name']:<28} -> [{res['status'].upper()}] {target_path} ({res['details']})")
        elif res["status"] == "unchanged":
            print(f"  = {client['name']:<28} -> [UNCHANGED] {target_path} ({res['details']})")
        elif res["status"] == "error":
            print(f"  ✗ {client['name']:<28} -> [ERROR] {target_path} ({res['details']})")

    print("=" * 70)
    print(f"🎉 Auto-installer finished! Evaluated: {detected}, Updated: {injected}")
    print("💡 Note: Fully quit and relaunch your AI client (Cursor, Claude, Windsurf, etc.) to reload MCP tools.")
    print("   For stdio/npx clients, launch from a NEW terminal so the updated PATH is inherited.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
