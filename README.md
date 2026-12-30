<div align="center">

# Cybermes

**Autonomous Offensive Security & Bug Bounty Automation Framework**

<p align="center">
  <a href="https://trendshift.io/repositories/176726?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-176726" target="_blank" rel="noopener noreferrer">
    <img src="https://trendshift.io/api/badge/trendshift/repositories/176726/daily?language=Python" alt="Zyrexnn%2FCybermes | Trendshift" width="250" height="55"/>
  </a>
</p>

[![Release](https://img.shields.io/badge/Release-v3.6.0-orange.svg)](https://github.com/Zyrexnn/Cybermes/releases)
[![Go: 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8.svg?logo=go&logoColor=white)](https://go.dev/)
[![Python: 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![MCP Server](https://img.shields.io/badge/MCP-Recommended-purple.svg)](docs/MCP_SETUP.md)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Docker-brightgreen.svg)](#quick-start)

<img src="assets/bannerterbaru.jpeg" alt="Cybermes Banner" width="100%" style="border-radius: 8px; margin: 18px 0;">

<p align="center">
  Authorized bug bounty hunting, reconnaissance, vulnerability verification, and structured reporting — powered by a native Go <b>MCP Server (<code>cybermes-mcp</code>)</b> with fail-closed scope guarding, DNS pinning, HMAC-signed provenance, PoE (0–4) verification, 200+ playbooks, and offline knowledge search.
</p>

[Quick Start](#quick-start) • [Architecture](#architecture) • [Workspace](#target-workspace) • [Toolchain](#toolchain) • [Docs](#documentation) • [Contact](#contact)

</div>

---

## Quick Start

### 1. Cybermes MCP Server *(Recommended for AI Agents)*

Connects all native guarded MCP security tools (live count via `npx -y cybermes-mcp doctor`), resources, and prompts to **15 AI clients**: **Google Antigravity / Gemini**, **Gemini CLI**, **VS Code (GitHub Copilot MCP)**, **Kilo Code**, **Cursor**, **Claude Desktop**, **Windsurf**, **Cline**, **Roo Code**, **OpenCode**, **Claude Code CLI**, **Continue.dev**, **Zed**, **Hermes**, and **Codex**.

> **Prerequisite:** Node.js v18+ (includes `npx`). For air-gapped / native Go builds, see [docs/MCP_SETUP.md](docs/MCP_SETUP.md).

```bash
# 1-click auto-detect & configure installed AI clients
npx -y cybermes-mcp install

# Target specific clients only
npx -y cybermes-mcp install --gemini --cursor --vscode

# Or install globally (zero npx startup overhead, offline-ready)
npm install -g cybermes-mcp
cybermes-mcp install --global

# Verify runtime, native binary, and live JSON-RPC handshake
npx -y cybermes-mcp doctor
npx -y cybermes-mcp status
```

**Manual config snippet** (per-client paths and options in [docs/MCP_SETUP.md](docs/MCP_SETUP.md)):

```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp@latest"]
    }
  }
}
```

> On Windows, wrap `npx` as `"command": "cmd", "args": ["/c", "npx", "-y", "cybermes-mcp@latest"]` (handled automatically by the installer). For local server toggling, caching, and backups, run `./mcp.sh` (Linux/macOS) or `.\mcp.bat` (Windows).

---

### 2. Standalone CLI Harness *(Optional — Terminal / CI)*

```bash
# Linux / macOS
git clone https://github.com/Zyrexnn/Cybermes.git && cd Cybermes
./setup.sh && nano .env
python3 tools/doctor.py
./cybermes "Assess https://example.com"
```

```powershell
# Windows (PowerShell)
git clone https://github.com/Zyrexnn/Cybermes.git; cd Cybermes
.\setup_windows.ps1; notepad .env
python tools\doctor.py
.\cybermes.bat "Assess https://example.com"
```

```bash
# Docker
cp .env.example .env && docker compose up -d
docker compose exec cybermes cybermes "Assess https://example.com"
```

> **Local sandbox:** Run `python3 examples/mock_vulnerable_app.py` (`http://127.0.0.1:8888`) to test safely against the included mock target.

---

## Architecture

### Cybermes MCP Architecture *(Primary Workflow)*

```mermaid
flowchart TB
    Host["AI Client / IDE (15 Supported Hosts)"] <-->|"JSON-RPC 2.0 (stdio)"| Server["cybermes-mcp (Native Go Server)"]

    subgraph Guard["Fail-Closed Security Boundary"]
        direction LR
        Scope["scope.yaml Validator"]
        HTTP["httpguard (DNS Pinning, SSRF Never-List, Rate & Budget)"]
        Root["os.OpenRoot Confinement & 0600 Storage"]
    end

    Server --> Guard

    subgraph Core["Native Tool Pillars (43 Tools via doctor)"]
        direction LR
        Recon["Discovery & API Ingest (probe, crawl, subdomain, passive, openapi)"]
        Audit["Active & Offline Audit (http_request, fuzz, idor, jwt, cors, race, nuclei)"]
        Intel["Offline Knowledge & Skills (search_knowledge, 200+ SOPs)"]
        Report["Verify & Reporting (compare, coverage, retest, aggregate, pdf, export)"]
    end

    Guard --> Core
    Core --> ReconStore["recon/TARGET_SLUG/ (HMAC-Signed Captures)"]
    Core --> ReportStore["reports/TARGET_SLUG/ (Verified Deliverables)"]
```

### Provenance & Proof-of-Exploitation (PoE 0–4) Gate

```mermaid
flowchart LR
    Req["Guarded Capture"] --> Art["Raw Artifact (0600) + HMAC Manifest"]
    Art --> Verify["cybermes_verify_evidence & cybermes_compare"]
    Verify --> Gate{"Severity >= Medium?"}
    Gate -->|"Yes: PoE >= 2 Required"| Finding["reports/SLUG/findings/*.md"]
    Gate -->|"No: Info / Negative Test"| Notes["reports/SLUG/evidence/recon_notes.md"]
    Finding --> Out["SUMMARY.md • report.html • PDF • Signed ZIP"]
```

### Standalone Hermes CLI Flow *(Optional)*

```mermaid
flowchart LR
    CLI["Terminal / CI Input"] --> Agent["Hermes Agent"]
    Agent --> GuardExec["scripts/guard_exec.sh (scope.yaml)"]
    GuardExec --> Tools["Recon & Scan Binaries"]
    Tools --> Pipe["smart_pipe (Token Filter)"]
    Pipe --> Out["recon/ & reports/SLUG/"]
```

### MCP vs. Standalone CLI

| Dimension | Cybermes MCP *(Recommended)* | Hermes CLI *(Optional)* |
| :--- | :--- | :--- |
| **Interface** | JSON-RPC 2.0 (`stdio`) for AI IDEs/agents | Terminal / PowerShell / Docker |
| **Security Guard** | Built-in `httpguard` (DNS pinning, budget, rate) | `scripts/guard_exec.sh` wrapper |
| **Evidence Gate** | HMAC-SHA256 manifests + server-computed PoE 0–4 | Raw traces & standalone PoCs |
| **Token Control** | Structured JSON + paginated `cybermes_read_artifact` | Streaming Go `smart_pipe` |
| **Best For** | AI-assisted assessments | Headless scripts & CI |

---

## Target Workspace

Each assessment isolates artifacts under target-scoped directories:

```text
Cybermes/
├── recon/<TARGET_SLUG>/          # Raw captures & HMAC-signed manifests (0600)
│   ├── subdomains.txt
│   └── endpoints.txt
└── reports/<TARGET_SLUG>/        # Verified findings & final deliverables
    ├── SUMMARY.md                # Consolidated executive findings matrix
    ├── metadata.json             # Structured JSON metrics
    ├── report.html               # Interactive HTML report
    ├── REPORT_<target>.pdf       # Print-ready PDF export
    ├── findings/                 # Confirmed vulnerabilities only (low..critical)
    ├── pocs/                     # Standalone minimal-impact PoC scripts
    └── evidence/                 # Raw logs, screenshots & recon_notes.md
```

---

## Toolchain

| Tool | Type | Purpose | Usage |
| :--- | :--- | :--- | :--- |
| `cybermes-mcp` | Go / NPX | Native MCP server for AI clients | `npx -y cybermes-mcp@latest` |
| `smart_pipe` | Go | Stream output filter & context saver | `katana -u <url> \| smart_pipe --target <slug> --tool katana` |
| `secret_scan` | Go | Multi-pattern credential leak scanner | `secret_scan recon/<slug>/` |
| `search_knowledge` | Go | Offline exploit & payload search | `search_knowledge "jwt algorithm confusion"` |
| `aggregate_reports` | Go | Findings indexer & report compiler | `aggregate_reports <slug>` |
| `subfinder` / `httpx` / `katana` | External | Recon, probing & crawling (SHA-256 verified installer) | `subfinder -d <target> -silent` |
| `ffuf` / `nuclei` | External | Fuzzing & template scanning | `nuclei -u <url> -tags cve` |
| `doctor.py` | Python | Environment diagnostics & repair | `python3 tools/doctor.py --fix` |
| `generate_pdf.py` | Python | HTML & PDF report generator | `python3 tools/generate_pdf.py <slug>` |

*(All external security binaries are downloaded with SHA-256 verification via `tools/update_tools.sh` / `tools/update_tools.ps1`.)*

---

## Documentation

- [MCP Setup Guide](docs/MCP_SETUP.md) — Per-client paths, manual snippets, and flags for all 15 AI clients.
- [Windows Installation Guide](docs/INSTALL_WINDOWS.md) — PowerShell, WSL2, and Windows troubleshooting.
- [Prompt Engineering Guide](docs/prompt_guide.md) — Structuring assessment prompts effectively.
- [Tools & Skills Reference](docs/tools_and_skills.md) — Built-in tools and 200+ playbooks.
- [Telegram Gateway Setup](docs/telegram_setup.md) — Remote execution via Telegram.
- [Troubleshooting & FAQ](docs/troubleshooting.md) — Common errors and fixes.

---

## Acknowledgments & Contributors

Built with open-source security research and tooling including **ProjectDiscovery Suite**, **HackTricks**, **PayloadsAllTheThings**, **SecLists**, **FFuF**, **Hermes-Agent**, **Claude-BugHunter**, and **Hack-Skills**. Full notices and licenses are listed in [ATTRIBUTION.md](ATTRIBUTION.md).

<a href="https://github.com/Zyrexnn/Cybermes/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=Zyrexnn/Cybermes" alt="Cybermes Contributors" />
</a>

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CONTRIBUTORS.md](CONTRIBUTORS.md) to get involved.

---

## Contact

For inquiries, bug reports, or questions regarding Cybermes, contact **[ikhsannovriansyah34@gmail.com](mailto:ikhsannovriansyah34@gmail.com)**.

---

## License & Disclaimer

Licensed under the [Apache License 2.0](LICENSE) (third-party materials retain their original licenses per [ATTRIBUTION.md](ATTRIBUTION.md)).

> **IMPORTANT:** Cybermes is strictly for **authorized security testing**, **legitimate bug bounty research**, and **educational use**. Testing targets without explicit prior written permission is illegal. The maintainers assume no liability for misuse or damage.
