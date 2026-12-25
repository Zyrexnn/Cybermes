# 🔌 Cybermes MCP Server — Universal AI Client Setup & Integration Guide

The **Cybermes MCP Server** implements the official **Model Context Protocol (MCP) JSON-RPC 2.0** standard over `stdio` transport. It is **100% Provider-Agnostic and Model-Agnostic** — compatible with any AI foundation model (**Claude 3.7/3.5, GPT-4o/o3, DeepSeek R1/V3, Gemini 2.0/1.5 Pro, Llama 3.3, Qwen 2.5 Coder**) and any MCP-enabled client (**Google Antigravity / Gemini CLI & IDE, Cursor, Kilo Code, Claude Desktop, Windsurf, OpenCode, Cline, Roo Code, Claude Code CLI, Continue.dev, Zed, Hermes, Codex**, etc.).

---

## ⚡ Quick Decision Matrix: Which Installation Method to Use?

| Method | Best For | Prerequisites | Command |
| :--- | :--- | :--- | :--- |
| **Method 0 (NPX Auto-Wizard)** | Fastest setup, zero manual editing | Node.js (v18+) | `npx -y cybermes-mcp install` |
| **Method 1 (Global Binary)** | Zero-latency, instant startup, offline | Node.js (v18+) | `npm i -g cybermes-mcp`<br>`cybermes-mcp install --global` |
| **Method 2 (Targeted Flags)** | Configuring 1 or 2 specific IDEs only | Node.js (v18+) | `npx cybermes-mcp install --gemini --cursor` |
| **Method 3 (Native Go)** | Air-gapped / Enterprise / Core Devs | Go compiler (v1.23+) | `go build -o tools/bin/cybermes-mcp ./cmd/cybermes-mcp` |

---

## 🚀 Method 0: Universal 1-Click Auto-Installer (Recommended)

Cybermes includes an intelligent, non-destructive **Universal Auto-Injector** that automatically detects your installed AI clients across **Windows, macOS, and Linux**, creates timestamped backups of your configurations (`.bak`), and cleanly wires Cybermes into your selected clients.

### 1. Interactive 2-Step Terminal Setup Wizard
Run the interactive wizard in your terminal:
```bash
npx -y cybermes-mcp install
```
- **Step 1 (Execution Mode)**: Choose between **Global Executable** (`cybermes-mcp`) or **NPX On-Demand** (`npx -y cybermes-mcp`).
- **Step 2 (Provider Selection)**: Multi-select checklist with arrow keys (`↑/↓`), spacebar (`Space`), select all (`a`), and confirm (`Enter`).

---

### 2. Targeted Provider Installation (Selective Flags)

You can target specific AI IDEs directly without going through the wizard:

```bash
# Configure ONLY Google Antigravity / Gemini:
npx -y cybermes-mcp install --gemini

# Configure ONLY Kilo Code IDE:
npx -y cybermes-mcp install --kilo

# Configure Antigravity / Gemini and Cursor together:
npx -y cybermes-mcp install --gemini --cursor

# Configure Claude Desktop and OpenCode:
npx -y cybermes-mcp install --claude --opencode
```

---

### 3. Global Installation (Zero NPX Overhead & Offline Ready)

Installing globally gives you instant startup without waiting for remote package checks:

```bash
# 1. Install package globally:
npm install -g cybermes-mcp

# 2. Selectively configure clients with global binary:
cybermes-mcp install --gemini --kilo --global

# 3. Or configure ALL detected clients with global binary:
cybermes-mcp install --all --global
```

---

## 🧰 Universal CLI Command Reference

The `cybermes-mcp` CLI contains built-in diagnostic and management utilities:

```bash
# View full colored documentation & contextual manuals:
npx -y cybermes-mcp -help
npx -y cybermes-mcp help install

# Perform deep healthcheck, binary audit & live JSON-RPC handshake:
npx -y cybermes-mcp doctor

# View configuration and discovery status across all AI IDEs:
npx -y cybermes-mcp status

# Inspect full capability table of all 14 active MCP tools and permissions:
npx -y cybermes-mcp tools

# Search 200+ offline security playbooks directly in terminal:
npx -y cybermes-mcp skills jwt
npx -y cybermes-mcp skills idor

# Manage persistent settings in ~/.cybermes/config.json:
cybermes-mcp config get workspace
cybermes-mcp config set rateLimit 15
cybermes-mcp config list

# Cleanly uninstall Cybermes configuration from AI clients:
npx -y cybermes-mcp uninstall
```

---

## 💻 Manual Configuration by AI Client

If you prefer to configure your AI clients manually, add the JSON/YAML/TOML snippets below to your respective config file:

### 1. Google Antigravity / Gemini
Config Location: `~/.gemini/config/mcp_config.json`
```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 2. Cursor IDE
Config Location: `~/.cursor/mcp.json` (or workspace `.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 3. Kilo Code IDE (VS Code Extension / Standalone)
Config Location: `~/.kilo/mcp.json`
```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 4. Claude Desktop
Config Location:
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 5. Claude Code CLI (`claude mcp`)
Run directly in terminal:
```bash
claude mcp add cybermes npx -- -y cybermes-mcp
```
Or add to `~/.claude.json`:
```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 6. Windsurf IDE (Codeium)
Config Location: `~/.codeium/windsurf/mcp_config.json`
```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 7. Cline & Roo Code (VS Code Extensions)
Open extension MCP settings and add:
```json
{
  "mcpServers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"],
      "disabled": false,
      "autoApprove": [
        "cybermes_generate_pdf",
        "cybermes_search_knowledge",
        "cybermes_list_skills",
        "cybermes_get_skill",
        "cybermes_scan_secrets",
        "cybermes_validate_scope"
      ]
    }
  }
}
```

---

### 8. OpenCode Interpreter
Config Location: `~/.config/opencode/opencode.json` (or project `opencode.json`)
```json
{
  "mcp_servers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 9. Continue.dev
Config Location: `~/.continue/config.json`
```json
{
  "experimental": {
    "modelContextProtocolServers": [
      {
        "name": "cybermes",
        "transport": {
          "type": "stdio",
          "command": "npx",
          "args": ["-y", "cybermes-mcp"]
        }
      }
    ]
  }
}
```

---

### 10. Zed Editor
Config Location: `~/.config/zed/settings.json`
```json
{
  "context_servers": {
    "cybermes": {
      "command": "npx",
      "args": ["-y", "cybermes-mcp"]
    }
  }
}
```

---

### 11. Hermes Agent
Config Location: `~/.hermes/config.yaml`
```yaml
mcp_servers:
  cybermes:
    command: "npx"
    args: ["-y", "cybermes-mcp"]
```

---

### 12. Codex CLI
Config Location: `~/.codex/config.toml`
```toml
[mcp_servers.cybermes]
command = "npx"
args = ["-y", "cybermes-mcp"]
```

---

## 🛠️ Method 3: Local Go Binary (Enterprise & Air-Gapped)

For offline environments or custom security engine builds:

```bash
# 1. Build native MCP binary:
go build -o tools/bin/cybermes-mcp.exe ./cmd/cybermes-mcp

# 2. Auto-wire clients to local binary:
npx -y cybermes-mcp install --local

# 3. Or specify absolute path in config:
# Windows:
# "command": "C:\\path\\to\\Cybermes\\tools\\bin\\cybermes-mcp.exe"
# Linux/macOS:
# "command": "/path/to/Cybermes/tools/bin/cybermes-mcp"
```

---

## 🛡️ Complete Capabilities Catalog (34 Tools, Resources & Prompts)

### 🛠️ 34 Native MCP Tools
| Tool Name | Engine & Scope | Auto-Approve | Purpose |
| :--- | :--- | :---: | :--- |
| `cybermes_generate_pdf` | PDF Engine / `chromedp` | ✔ Yes | Export pixel-perfect executive PDF security reports and interactive HTML dashboards (with CSP & link sanitization). |
| `cybermes_aggregate_report` | Aggregator Engine | ○ Ask | Compiles findings into `SUMMARY.md`, `metadata.json`, and `report.html`. |
| `cybermes_validate_scope` | Scope Guard | ✔ Yes | Pre-flight validation against fail-closed `scope.yaml` (Wildcard, CIDR, Exclude, `restricted`/`allowed`, DNS never-list). |
| `cybermes_http_probe` | Native Go / `httpx` | ○ Ask | Scope-guarded web probing, TLS inspection, tech detection, non-lossy raw capture + provenance manifest. |
| `cybermes_http_request` | `httpguard` Transport | ○ Ask | Arbitrary method HTTP client with DNS pinning, `auth_profile` redaction, persistent budget, and provenanced capture. |
| `cybermes_recon_crawl` | Native Go / `katana` | ○ Ask | Smart Pipe crawler + JS bundle/`robots.txt`/`sitemap.xml`/sourcemap discovery with scope post-filtering. |
| `cybermes_subdomain_discovery`| Subfinder / crt.sh | ✔ Yes | Dual-engine subdomain discovery persisted non-lossy to `recon/<slug>/subdomains.txt`. |
| `cybermes_fuzz_endpoints` | ffuf / Worker Pool | ✔ Yes | Guarded fuzzer with soft-404 auto-calibration, bounded recursion, custom methods, and parameter mining. |
| `cybermes_nmap_scan` | nmap / Native Go | ○ Ask | Rate-limited TCP port discovery & service fingerprinting with DNS/scope validation. |
| `cybermes_nuclei_scan` | Nuclei (On-Demand) | ○ Ask | Targeted template scanning with template ID allowlisting, `auth_profile`/headers, and provenanced dumps. |
| `cybermes_search_knowledge` | Offline Index Engine | ✔ Yes | Sub-50ms query against 1,780+ curated security payload & methodology files (cached mtime/hash index). |
| `cybermes_get_doc` | Confined Reader | ✔ Yes | Safe paginated reader for knowledge base documents. |
| `cybermes_list_skills` | Metadata Index | ✔ Yes | Paginated catalog of 200+ security playbooks and methodology SOPs. |
| `cybermes_get_skill` | Markdown Parser | ✔ Yes | Retrieve complete security playbooks (e.g. `hunt-idor`, `hunt-llm-ai`, `jwt-oauth`). |
| `cybermes_scan_secrets` | 48 Regex Patterns | ✔ Yes | Workspace-confined (`os.Root`) credential scanner with local `0600` raw dump and masked MCP output. |
| `cybermes_filter_stream` | Smart Pipe Scoring | ✔ Yes | Entropy & high-signal stream filtering to conserve LLM context window tokens. |
| `cybermes_read_artifact` | Confined Reader | ✔ Yes | Symlink-safe paginated reader/grep for `recon/` and `reports/` artifacts. |
| `cybermes_verify_evidence` | Provenance Verifier | ✔ Yes | Verifies HMAC provenance manifest, SHA-256, verbatim response quotes, and server-computed differential (PoE 0–4). |
| `cybermes_compare` | Differential Engine | ✔ Yes | Server-side comparison between two provenanced captures using manifest-derived timing. |
| `cybermes_record_finding` | PoE-Gated Manager | ○ Ask | Records verified findings (severity >= medium requires provenanced PoE >= 2) with 4-axis `vuln_class` dedup. |
| `cybermes_record_evidence` | Evidence Logger | ✔ Yes | Logs informational observations and negative tests to `reports/<slug>/evidence/recon_notes.md`. |
| `cybermes_record_coverage` | Coverage Ledger | ✔ Yes | Atomically upserts `(vuln_class, endpoint, role)` testing coverage to `coverage.json`. |
| `cybermes_coverage_frontier`| Frontier Analyzer | ✔ Yes | Computes uncovered `vuln_class × endpoint × role` testing grid cells and gate readiness. |
| `cybermes_retest_finding` | Retest Verifier | ○ Ask | Re-runs guarded capture for a recorded finding to determine `still_vulnerable` vs `fixed`. |
| `cybermes_list_findings` | Read-Only Indexer | ✔ Yes | Strictly read-only paginated listing of confirmed findings (zero disk writes). |
| `cybermes_export_curl` | Replay Exporter | ✔ Yes | Exports provenanced HTTP captures as safe, shell-escaped `curl` commands with `$ENV_VAR` placeholders. |
| `cybermes_oob_helper` | OOB Marker / Live | ✔ Yes | Offline RFC 1123 correlation marker generator + opt-in live interactsh poller (`allow_live=true`). |
| `cybermes_ingest_api` | OpenAPI / GraphQL | ✔ Yes | Parses OpenAPI 3/Swagger 2 (JSON/YAML) & GraphQL introspection into `recon/<slug>/api_inventory.json`. |
| `cybermes_passive_urls` | gau / wayback / CDX | ✔ Yes | Scope-filtered historical URL archive collection saved to `recon/<slug>/passive_urls.txt`. |
| `cybermes_race_test` | Synchronized Burst | ○ Ask | Runs synchronized parallel guarded HTTP requests to detect TOCTOU/race anomalies. |
| `cybermes_jwt_inspect` | Offline JWT Audit | ✔ Yes | Decodes JWTs and checks `alg:none`, expiration, and weak HMAC secrets offline. |
| `cybermes_idor_matrix` | Cross-Account Matrix| ○ Ask | Automated two-profile (`profile_a` vs `profile_b`) access-control differential matrix. |
| `cybermes_verify_export` | Offline ZIP Verifier| ✔ Yes | Creates/verifies tamper-evident ZIP evidence bundles with `MANIFEST.sha256.json`. |
| `cybermes_check_environment`| Diagnostic Engine | ✔ Yes | Read-only environment and toolchain readiness diagnostic. |

---

### 📂 MCP Resources & URI Schemes
| Resource URI | Type | Description |
| :--- | :---: | :--- |
| `skills://index` | Static | Catalog index of all 200+ security playbooks. |
| `skills://{skill_name}` | Dynamic | Full markdown SOP for any skill (e.g. `skills://hunt-idor`). |
| `reports://index` | Static | Overview matrix of all active engagement workspaces and severity statistics. |
| `reports://{target_slug}/summary` | Dynamic | Real-time `SUMMARY.md` engagement report for a specific target. |
| `knowledge://cheatsheets` | Static | Curated index of payload categories and methodologies. |

---

## 🧪 Post-Installation Verification

1. Restart your AI IDE / Client.
2. In your chat window, enter this test prompt:
   > *"Check Cybermes system health and search knowledge base for JWT authentication bypasses."*
3. Your AI model will execute `cybermes_search_knowledge` and return structured security intelligence instantly.

---

## ⚡ Recommended AI Provider & Model Gateway: Infistar.cc

When conducting autonomous security testing, heavy reconnaissance, or multi-agent loops (e.g. Hermes, Cursor, Google Antigravity), token usage and upstream rate limits can become bottlenecks.

We recommend **[Infistar.cc](https://www.infistar.cc/register?aff=C92NALGX&ref_source=link)** as an official AI infrastructure partner for Cybermes:
- **Up to 99% off**: from 0.1x official pricing.
- **Official upstreams, 100% genuine models**: no downgrades, no dilution, every model verifiable.
- **1,000+ redundant routes with automatic failover**: one route stumbles, the next takes over.
- **200+ models from 16 brands**: text, image and video with one key.
- **Recommended by 100+ top open-source projects**, the largest with 100k+ stars.
- 🎯 **Run Cybermes multi-model agent workflows with one API key** instead of managing separate accounts.
- 🎁 **Cybermes community perk**: sign up through the exclusive link and get **CNY 5 free** (Referral Code: `C92NALGX`).

👉 **[Sign up & Claim CNY 5 Free Credit](https://www.infistar.cc/register?aff=C92NALGX&ref_source=link)** *(Referral Code: `C92NALGX`)*

For full configuration instructions, see the **[Infistar Integration Guide](INFISTAR_SETUP.md)**.

