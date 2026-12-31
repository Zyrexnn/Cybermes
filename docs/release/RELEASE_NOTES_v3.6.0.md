# Release Notes — Cybermes v3.6.0

Cybermes `v3.6.0` is a major security, verification, and capability upgrade expanding the native Go MCP server (`cybermes-mcp`) from **18 → 43 tools**, enforcing **fail-closed scope guarding** with DNS pinning and persistent request budgets, and introducing **HMAC-signed artifact provenance with deterministic PoE (0–4) verification**.

---

## Highlights

### 1. Fail-Closed Scope Guard, DNS Pinning & Hermes Harness Alignment
- Hardened `pkg/scope` and `pkg/httpguard` to load scope configs fail-closed, enforce `noise_profile` and persistent `max_requests` budgets, pin DNS resolution against SSRF never-lists, and re-validate every redirect hop.
- Closed argument-parsing scope bypasses in `scripts/guard_exec.sh` with per-tool allowlists that reject unknown tools, unknown flags, attached `-iL`, CIDR suffixes, integer/IPv6 bypasses, and validate every positional target (`f17896a`).
- Aligned `AGENTS.md`, MCP server instructions, all 6 MCP prompt templates, and Hermes CLI harness defaults to the fail-closed contract.

### 2. HMAC Provenance & Proof of Exploitation (PoE 0–4)
- Added `pkg/provenance` (HMAC-signed manifests for captured artifacts under `recon/<target_slug>/`) and `pkg/verify` (server-side differential analysis ignoring volatile headers with manifest-derived timing).
- Enforced PoE verification gates in `cybermes_record_finding` for `severity >= medium`, preventing free-form notes in `recon_notes.md` from acting as vulnerability proof.
- Added untrusted content envelopes, symlink-safe path confinement, masked secret output with `0600` local raw persistence, and tamper-evident offline evidence ZIP export (`cybermes_verify_export`).

### 3. Capability Expansion (18 → 43 Native MCP Tools)
- **Recon & Discovery:** `cybermes_ingest_api` (OpenAPI 3 / Swagger 2 / GraphQL schema ingestion), `cybermes_passive_urls`, `cybermes_js_mine` (JS & `.map` sourcemap miner), `cybermes_param_discover`, `cybermes_takeover_scan`, `cybermes_email_security` (SPF/DMARC/DKIM DNS TXT), plus injectable CNAME/A resolution in `cybermes_subdomain_discovery`.
- **Active & Offline Security Auditing:** `cybermes_http_request`, `cybermes_idor_matrix`, `cybermes_injection_probe` (SSTI/XXE/CRLF differential oracle), `cybermes_cors_test`, `cybermes_open_redirect`, `cybermes_graphql_audit`, `cybermes_cookie_audit`, `cybermes_race_test`, `cybermes_jwt_inspect`, and `cybermes_oob_helper`.
- **Verification, Artifacts & Coverage:** `cybermes_read_artifact`, `cybermes_get_doc`, `cybermes_verify_evidence`, `cybermes_compare`, `cybermes_export_curl`, `cybermes_verify_export`, `cybermes_record_coverage`, `cybermes_coverage_frontier`, and `cybermes_retest_finding`.
- Synchronized `npm/src/commands/tools.js` (`cybermes-mcp tools`) with all 43 tools, 5 MCP resources, and 6 MCP prompt templates.

### 4. Reporting, Caching, Benchmarks & CI
- Added 3-axis SHA-256 fingerprint dedup with `vuln_class`, coverage frontier ledger, atomic report writes, and HTML XSS/CSP hardening.
- Persisted mtime/hash knowledge search cache, paginated skills & findings listings, and added `tests/bench` effectiveness scorecard & scope-leak gate (`0284078`) plus `//go:build integration` smoke tests.
- Enabled `go vet` and benchmark checks in CI, aligned version manifests to `3.6.0` (`7f4da10`), fixed tag prefix handling in `.github/workflows/mcp-release.yml`, and restored `.github/dependabot.yml` (without the removed `/tools/strix` `uv` entry).

### 5. Post-Audit & UX Hardening
- Hardened `FindProjectRoot()` in `pkg/mcp/server.go` to require Cybermes markers (`scope.yaml`, `knowledge/`, or `skills/`) alongside `AGENTS.md` (and check direct `Cybermes/` child directories) so parent multi-repo workspaces no longer shadow the repository root.
- Hardened MCP install UX (`#103`): Node.js/`npx` preflight checks, live handshake tool-count reporting in `doctor`, untruncated config path display, and relaunch guidance.
- Updated `tools/validate_skills.py` to validate nested skill category folders (`skills/general/*`, `skills/security/*`) and isolated `npm/test.js` non-TTY prompt checks so tests never hang inside PTY harnesses.
- Removed unused vendored `tools/strix/`, `tools/sqlmap/`, unindexed knowledge media, and retired sponsorship assets.

### 6. Cross-Platform MCP Install Security, Parity & New Clients
- **Supply-Chain & Download Integrity:** Enforced fail-closed SHA-256 checksum verification (`checksums.txt` / ProjectDiscovery `*_checksums.txt`), HTTPS-only GitHub host allowlists, timeouts, and cleanup in `npm/src/utils/binary.js`, `tools/update_tools.sh` (structured JSON parsing via `python3`/`jq`), and `tools/update_tools.ps1` (random temp directories & `-TimeoutSec`) (`ecb8ea2`, `58e22db`).
- **Setup & Manager Hardening:** Replaced world-writable default ACL (`o::rwx`) with `0750`/`o::---` in `setup.sh`, enforced `chmod 700 .hermes` and `chmod 600` on sensitive files (`.env`, `.hermes/.env`, `.hermes/auth.json`, `.hermes/config.yaml`), restricted `chmod +x` to regular non-dot binaries, switched optional MCP installs to `npm ci --omit=dev` with pinned fallbacks (`a9751c7`), and removed `shell=IS_WINDOWS` plus added strict npm package validation in `scripts/mcp.py` (`7e9748b`).
- **Auto-Approve, Windows NPX & Atomic Writes:** Restricted `DEFAULT_AUTO_APPROVE` to 5 read-only/local tools (`search_knowledge`, `list_skills`, `get_skill`, `validate_scope`, `filter_stream`), wrapped Windows `npx` launches with `cmd /c npx -y cybermes-mcp@latest`, fixed OpenCode `mcp.cybermes` status/uninstall handling, implemented atomic writes with POSIX permission preservation, hardened YAML (Hermes) & TOML (Codex) section-aware updates/removal (including nested `[mcp_servers.cybermes.env]`), and fixed `update.js` to explicitly refresh the release binary cache (`b4fcbbd`, `79dd6d0`, `beeb252`).
- **New Clients & Node/Python Parity:** Added **VS Code (GitHub Copilot MCP)**, **Gemini CLI**, and **Kilo Code VS Code extension** fallback paths, and brought `scripts/setup_mcp.py` to full parity with `npm/` (`gemini`, `--global`/`-g`, `--all`, `@latest`, `bin/cybermes-mcp`) (`b4fcbbd`, `a300e92`).
- **Tests & CI/CD:** Isolated `HOME`/`USERPROFILE`/`APPDATA` in `npm/test.js` (27 suites including mock-transport SHA-256, banner/NO_COLOR hygiene, JSON contracts, and full CLI E2E), added `tests/test_setup_mcp.py` (15 unit/E2E tests), expanded `.github/workflows/ci.yml` to run Python MCP tests, shell ACL guards, and dual-cwd Node checks (`af3a1cf`, `79eac5f`), and moved `NODE_AUTH_TOKEN` to job-level `env:` in `.github/workflows/mcp-release.yml` so the `if:` condition evaluates reliably on tag pushes.

### 7. NPM CLI UX Overhaul, JSON Contracts & Community Docs
- Added responsive pure 7-bit ASCII shield + `CYBERMES` wordmark banner engine and color-safe UI with `NO_COLOR` and `CYBERMES_NO_BANNER` hygiene (`npm/src/utils/banner.js`, `npm/src/utils/ui.js`).
- Added global `--json`, `--compact`, `--no-banner`, and `--yes` CLI flags with deterministic JSON contracts across `status`, `doctor`, `tools`, `skills`, `config`, `update`, `install`, `uninstall`, and `help` (`f33a61e`, `bf5e286`, `75cebc1`, `2c0011a`).
- Upgraded `install` and `uninstall` to a guided 3-step UX with fail-closed uninstall guards and hardened resilience against corrupted configs (`34c54f5`, `5409a72`, `cf63acc`).
- Overhauled `help` with a 3-step guide, AI-agent quickstart, and `help --json` schema; updated community governance docs (Code of Conduct, Security Policy, Contributing, Discussions, and PR template) (`e1c9a63`).

### 8. Prompt-Injection Defense & Release Pipeline Polish
- Added directive #7 (Untrusted Target Content / indirect prompt-injection defense) directly to MCP server `instructions` in `pkg/mcp/server.go`.
- Extended `[UNTRUSTED_TARGET_CONTENT]` envelopes/warnings to `cybermes_race_test`, `cybermes_idor_matrix`, `cybermes_nmap_scan` (markdown), `cybermes_email_security`, and subdomain DNS enrichment outputs.
- Aligned required-argument validation in `handleTriagePrompt` (`pkg/mcp/prompts.go`) with the other MCP prompt templates.
- Updated `.github/workflows/mcp-release.yml` to automatically attach `docs/release/RELEASE_NOTES_<tag>.md` as the GitHub Release body when present.

---

## Upgrade Notes
- **Breaking / Behavioral Change:** Active tools and `scripts/guard_exec.sh` now operate **fail-closed**. Ensure `scope.yaml` (or `reports/<target_slug>/scope.yaml`) defines authorized targets, `noise_profile`, and optional `testing_accounts` before running active checks.
- **Auto-Approve Narrowed (Cline / Roo Code):** Default auto-approve no longer includes active/sensitive tools (`cybermes_fuzz_endpoints`, `cybermes_subdomain_discovery`, `cybermes_scan_secrets`). Re-run `cybermes-mcp install` to apply hardened defaults.
- **Windows NPX Users:** Re-run `cybermes-mcp install` (or `python scripts/setup_mcp.py`) so client configs use the `cmd /c npx -y cybermes-mcp@latest` wrapper instead of bare `npx`.
- **Evidence Requirements:** Recording findings with `severity >= medium` via `cybermes_record_finding` now requires a provenanced `artifact_path` under `recon/<target_slug>/` and specific `evidence_quotes` (>=8 chars).
- **MCP Clients:** Re-run `npx -y cybermes-mcp update` (or rebuild `bin/cybermes-mcp`) and restart your AI client so it reloads all **43 tools** and updated server instructions.
- **Verification:** Check live tool count and handshake health with `npx -y cybermes-mcp doctor` and list the full catalog with `npx -y cybermes-mcp tools`.
