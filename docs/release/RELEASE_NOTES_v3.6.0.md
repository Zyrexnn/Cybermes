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

---

## Upgrade Notes
- **Breaking / Behavioral Change:** Active tools and `scripts/guard_exec.sh` now operate **fail-closed**. Ensure `scope.yaml` (or `reports/<target_slug>/scope.yaml`) defines authorized targets, `noise_profile`, and optional `testing_accounts` before running active checks.
- **Evidence Requirements:** Recording findings with `severity >= medium` via `cybermes_record_finding` now requires a provenanced `artifact_path` under `recon/<target_slug>/` and specific `evidence_quotes` (>=8 chars).
- **MCP Clients:** Re-run `npx -y cybermes-mcp update` (or rebuild `bin/cybermes-mcp`) and restart your AI client so it reloads all **43 tools** and updated server instructions.
- **Verification:** Check live tool count and handshake health with `npx -y cybermes-mcp doctor` and list the full catalog with `npx -y cybermes-mcp tools`.
