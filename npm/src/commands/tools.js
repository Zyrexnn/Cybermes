/**
 * npm/src/commands/tools.js
 * Visual matrix of all registered Cybermes MCP tools, safety tiers, and autoApprove status,
 * with machine-readable --json output for AI agents.
 * 100% Zero external dependencies.
 */

const { ANSI, printHeader, printDivider } = require('../utils/ui');
const { VERSION } = require('../utils/binary');
const { DEFAULT_AUTO_APPROVE } = require('../adapters/clients');

const TOOLS_CATALOG = [
  // Guardrails & Safety
  {
    name: 'cybermes_validate_scope',
    category: 'Guardrails & Safety',
    description: 'Fail-closed validation of target URL/domain/IP against scope.yaml and DNS never-list',
    safety: 'read-only',
  },
  {
    name: 'cybermes_check_environment',
    category: 'System & Diagnostics',
    description: 'Inspects local toolchain readiness, runtime info, and optional dependencies',
    safety: 'read-only',
  },

  // Intelligence, Skills & Payloads
  {
    name: 'cybermes_search_knowledge',
    category: 'Intelligence & Payloads',
    description: 'Sub-50ms ranked search over curated payloads (HackTricks, PayloadsAllTheThings, Strix)',
    safety: 'read-only',
  },
  {
    name: 'cybermes_get_doc',
    category: 'Intelligence & Payloads',
    description: 'Reads full or windowed contents of a knowledge/ document (symlink-safe containment)',
    safety: 'read-only',
  },
  {
    name: 'cybermes_list_skills',
    category: 'Intelligence & SOPs',
    description: 'Lists and filters 200+ offensive security playbooks',
    safety: 'read-only',
  },
  {
    name: 'cybermes_get_skill',
    category: 'Intelligence & SOPs',
    description: 'Loads a complete step-by-step offensive methodology SOP into LLM memory',
    safety: 'read-only',
  },

  // Token Optimization & Artifact Access
  {
    name: 'cybermes_filter_stream',
    category: 'Token Optimization',
    description: 'Smart Pipe entropy/keyword filter to extract high-signal lines and preserve tokens',
    safety: 'read-only',
  },
  {
    name: 'cybermes_read_artifact',
    category: 'Evidence & Artifacts',
    description: 'Symlink-safe read/grep/paginate over saved raw recon/ or reports/ artifacts',
    safety: 'read-only',
  },
  {
    name: 'cybermes_export_curl',
    category: 'Evidence & Artifacts',
    description: 'Exports a saved recon/ artifact as a redacted, shell-escaped curl command',
    safety: 'read-only',
  },
  {
    name: 'cybermes_verify_export',
    category: 'Evidence & Artifacts',
    description: 'Creates or verifies a tamper-evident evidence ZIP bundle with SHA-256 manifest',
    safety: 'write',
  },

  // Reconnaissance & Surface Mapping
  {
    name: 'cybermes_subdomain_discovery',
    category: 'Reconnaissance',
    description: 'Passive subdomain discovery (subfinder/crt.sh) with DNS enrichment and scope checks',
    safety: 'read-only',
  },
  {
    name: 'cybermes_takeover_scan',
    category: 'Reconnaissance',
    description: 'Detects subdomain takeover via server-side CNAME lookup and body fingerprinting',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_email_security',
    category: 'Reconnaissance',
    description: 'Read-only DNS TXT audit of SPF, DMARC, and DKIM email authentication posture',
    safety: 'read-only',
  },
  {
    name: 'cybermes_passive_urls',
    category: 'Reconnaissance',
    description: 'Collects passive historical URLs (gau/waybackurls/CDX) filtered by Scope Guard',
    safety: 'write',
  },
  {
    name: 'cybermes_http_probe',
    category: 'Reconnaissance',
    description: 'HTTP/HTTPS probing, status codes, headers, TLS info, and technology fingerprinting',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_recon_crawl',
    category: 'Reconnaissance',
    description: 'Smart Pipe token-budgeted SPA crawler and JS route miner with auth support',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_js_mine',
    category: 'Reconnaissance',
    description: 'Mines JS bundles and in-scope .map sourcemaps for hidden endpoints and leaked secrets',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_ingest_api',
    category: 'Reconnaissance',
    description: 'Ingests OpenAPI 3/Swagger 2 or GraphQL schemas into recon/<slug>/api_inventory.json',
    safety: 'write',
  },
  {
    name: 'cybermes_param_discover',
    category: 'Reconnaissance',
    description: 'Discovers hidden query parameters via double-checked baseline diffing',
    safety: 'active-probe',
  },

  // Active Auditing & Verification Probes
  {
    name: 'cybermes_http_request',
    category: 'Active Auditing',
    description: 'Scope-enforced arbitrary HTTP request with auth_profile and raw artifact capture',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_fuzz_endpoints',
    category: 'Active Auditing',
    description: 'Directory & route fuzzer (ffuf or native Go pool) with rate limits and Scope Guard',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_nmap_scan',
    category: 'Active Auditing',
    description: 'Unprivileged TCP port scan and service fingerprinting with native Go fallback',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_nuclei_scan',
    category: 'Active Auditing',
    description: 'Targeted non-destructive Nuclei CVE/misconfiguration template scanning',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_idor_matrix',
    category: 'Active Auditing',
    description: 'Cross-account access-control matrix across two scope.yaml testing_accounts profiles',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_injection_probe',
    category: 'Active Auditing',
    description: 'Deterministic differential oracle for SSTI, XXE, and CRLF header injection',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_cors_test',
    category: 'Active Auditing',
    description: 'Nonce-tagged active CORS reflection & credentials audit',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_open_redirect',
    category: 'Active Auditing',
    description: 'Nonce-tagged query parameter open redirect test inspecting raw Location headers',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_graphql_audit',
    category: 'Active Auditing',
    description: 'Non-destructive GraphQL alias-batching and query-depth anti-abuse audit',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_cookie_audit',
    category: 'Active Auditing',
    description: 'Live or offline audit of Secure/HttpOnly/SameSite flags and token entropy',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_race_test',
    category: 'Active Auditing',
    description: 'Synchronized parallel scope-guarded HTTP requests to detect TOCTOU/race conditions',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_jwt_inspect',
    category: 'Active Auditing',
    description: 'Offline JWT inspector: alg:none, exp checks, and weak HMAC secret verification',
    safety: 'read-only',
  },
  {
    name: 'cybermes_oob_helper',
    category: 'Active Auditing',
    description: 'Generates RFC 1123 offline OOB correlation markers (optional explicit live poll)',
    safety: 'read-only',
  },
  {
    name: 'cybermes_scan_secrets',
    category: 'Secret Mining',
    description: '48-pattern credential leak detector with symlink safety and masked MCP output',
    safety: 'read-only',
  },

  // PoE Verification & Differential Analysis
  {
    name: 'cybermes_verify_evidence',
    category: 'PoE Verification',
    description: 'Verifies HMAC provenance, SHA-256, verbatim quotes, and computes PoE score (0-4)',
    safety: 'read-only',
  },
  {
    name: 'cybermes_compare',
    category: 'PoE Verification',
    description: 'Server-side differential comparison between two provenanced recon/ captures',
    safety: 'read-only',
  },

  // Coverage, Reporting & Deliverables
  {
    name: 'cybermes_record_coverage',
    category: 'Coverage & Ledger',
    description: 'Upserts positive/negative test coverage into reports/<slug>/coverage.json',
    safety: 'write',
  },
  {
    name: 'cybermes_coverage_frontier',
    category: 'Coverage & Ledger',
    description: 'Computes remaining untested vuln_class x endpoint x role cells',
    safety: 'read-only',
  },
  {
    name: 'cybermes_record_finding',
    category: 'Reporting & Deliverables',
    description: 'Records a PoE-verified vulnerability finding (PoE gate enforced for >= medium)',
    safety: 'write',
  },
  {
    name: 'cybermes_retest_finding',
    category: 'Reporting & Deliverables',
    description: 'Re-probes a recorded finding with fresh provenance to report still_vulnerable/fixed',
    safety: 'active-probe',
  },
  {
    name: 'cybermes_list_findings',
    category: 'Reporting & Deliverables',
    description: 'Lists confirmed findings and severity breakdown per target slug (paginated)',
    safety: 'read-only',
  },
  {
    name: 'cybermes_record_evidence',
    category: 'Reporting & Deliverables',
    description: 'Logs informational notes, missing headers, and negative tests to recon_notes.md',
    safety: 'write',
  },
  {
    name: 'cybermes_aggregate_report',
    category: 'Reporting & Deliverables',
    description: 'Compiles SUMMARY.md, metadata.json, report.html, and REPORT_<target>.pdf',
    safety: 'write',
  },
  {
    name: 'cybermes_generate_pdf',
    category: 'Reporting & Deliverables',
    description: 'Renders executive PDF and HTML dashboard reports via native Go chromedp',
    safety: 'read-only',
  },
];

const MCP_RESOURCES = [
  { uri: 'cybermes://skills/index', description: 'Complete index of offensive playbook SOPs' },
  { uri: 'cybermes://reports/index', description: 'Summary index of all target assessments' },
  { uri: 'cybermes://knowledge/cheatsheets', description: 'Curated cheatsheets and payload index' },
  { uri: 'skills://{skill_name}', description: 'Read-only direct URI access to playbook SOPs' },
  { uri: 'reports://{target}/summary', description: 'Read-only direct URI access to target summary' },
];

const MCP_PROMPTS = [
  { name: 'cybermes_hunt', description: 'Fail-closed autonomous hunting workflow' },
  { name: 'cybermes_triage', description: 'PoE 2-4 triage & differential verification checklist' },
  { name: 'cybermes_api_audit', description: 'REST/GraphQL/OpenAPI full-surface audit SOP' },
  { name: 'cybermes_idor_matrix', description: 'Dual-account BOLA/IDOR differential matrix' },
  { name: 'cybermes_403_bypass', description: '403/WAF bypass & normalization playbook' },
  { name: 'cybermes_ai_prompt_injection_audit', description: 'OWASP LLM01 / ASI01-ASI10 prompt injection SOP' },
];

function formatSafetyTag(safety) {
  if (safety === 'active-probe') return `${ANSI.crimson}[active-probe]${ANSI.reset}`;
  if (safety === 'write') return `${ANSI.yellow}[write]       ${ANSI.reset}`;
  return `${ANSI.green}[read-only]   ${ANSI.reset}`;
}

async function runTools(options = {}) {
  const enrichedTools = TOOLS_CATALOG.map((tool) => ({
    ...tool,
    autoApprove: DEFAULT_AUTO_APPROVE.includes(tool.name),
  }));

  if (options && options.json) {
    console.log(JSON.stringify({
      version: VERSION,
      totalTools: enrichedTools.length,
      tools: enrichedTools,
      resources: MCP_RESOURCES,
      prompts: MCP_PROMPTS,
    }, null, 2));
    return;
  }

  printHeader('CYBERMES MCP -- CAPABILITY & TOOL MATRIX', `Package: cybermes-mcp v${VERSION} | Total Tools: ${enrichedTools.length}`, options);

  console.log(`  ${ANSI.bold}${'TOOL NAME'.padEnd(30)} ${'SAFETY'.padEnd(15)} ${'AUTO-APPROVE'}${ANSI.reset}`);
  printDivider(74);

  for (const tool of enrichedTools) {
    const autoBadge = tool.autoApprove ? `${ANSI.green}[AUTO]${ANSI.reset}` : `${ANSI.yellow}[ASK] ${ANSI.reset}`;
    console.log(`  ${ANSI.cyan}${tool.name.padEnd(30)}${ANSI.reset} ${formatSafetyTag(tool.safety)} ${autoBadge} ${ANSI.dim}(${tool.category})${ANSI.reset}`);
    console.log(`    ${ANSI.dim}${tool.description}${ANSI.reset}`);
  }

  printDivider(74);
  console.log(`  ${ANSI.bold}MCP RESOURCES:${ANSI.reset}`);
  for (const r of MCP_RESOURCES) {
    console.log(`    ${ANSI.purple}${r.uri.padEnd(34)}${ANSI.reset} - ${r.description}`);
  }

  console.log(`\n  ${ANSI.bold}MCP PROMPT TEMPLATES:${ANSI.reset}`);
  for (const p of MCP_PROMPTS) {
    console.log(`    ${ANSI.teal}${p.name.padEnd(34)}${ANSI.reset} - ${p.description}`);
  }
  console.log('');
}

module.exports = {
  runTools,
  TOOLS_CATALOG,
  MCP_RESOURCES,
  MCP_PROMPTS,
};
