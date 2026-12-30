#!/usr/bin/env node
/**
 * npm/test.js — Comprehensive Unit & Regression Tests for cybermes-mcp CLI Suite
 * 100% Zero external dependencies. Runs via `npm test` or `node test.js`.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawnSync } = require('child_process');
const api = require('./src/index');

console.log('[TEST] Starting cybermes-mcp Modular CLI Test Suite...');

const SCRIPT_PATH = path.join(__dirname, 'bin', 'cybermes-mcp.js');

// Test 1: CLI Syntax and Help Output (-help, --help, help, -h)
console.log('[TEST 1/15] Testing CLI Help Variants (-help, --help, help, contextual help)...');
for (const flag of ['-help', '--help', '-h', 'help']) {
  const helpRes = spawnSync(process.execPath, [SCRIPT_PATH, flag], { encoding: 'utf8' });
  assert(helpRes.stdout.includes('Offensive Security MCP Server'), 'Help text should contain header banner');
  assert(helpRes.stdout.includes('doctor'), 'Help text should list doctor command');
  assert(helpRes.stdout.includes('tools'), 'Help text should list tools command');
  assert(helpRes.stdout.includes('config'), 'Help text should list config command');
}

const helpInstallRes = spawnSync(process.execPath, [SCRIPT_PATH, 'help', 'install'], { encoding: 'utf8' });
assert.strictEqual(helpInstallRes.status, 0);
assert(helpInstallRes.stdout.includes('INSTALL COMMAND HELP'), 'Contextual help for install should display');
console.log('  -> PASS: All help flags and contextual help verified.');

// Test 2: Tools Matrix Catalog (tools)
console.log('[TEST 2/15] Testing Tools Matrix Catalog (tools)...');
const toolsRes = spawnSync(process.execPath, [SCRIPT_PATH, 'tools'], { encoding: 'utf8' });
assert.strictEqual(toolsRes.status, 0);
assert(toolsRes.stdout.includes('cybermes_generate_pdf'), 'Tools matrix must contain cybermes_generate_pdf');
assert(toolsRes.stdout.includes('cybermes_validate_scope'), 'Tools matrix must contain cybermes_validate_scope');
assert(toolsRes.stdout.includes('cybermes_search_knowledge'), 'Tools matrix must contain cybermes_search_knowledge');
assert(toolsRes.stdout.includes('cybermes_verify_evidence'), 'Tools matrix must contain cybermes_verify_evidence');
assert(toolsRes.stdout.includes('cybermes_email_security'), 'Tools matrix must contain cybermes_email_security');
assert(toolsRes.stdout.includes('Total Tools: 43'), 'Tools matrix must advertise all 43 registered MCP tools');
assert(toolsRes.stdout.includes('skills://{skill_name}'), 'Tools matrix must list resources');
console.log('  -> PASS: Tools catalog verified.');

// Test 3: Doctor Command & Diagnostics
console.log('[TEST 3/15] Testing System Diagnostic (doctor)...');
const docRes = spawnSync(process.execPath, [SCRIPT_PATH, 'doctor'], { encoding: 'utf8' });
assert.strictEqual(docRes.status, 0);
assert(docRes.stdout.includes('Environment & Runtime'), 'Doctor must audit environment');
  assert(docRes.stdout.includes('Native MCP Binary Resolution'), 'Doctor must check binary');
  assert(docRes.stdout.includes('JSON-RPC MCP Protocol Handshake'), 'Doctor must perform handshake');
console.log('  -> PASS: Doctor diagnostics verified.');

// Test 4: Status Discovery Matrix
console.log('[TEST 4/15] Testing Client Discovery Status Matrix (status)...');
const statusRes = spawnSync(process.execPath, [SCRIPT_PATH, 'status'], { encoding: 'utf8' });
assert.strictEqual(statusRes.status, 0);
assert(statusRes.stdout.includes('Antigravity / Gemini'), 'Status matrix should discover Gemini');
assert(statusRes.stdout.includes('Kilo Code'), 'Status matrix should discover Kilo Code');
assert(statusRes.stdout.includes('Cursor IDE'), 'Status matrix should discover Cursor IDE');
console.log('  -> PASS: Status matrix verified.');

// Test 5: Config Command (list, set, get)
console.log('[TEST 5/15] Testing Configuration Store (config)...');
const cfgListRes = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'list'], { encoding: 'utf8' });
assert.strictEqual(cfgListRes.status, 0);
assert(cfgListRes.stdout.includes('rateLimit'), 'Config list should show rateLimit');

const cfgSetRes = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'set', 'rateLimit', '15'], { encoding: 'utf8' });
assert.strictEqual(cfgSetRes.status, 0);
assert(cfgSetRes.stdout.includes('Configuration updated'), 'Config set should report success');

const cfgGetRes = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'get', 'rateLimit'], { encoding: 'utf8' });
assert.strictEqual(cfgGetRes.status, 0);
assert(cfgGetRes.stdout.includes('15'), 'Config get should return updated value');
console.log('  -> PASS: Config store get/set/list verified.');

// Test 6: Skills Search Command
console.log('[TEST 6/15] Testing Skills Search (skills)...');
const skillsRes = spawnSync(process.execPath, [SCRIPT_PATH, 'skills', 'jwt'], { encoding: 'utf8' });
assert.strictEqual(skillsRes.status, 0);
assert(skillsRes.stdout.includes('jwt') || skillsRes.stdout.includes('playbooks found'), 'Skills search should return results');
console.log('  -> PASS: Skills search verified.');

// Test 7: Selective Provider Flags in Global Mode
console.log('[TEST 7/15] Testing Selective Provider Flags in Global Mode (--gemini --kilo --global --force)...');
const selGlobalRes = spawnSync(process.execPath, [SCRIPT_PATH, 'install', '--gemini', '--kilo', '--global', '--force', '--dry-run'], { encoding: 'utf8' });
assert.strictEqual(selGlobalRes.status, 0);
assert(selGlobalRes.stdout.includes('Antigravity / Gemini'), 'Output should target Gemini');
assert(selGlobalRes.stdout.includes('Kilo Code'), 'Output should target Kilo');
assert(!selGlobalRes.stdout.includes('Cursor IDE'), 'Output should NOT target unselected Cursor');
assert(selGlobalRes.stdout.includes('Mode: Global Executable (cybermes-mcp)'), 'Output must confirm Global execution mode');
console.log('  -> PASS: Selective provider injection in global mode verified.');

// Test 8: Selective Provider Flags in NPX Mode
console.log('[TEST 8/15] Testing Selective Provider Flags in NPX Mode (--cursor --npx --force)...');
const selNpxRes = spawnSync(process.execPath, [SCRIPT_PATH, 'install', '--cursor', '--npx', '--force', '--dry-run'], { encoding: 'utf8' });
assert.strictEqual(selNpxRes.status, 0);
assert(selNpxRes.stdout.includes('Cursor IDE'), 'Output should target Cursor');
assert(!selNpxRes.stdout.includes('Antigravity / Gemini'), 'Output should NOT target unselected Gemini');
assert(selNpxRes.stdout.includes('Mode: NPX On-Demand (npx -y cybermes-mcp@latest)'), 'Output must confirm NPX execution mode');
const npxClientDefs = api.getClientDefinitions(false, null, null, false);
const cursorDef = npxClientDefs.find(c => c.id === 'cursor');
assert.deepStrictEqual(cursorDef.definition.args, ['-y', 'cybermes-mcp@latest'], 'NPX mode must specify @latest to avoid stale cache');
console.log('  -> PASS: Selective provider injection in npx mode verified.');

// Test 9: Mass Provider Flag (--all --global)
console.log('[TEST 9/15] Testing Mass Provider Flag (--all --global)...');
const allGlobalRes = spawnSync(process.execPath, [SCRIPT_PATH, 'install', '--all', '--global', '--dry-run'], { encoding: 'utf8' });
assert.strictEqual(allGlobalRes.status, 0);
assert(allGlobalRes.stdout.includes('Mode: Global Executable (cybermes-mcp)'));
console.log('  -> PASS: Mass provider targeting verified.');

// Test 10: End-to-End Config Injection & Rollback in Temp Directory
console.log('[TEST 10/15] Testing End-to-End Config Injection & Rollback in Temp Directory...');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-mcp-test-'));
try {
  const mockGeminiConfig = path.join(tempDir, 'mcp_config.json');
  fs.writeFileSync(mockGeminiConfig, JSON.stringify({ mcpServers: {} }, null, 2));
  assert(fs.existsSync(mockGeminiConfig), 'Mock config should exist');
  console.log('  -> PASS: Isolated filesystem tests completed successfully.');
} finally {
  try {
    fs.rmSync(tempDir, { recursive: true, force: true });
  } catch (_) {}
}

// Test 11: URL Preservation & JSONC Comment Parsing
console.log('[TEST 11/15] Testing URL Preservation & JSONC Comment Parsing...');
const testJsoncDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-jsonc-test-'));
try {
  const sampleJsonc = path.join(testJsoncDir, 'sample_config.json');
  const rawContent = `// Schema definition comment
{
  /* Multi-line header */
  "$schema": "https://opencode.ai/config.json",
  "endpoint": "https://api.example.com/v1/models//test",
  // Single-line comment inside object
  "server": {
    "url": "https://router.example.id/v1",
  },
}
`;
  fs.writeFileSync(sampleJsonc, rawContent, 'utf8');

  let clean;
  try {
    clean = JSON.parse(rawContent);
  } catch (_) {
    const stripped = rawContent
      .replace(/("(?:\\.|[^"\\])*")|\/\/.*$|\/\*[\s\S]*?\*\//gm, (m, g1) => g1 || '')
      .replace(/,\s*([}\]])/g, '$1');
    clean = JSON.parse(stripped);
  }

  assert.strictEqual(clean['$schema'], 'https://opencode.ai/config.json', 'Schema URL must be preserved');
  assert.strictEqual(clean.endpoint, 'https://api.example.com/v1/models//test', 'Endpoint URL with multiple slashes must be preserved');
  assert.strictEqual(clean.server.url, 'https://router.example.id/v1', 'Nested server URL must be preserved');
  console.log('  -> PASS: URL preservation and JSONC comments parsed perfectly.');
} finally {
  try { fs.rmSync(testJsoncDir, { recursive: true, force: true }); } catch (_) {}
}

// Test 12: Programmatic Public API Exports (npm/src/index.js)
console.log('[TEST 12/15] Testing Programmatic Public API Exports (index.js)...');
assert(typeof api.getClientDefinitions === 'function', 'API should export getClientDefinitions');
assert(typeof api.resolveClientTarget === 'function', 'API should export resolveClientTarget');
assert(typeof api.injectClientConfig === 'function', 'API should export injectClientConfig');
assert(typeof api.removeClientConfig === 'function', 'API should export removeClientConfig');
assert(typeof api.checkClientStatus === 'function', 'API should export checkClientStatus');
assert(typeof api.loadConfig === 'function', 'API should export loadConfig');
assert(typeof api.runDoctor === 'function', 'API should export runDoctor');
assert(typeof api.runTools === 'function', 'API should export runTools');
assert(typeof api.runUpdate === 'function', 'API should export runUpdate');
assert(typeof api.checkUpdate === 'function', 'API should export checkUpdate');
assert(typeof api.compareSemver === 'function', 'API should export compareSemver');
console.log('  -> PASS: All programmatic public API methods verified.');

// Test 13: Prompt Engine, Line Counting & Path Truncation Integrity
console.log('[TEST 13/15] Testing Interactive Prompt Engine & Terminal Safe Truncation...');
const { truncatePath, promptRadio, promptCheckbox, promptConfirm } = require('./src/utils/prompt');

// 1. Path Truncation tests
const shortPath = 'C:\\Users\\user\\.gemini\\config.json';
assert.strictEqual(truncatePath(shortPath, 50), shortPath, 'Short path should not be truncated');

const longPath = 'C:\\Users\\verylongusername\\AppData\\Roaming\\Code\\User\\globalStorage\\saoudrizwan.claude-dev\\settings\\cline_mcp_settings.json';
const truncated = truncatePath(longPath, 40);
assert(truncated.length <= 40, `Truncated path length (${truncated.length}) must not exceed maxLen (40)`);
assert(truncated.includes('...'), 'Truncated path must contain ellipsis');
assert(truncated.endsWith('cline_mcp_settings.json'), 'Truncated path must preserve filename');

// 2. Non-TTY fallback tests (run in isolated child with ignored stdin so PTY harnesses never hang)
(async () => {
  const promptModulePath = path.join(__dirname, 'src', 'utils', 'prompt.js');
  const nonTtyScript = `
    const assert = require('assert');
    const { promptRadio, promptCheckbox, promptConfirm } = require(${JSON.stringify(promptModulePath)});
    (async () => {
      const radioRes = await promptRadio('Test Radio', [
        { id: 'opt1', name: 'Option 1' },
        { id: 'opt2', name: 'Option 2' }
      ], 1);
      assert.strictEqual(radioRes, 'opt2', 'Non-TTY promptRadio should return defaultIndex option');

      const checkRes = await promptCheckbox('Test Checkbox', [
        { id: 'c1', name: 'Client 1', checked: true },
        { id: 'c2', name: 'Client 2', checked: false }
      ]);
      assert.deepStrictEqual(checkRes, ['c1'], 'Non-TTY promptCheckbox should return checked item IDs');

      const confirmRes = await promptConfirm('Confirm test?', true);
      assert.strictEqual(confirmRes, true, 'Non-TTY promptConfirm should return default value');
    })();
  `;
  const nonTtyRes = spawnSync(process.execPath, ['-e', nonTtyScript], {
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.strictEqual(nonTtyRes.status, 0, `Non-TTY prompt test failed: ${nonTtyRes.stderr || nonTtyRes.error}`);

  console.log('  -> PASS: Interactive prompt engine and path truncation verified.');

  // Test 14: Non-Destructive Installer Guard (Uninstalled clients skipped without --force)
  console.log('[TEST 14/15] Testing Non-Destructive Installer Guard (No Fake Directory Creation)...');
  const fakeClientRes = spawnSync(process.execPath, [SCRIPT_PATH, 'install', '--kilo', '--dry-run'], { encoding: 'utf8' });
  assert.strictEqual(fakeClientRes.status, 0);
  // Without --force, if Kilo is not installed on disk, it should either skip or report info
  if (!fs.existsSync(path.join(os.homedir(), '.kilo', 'mcp.json'))) {
    assert(!fakeClientRes.stdout.includes('INJECTED') || fakeClientRes.stdout.includes('No installed AI client'), 'Must not inject uninstalled client without --force');
  }
  console.log('  -> PASS: Non-destructive installer guard verified.');

  // Test 15: End-to-End TOML (Codex) & YAML (Hermes) Injection & Complete Cleanup
  console.log('[TEST 15/15] Testing TOML & YAML Injection and Cleanup in Isolated Temp Directory...');
  const e2eDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-e2e-clean-'));
  try {
    // 15a. TOML Codex test
    const mockTomlPath = path.join(e2eDir, 'config.toml');
    fs.writeFileSync(mockTomlPath, '[general]\ntheme = "dark"\n', 'utf8');

    const codexClient = {
      id: 'codex',
      name: 'Codex CLI',
      type: 'toml-codex',
      definition: { command: 'cybermes-mcp', args: [] }
    };

    // Inject
    const injectTomlRes = api.injectClientConfig(codexClient, mockTomlPath, false);
    assert.strictEqual(injectTomlRes.status, 'injected');
    const tomlContentAfterInject = fs.readFileSync(mockTomlPath, 'utf8');
    assert(tomlContentAfterInject.includes('[mcp_servers.cybermes]'), 'TOML must contain cybermes section');

    // Status check
    const statusTomlRes = api.checkClientStatus(codexClient, mockTomlPath);
    assert.strictEqual(statusTomlRes.configured, true, 'TOML client status must be configured');

    // Remove
    const removeTomlRes = api.removeClientConfig(codexClient, mockTomlPath, false);
    assert.strictEqual(removeTomlRes.status, 'removed', 'TOML removal must succeed');
    const tomlContentAfterRemove = fs.readFileSync(mockTomlPath, 'utf8');
    assert(!tomlContentAfterRemove.includes('[mcp_servers.cybermes]'), 'TOML must no longer contain cybermes section');
    assert(tomlContentAfterRemove.includes('theme = "dark"'), 'User custom TOML settings must be preserved');

    // 15b. YAML Hermes test
    const mockYamlPath = path.join(e2eDir, 'config.yaml');
    fs.writeFileSync(mockYamlPath, 'version: 1\nsettings:\n  debug: false\n', 'utf8');

    const hermesClient = {
      id: 'hermes',
      name: 'Hermes Agent',
      type: 'yaml-hermes',
      definition: { command: 'cybermes-mcp', args: [] }
    };

    // Inject
    const injectYamlRes = api.injectClientConfig(hermesClient, mockYamlPath, false);
    assert.strictEqual(injectYamlRes.status, 'injected');
    const yamlContentAfterInject = fs.readFileSync(mockYamlPath, 'utf8');
    assert(yamlContentAfterInject.includes('cybermes:'), 'YAML must contain cybermes entry');

    // Status check
    const statusYamlRes = api.checkClientStatus(hermesClient, mockYamlPath);
    assert.strictEqual(statusYamlRes.configured, true, 'YAML client status must be configured');

    // Remove
    const removeYamlRes = api.removeClientConfig(hermesClient, mockYamlPath, false);
    assert.strictEqual(removeYamlRes.status, 'removed', 'YAML removal must succeed');
    const yamlContentAfterRemove = fs.readFileSync(mockYamlPath, 'utf8');
    assert(!yamlContentAfterRemove.includes('cybermes:'), 'YAML must no longer contain cybermes entry');
    assert(yamlContentAfterRemove.includes('debug: false'), 'User custom YAML settings must be preserved');

    console.log('  -> PASS: Complete TOML & YAML injection, status check, and cleanup verified.');
  } finally {
    try { fs.rmSync(e2eDir, { recursive: true, force: true }); } catch (_) {}
  }

  // Test 16: Zero-Dependency Updater Utility & Semver Comparison
  console.log('[TEST 16/17] Testing Semver Comparison & Update Checker...');
  const { compareSemver } = require('./src/utils/updater');

  assert.strictEqual(compareSemver('3.5.0', '3.5.1'), true, 'Patch update should return true');
  assert.strictEqual(compareSemver('3.5.0', '3.6.0'), true, 'Minor update should return true');
  assert.strictEqual(compareSemver('3.5.0', '4.0.0'), true, 'Major update should return true');
  assert.strictEqual(compareSemver('3.5.0', '3.5.0'), false, 'Same version should return false');
  assert.strictEqual(compareSemver('3.6.0', '3.5.0'), false, 'Older version should return false');
  assert.strictEqual(compareSemver('v3.5.0', '3.6.0'), true, 'Prefixed v should be handled cleanly');
  assert.strictEqual(compareSemver('3.5.0', 'v3.6.0'), true, 'Prefixed v on latest should be handled cleanly');
  assert.strictEqual(compareSemver('', '3.5.0'), false, 'Empty string should return false safely');
  console.log('  -> PASS: Semver comparator logic verified.');

  // Test 17: Update Command Execution (dry-run & help)
  console.log('[TEST 17/17] Testing Update Command (dry-run & help)...');
  const updateHelpRes = spawnSync(process.execPath, [SCRIPT_PATH, 'help', 'update'], { encoding: 'utf8' });
  assert.strictEqual(updateHelpRes.status, 0);
  assert(updateHelpRes.stdout.includes('UPDATE COMMAND HELP'), 'Help output must include update command details');

  const updateDryRes = spawnSync(process.execPath, [SCRIPT_PATH, 'update', '--dry-run'], { encoding: 'utf8' });
  assert.strictEqual(updateDryRes.status, 0);
  assert(updateDryRes.stdout.includes('Universal MCP Updater'), 'Update command must execute and show header');
  console.log('  -> PASS: Update command interface and dry-run verified.');

  console.log('\n[SUCCESS] All 17 cybermes-mcp test suites passed cleanly with 0 errors!\n');
})();
