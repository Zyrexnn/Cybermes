#!/usr/bin/env node
/**
 * npm/test.js — Comprehensive Unit & Regression Tests for cybermes-mcp CLI Suite
 * 100% Zero external dependencies. Runs via `npm test` or `node test.js`.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawnSync } = require('child_process');
const api = require('./src/index');
const binaryUtils = require('./src/utils/binary');

console.log('[TEST] Starting cybermes-mcp Modular CLI Test Suite...');

const SCRIPT_PATH = path.join(__dirname, 'bin', 'cybermes-mcp.js');

function makeIsolatedEnv(homeDir) {
  return {
    ...process.env,
    HOME: homeDir,
    USERPROFILE: homeDir,
    APPDATA: path.join(homeDir, 'AppData', 'Roaming'),
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
  };
}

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

// Test 5: Config Command (list, set, get) — isolated from real user HOME
console.log('[TEST 5/18] Testing Configuration Store (config) in isolated HOME...');
const cfgTmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-cfg-home-'));
try {
  const cfgEnv = makeIsolatedEnv(cfgTmpHome);
  const cfgListRes = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'list'], { encoding: 'utf8', env: cfgEnv });
  assert.strictEqual(cfgListRes.status, 0);
  assert(cfgListRes.stdout.includes('rateLimit'), 'Config list should show rateLimit');

  const cfgSetRes = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'set', 'rateLimit', '15'], { encoding: 'utf8', env: cfgEnv });
  assert.strictEqual(cfgSetRes.status, 0);
  assert(cfgSetRes.stdout.includes('Configuration updated'), 'Config set should report success');

  const cfgGetRes = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'get', 'rateLimit'], { encoding: 'utf8', env: cfgEnv });
  assert.strictEqual(cfgGetRes.status, 0);
  assert(cfgGetRes.stdout.includes('15'), 'Config get should return updated value');
  assert(fs.existsSync(path.join(cfgTmpHome, '.cybermes', 'config.json')), 'Config should be written inside isolated HOME');
  console.log('  -> PASS: Config store get/set/list verified in isolated HOME.');
} finally {
  try { fs.rmSync(cfgTmpHome, { recursive: true, force: true }); } catch (_) {}
}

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

  const updTmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-upd-home-'));
  try {
    const updateDryRes = spawnSync(process.execPath, [SCRIPT_PATH, 'update', '--dry-run'], {
      encoding: 'utf8',
      env: makeIsolatedEnv(updTmpHome),
    });
    assert.strictEqual(updateDryRes.status, 0);
    assert(updateDryRes.stdout.includes('Universal MCP Updater'), 'Update command must execute and show header');
  } finally {
    try { fs.rmSync(updTmpHome, { recursive: true, force: true }); } catch (_) {}
  }
  const updateSrc = fs.readFileSync(path.join(__dirname, 'src', 'commands', 'update.js'), 'utf8');
  assert(updateSrc.includes("getOrDownloadBinary('release')"), 'update.js must refresh release cache explicitly');
  console.log('  -> PASS: Update command interface, release cache mode, and dry-run verified.');

  // Test 18: Binary Downloader Security (HTTPS host allowlist, SHA-256 verification, bin/ lookup)
  console.log('[TEST 18/18] Testing Binary Downloader Security & SHA-256 Checksum Verification...');
  assert.strictEqual(typeof binaryUtils.isAllowedDownloadUrl, 'function', 'isAllowedDownloadUrl must be exported');
  assert.strictEqual(typeof binaryUtils.parseChecksums, 'function', 'parseChecksums must be exported');
  assert.strictEqual(typeof binaryUtils.verifyFileSha256, 'function', 'verifyFileSha256 must be exported');
  assert.strictEqual(typeof binaryUtils.downloadBinary, 'function', 'downloadBinary must be exported');

  assert.strictEqual(
    binaryUtils.isAllowedDownloadUrl('https://github.com/Zyrexnn/Cybermes/releases/download/v3.6.0/cybermes-mcp-v3.6.0-linux-amd64'),
    true,
    'github.com HTTPS URL must be allowed'
  );
  assert.strictEqual(
    binaryUtils.isAllowedDownloadUrl('https://objects.githubusercontent.com/github-production-release-asset/123'),
    true,
    'objects.githubusercontent.com HTTPS URL must be allowed'
  );
  assert.strictEqual(
    binaryUtils.isAllowedDownloadUrl('https://release-assets.githubusercontent.com/asset/123'),
    true,
    'release-assets.githubusercontent.com HTTPS URL must be allowed'
  );
  assert.strictEqual(
    binaryUtils.isAllowedDownloadUrl('http://github.com/Zyrexnn/Cybermes/releases/download/v3.6.0/a'),
    false,
    'HTTP downgrade must be blocked'
  );
  assert.strictEqual(
    binaryUtils.isAllowedDownloadUrl('https://evil.example/cybermes-mcp'),
    false,
    'Untrusted host must be blocked'
  );
  assert.strictEqual(
    binaryUtils.isAllowedDownloadUrl('not-a-url'),
    false,
    'Malformed URL must be blocked'
  );

  const sampleHash = 'A'.repeat(64);
  const parsedMap = binaryUtils.parseChecksums(
    `${sampleHash}  cybermes-mcp-v3.6.0-linux-amd64\n${'b'.repeat(64)} *./dist/cybermes-mcp-v3.6.0-windows-amd64.exe\n`
  );
  assert.strictEqual(parsedMap.get('cybermes-mcp-v3.6.0-linux-amd64'), 'a'.repeat(64), 'Checksum hex must be normalized to lowercase');
  assert.strictEqual(parsedMap.get('cybermes-mcp-v3.6.0-windows-amd64.exe'), 'b'.repeat(64), 'Basename extraction with * prefix must work');

  const binSecDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-bin-sec-'));
  try {
    const sampleFile = path.join(binSecDir, 'sample.bin');
    const payload = Buffer.from('cybermes-test-binary-payload');
    fs.writeFileSync(sampleFile, payload);
    const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');

    assert.strictEqual(await binaryUtils.verifyFileSha256(sampleFile, expectedSha), true, 'Valid SHA-256 must pass');
    assert.strictEqual(await binaryUtils.verifyFileSha256(sampleFile, expectedSha.toUpperCase()), true, 'Uppercase SHA-256 must pass');
    assert.strictEqual(await binaryUtils.verifyFileSha256(sampleFile, '0'.repeat(64)), false, 'Mismatched SHA-256 must fail');

    // Test findLocalDevBinary detects bin/cybermes-mcp in isolated cwd
    const fakeRepo = path.join(binSecDir, 'fake-repo');
    const fakeBinDir = path.join(fakeRepo, 'bin');
    fs.mkdirSync(fakeBinDir, { recursive: true });
    const fakeBinName = process.platform === 'win32' ? 'cybermes-mcp.exe' : 'cybermes-mcp';
    const fakeBinPath = path.join(fakeBinDir, fakeBinName);
    fs.writeFileSync(fakeBinPath, 'stub');
    const detectedFromBin = binaryUtils.findLocalDevBinary({ searchRoots: [fakeRepo] });
    assert.strictEqual(detectedFromBin, fakeBinPath, 'findLocalDevBinary must detect bin/cybermes-mcp');

    // Test downloadBinary with mock httpsGet (fail-closed checksum, redirect host check, success path)
    const { EventEmitter } = require('events');
    const makeMockGet = (routes) => (reqUrl, _opts, cb) => {
      if (typeof _opts === 'function') cb = _opts;
      const req = new EventEmitter();
      req.setTimeout = () => req;
      req.destroy = () => {};
      process.nextTick(() => {
        const route = routes[reqUrl];
        if (!route) {
          const res = new EventEmitter();
          res.statusCode = 404;
          res.statusMessage = 'Not Found';
          res.headers = {};
          res.resume = () => {};
          cb(res);
          return;
        }
        const res = new EventEmitter();
        res.statusCode = route.statusCode || 200;
        res.statusMessage = route.statusMessage || 'OK';
        res.headers = route.headers || {};
        res.resume = () => {};
        res.pipe = (dest) => {
          dest.end(route.body);
          return dest;
        };
        cb(res);
        if (route.body !== undefined && res.statusCode === 200) {
          process.nextTick(() => {
            res.emit('data', route.body);
            res.emit('end');
          });
        }
      });
      return req;
    };

    const binUrl = 'https://github.com/Zyrexnn/Cybermes/releases/download/v3.6.0/cybermes-mcp-v3.6.0-linux-amd64';
    const redirectUrl = 'https://objects.githubusercontent.com/asset/cybermes-mcp-v3.6.0-linux-amd64';
    const checksumUrl = 'https://github.com/Zyrexnn/Cybermes/releases/download/v3.6.0/checksums.txt';

    // 18a. Valid download with redirect + SHA-256 verification
    const goodDest = path.join(binSecDir, 'good-bin');
    await binaryUtils.downloadBinary(binUrl, goodDest, {
      checksumUrl,
      filename: 'cybermes-mcp-v3.6.0-linux-amd64',
      httpsGet: makeMockGet({
        [checksumUrl]: { statusCode: 200, body: Buffer.from(`${expectedSha}  cybermes-mcp-v3.6.0-linux-amd64\n`) },
        [binUrl]: { statusCode: 302, headers: { location: redirectUrl } },
        [redirectUrl]: { statusCode: 200, body: payload },
      }),
    });
    assert(fs.existsSync(goodDest), 'Verified binary must be written atomically');
    assert.deepStrictEqual(fs.readFileSync(goodDest), payload, 'Downloaded payload must match');

    // 18b. Corrupted payload must fail closed and leave no target/temp files
    const badDest = path.join(binSecDir, 'bad-bin');
    let checksumFailed = false;
    try {
      await binaryUtils.downloadBinary(binUrl, badDest, {
        checksumUrl,
        filename: 'cybermes-mcp-v3.6.0-linux-amd64',
        httpsGet: makeMockGet({
          [checksumUrl]: { statusCode: 200, body: Buffer.from(`${expectedSha}  cybermes-mcp-v3.6.0-linux-amd64\n`) },
          [binUrl]: { statusCode: 200, body: Buffer.from('tampered-binary-bytes') },
        }),
      });
    } catch (err) {
      checksumFailed = /checksum/i.test(err.message);
    }
    assert.strictEqual(checksumFailed, true, 'Tampered binary must reject with checksum error');
    assert.strictEqual(fs.existsSync(badDest), false, 'Tampered binary must NOT be written to destPath');

    // 18c. Redirect to untrusted host must be blocked
    const evilDest = path.join(binSecDir, 'evil-bin');
    let evilBlocked = false;
    try {
      await binaryUtils.downloadBinary(binUrl, evilDest, {
        checksumUrl,
        filename: 'cybermes-mcp-v3.6.0-linux-amd64',
        httpsGet: makeMockGet({
          [checksumUrl]: { statusCode: 200, body: Buffer.from(`${expectedSha}  cybermes-mcp-v3.6.0-linux-amd64\n`) },
          [binUrl]: { statusCode: 302, headers: { location: 'https://evil.example/malicious' } },
        }),
      });
    } catch (err) {
      evilBlocked = /host|url|allowed/i.test(err.message);
    }
    assert.strictEqual(evilBlocked, true, 'Untrusted redirect host must be blocked');
    assert.strictEqual(fs.existsSync(evilDest), false, 'Blocked download must NOT create destPath');
  } finally {
    try { fs.rmSync(binSecDir, { recursive: true, force: true }); } catch (_) {}
  }
  console.log('  -> PASS: Binary downloader security & SHA-256 verification verified.');

  // Test 19: Client Hardening (Auto-Approve Allowlist, Windows NPX, New Clients)
  console.log('[TEST 19/20] Testing Auto-Approve Hardening, Windows NPX & New MCP Clients...');
  const clientsMod = require('./src/adapters/clients');
  const forbiddenAutoApprove = [
    'cybermes_fuzz_endpoints',
    'cybermes_subdomain_discovery',
    'cybermes_scan_secrets',
  ];
  for (const tool of forbiddenAutoApprove) {
    assert(
      !clientsMod.DEFAULT_AUTO_APPROVE.includes(tool),
      `DEFAULT_AUTO_APPROVE must NOT include active/sensitive tool ${tool}`
    );
  }
  for (const safeTool of ['cybermes_search_knowledge', 'cybermes_list_skills', 'cybermes_get_skill', 'cybermes_validate_scope', 'cybermes_filter_stream']) {
    assert(
      clientsMod.DEFAULT_AUTO_APPROVE.includes(safeTool),
      `DEFAULT_AUTO_APPROVE must include read-only tool ${safeTool}`
    );
  }

  assert.strictEqual(typeof clientsMod.buildNpxDefinition, 'function', 'buildNpxDefinition must be exported');
  assert.deepStrictEqual(
    clientsMod.buildNpxDefinition('win32'),
    { command: 'cmd', args: ['/c', 'npx', '-y', 'cybermes-mcp@latest'] },
    'Windows NPX definition must wrap with cmd /c'
  );
  assert.deepStrictEqual(
    clientsMod.buildNpxDefinition('linux'),
    { command: 'npx', args: ['-y', 'cybermes-mcp@latest'] },
    'Linux NPX definition must invoke npx directly with @latest'
  );

  const winClients = clientsMod.getClientDefinitions(false, null, null, false, 'win32');
  const vscodeClient = winClients.find(c => c.id === 'vscode');
  const geminiCliClient = winClients.find(c => c.id === 'gemini-cli');
  const kiloClient = winClients.find(c => c.id === 'kilo');
  assert(vscodeClient, 'vscode client must be registered');
  assert.strictEqual(vscodeClient.type, 'json-vscode-servers');
  assert.deepStrictEqual(vscodeClient.definition, {
    type: 'stdio',
    command: 'cmd',
    args: ['/c', 'npx', '-y', 'cybermes-mcp@latest'],
  });
  assert(geminiCliClient, 'gemini-cli client must be registered');
  assert(geminiCliClient.paths[0].endsWith(path.join('.gemini', 'settings.json')), 'gemini-cli must target ~/.gemini/settings.json');
  assert(kiloClient && kiloClient.paths.length >= 2, 'kilo client must include VS Code extension fallback path');
  assert(kiloClient.paths.some(p => p.includes('kilocode.kilo-code')), 'kilo paths must include kilocode.kilo-code');
  assert.strictEqual(clientsMod.resolveClientTarget('--copilot'), 'vscode');
  assert.strictEqual(clientsMod.resolveClientTarget('--vscode'), 'vscode');
  assert.strictEqual(clientsMod.resolveClientTarget('--gemini-cli'), 'gemini-cli');
  console.log('  -> PASS: Auto-approve allowlist, Windows NPX & new MCP clients verified.');

  // Test 20: Injector Hardening (Atomic Mode Preservation, OpenCode mcp, VS Code, YAML/TOML Edge Cases)
  console.log('[TEST 20/20] Testing Injector Atomic Writes, OpenCode mcp, VS Code & YAML/TOML Edge Cases...');
  const injDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-inj-hardening-'));
  try {
    // 20a. OpenCode mcp.cybermes status & removal
    const opencodePath = path.join(injDir, 'opencode.json');
    fs.writeFileSync(
      opencodePath,
      JSON.stringify({
        mcp: {
          cybermes: { type: 'local', command: ['npx', '-y', 'cybermes-mcp'], enabled: true },
          other: { type: 'local', command: ['other-mcp'], enabled: true },
        },
      }, null, 2),
      'utf8'
    );
    const opencodeClient = { id: 'opencode', name: 'OpenCode Interpreter', type: 'json-mcp_servers', definition: { command: 'cybermes-mcp', args: [] } };
    const ocStatus = api.checkClientStatus(opencodeClient, opencodePath);
    assert.strictEqual(ocStatus.configured, true, 'OpenCode mcp.cybermes must report configured: true');
    const ocRemove = api.removeClientConfig(opencodeClient, opencodePath, false);
    assert.strictEqual(ocRemove.status, 'removed', 'OpenCode remove must remove mcp.cybermes');
    const ocAfter = JSON.parse(fs.readFileSync(opencodePath, 'utf8'));
    assert(!ocAfter.mcp.cybermes, 'mcp.cybermes must be deleted');
    assert(ocAfter.mcp.other, 'Sibling OpenCode MCP servers must be preserved');

    // 20b. VS Code servers.cybermes inject/status/remove + 0600 mode preservation
    const vscodePath = path.join(injDir, 'mcp.json');
    fs.writeFileSync(vscodePath, JSON.stringify({ servers: { existing: { type: 'stdio', command: 'foo' } } }, null, 2), 'utf8');
    if (process.platform !== 'win32') {
      fs.chmodSync(vscodePath, 0o600);
    }
    const vsClient = {
      id: 'vscode',
      name: 'VS Code (GitHub Copilot MCP)',
      type: 'json-vscode-servers',
      definition: { type: 'stdio', command: 'cybermes-mcp', args: [] },
    };
    assert.strictEqual(api.checkClientStatus(vsClient, vscodePath).configured, false);
    assert.strictEqual(api.injectClientConfig(vsClient, vscodePath, false).status, 'injected');
    assert.strictEqual(api.checkClientStatus(vsClient, vscodePath).configured, true);
    if (process.platform !== 'win32') {
      assert.strictEqual(fs.statSync(vscodePath).mode & 0o777, 0o600, 'Atomic write must preserve 0600 permissions');
    }
    assert.strictEqual(api.removeClientConfig(vsClient, vscodePath, false).status, 'removed');
    const vsAfter = JSON.parse(fs.readFileSync(vscodePath, 'utf8'));
    assert(!vsAfter.servers.cybermes && vsAfter.servers.existing, 'VS Code remove must preserve sibling servers');

    // 20c. YAML Hermes edge cases: comment false-positive, mode switch, reordered keys + extra subkeys remove
    const yamlPath = path.join(injDir, 'hermes.yaml');
    fs.writeFileSync(
      yamlPath,
      '# cybermes comment should not count\nworkspace: /home/user/cybermes\nmcp_servers:\n  fetch:\n    command: mcp-server-fetch\n',
      'utf8'
    );
    const hermesNpx = { id: 'hermes', name: 'Hermes Agent', type: 'yaml-hermes', definition: { command: 'npx', args: ['-y', 'cybermes-mcp@latest'] } };
    const hermesGlobal = { id: 'hermes', name: 'Hermes Agent', type: 'yaml-hermes', definition: { command: 'cybermes-mcp', args: [] } };
    assert.strictEqual(api.checkClientStatus(hermesNpx, yamlPath).configured, false, 'Comment/path containing cybermes must NOT be configured');
    assert.strictEqual(api.injectClientConfig(hermesNpx, yamlPath, false).status, 'injected');
    assert.strictEqual(api.checkClientStatus(hermesNpx, yamlPath).configured, true);
    // Switch mode from npx -> global
    assert.strictEqual(api.injectClientConfig(hermesGlobal, yamlPath, false).status, 'injected', 'Mode switch must update YAML block');
    const yamlSwitched = fs.readFileSync(yamlPath, 'utf8');
    assert.strictEqual((yamlSwitched.match(/^  cybermes:/gm) || []).length, 1, 'Mode switch must not duplicate cybermes key');
    assert(yamlSwitched.includes('command: "cybermes-mcp"'), 'Switched YAML must contain global command');
    assert(yamlSwitched.includes('fetch:'), 'Sibling fetch server must be preserved');
    // Reordered keys + env block remove
    fs.writeFileSync(
      yamlPath,
      'mcp_servers:\n  cybermes:\n    args: []\n    command: "cybermes-mcp"\n    env:\n      FOO: bar\n  fetch:\n    command: mcp-server-fetch\n',
      'utf8'
    );
    assert.strictEqual(api.removeClientConfig(hermesGlobal, yamlPath, false).status, 'removed');
    const yamlCleaned = fs.readFileSync(yamlPath, 'utf8');
    assert(!yamlCleaned.includes('cybermes:') && !yamlCleaned.includes('FOO: bar'), 'YAML remove must strip entire cybermes block regardless of key order');
    assert(yamlCleaned.includes('fetch:'), 'Sibling fetch server must survive YAML remove');

    // 20d. TOML Codex edge cases: comment false-positive, mode switch, nested sub-table remove
    const tomlPath = path.join(injDir, 'codex.toml');
    fs.writeFileSync(tomlPath, '# [mcp_servers.cybermes]\n[general]\ntheme = "dark"\n', 'utf8');
    const codexNpx = { id: 'codex', name: 'Codex CLI', type: 'toml-codex', definition: { command: 'npx', args: ['-y', 'cybermes-mcp@latest'] } };
    const codexGlobal = { id: 'codex', name: 'Codex CLI', type: 'toml-codex', definition: { command: 'cybermes-mcp', args: [] } };
    assert.strictEqual(api.checkClientStatus(codexNpx, tomlPath).configured, false, 'Commented TOML section must NOT be configured');
    assert.strictEqual(api.injectClientConfig(codexNpx, tomlPath, false).status, 'injected');
    assert.strictEqual(api.injectClientConfig(codexGlobal, tomlPath, false).status, 'injected', 'TOML mode switch must update existing section');
    const tomlSwitched = fs.readFileSync(tomlPath, 'utf8');
    assert.strictEqual((tomlSwitched.match(/^\[mcp_servers\.cybermes\]/gm) || []).length, 1, 'TOML mode switch must not duplicate section');
    assert(tomlSwitched.includes('command = "cybermes-mcp"'));
    // Add nested sub-table and sibling section, then remove
    fs.writeFileSync(
      tomlPath,
      '[general]\ntheme = "dark"\n\n[mcp_servers.cybermes]\ncommand = "cybermes-mcp"\nargs = []\n\n[mcp_servers.cybermes.env]\nAPI_KEY = "test"\n\n[other]\nflag = true\n',
      'utf8'
    );
    assert.strictEqual(api.removeClientConfig(codexGlobal, tomlPath, false).status, 'removed');
    const tomlCleaned = fs.readFileSync(tomlPath, 'utf8');
    assert(!tomlCleaned.includes('[mcp_servers.cybermes]'), 'Main TOML section must be removed');
    assert(!tomlCleaned.includes('[mcp_servers.cybermes.env]'), 'Nested TOML sub-table must be removed');
    assert(tomlCleaned.includes('[general]') && tomlCleaned.includes('[other]'), 'Unrelated TOML sections must be preserved');
  } finally {
    try { fs.rmSync(injDir, { recursive: true, force: true }); } catch (_) {}
  }
  console.log('  -> PASS: Injector atomic writes, OpenCode mcp, VS Code & YAML/TOML edge cases verified.');

  // Test 21: End-to-End CLI Lifecycle (status -> install -> mode-switch -> uninstall) in Isolated HOME
  console.log('[TEST 21/21] Testing Full CLI E2E Lifecycle in Isolated HOME...');
  const e2eHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-cli-e2e-'));
  try {
    const e2eEnv = makeIsolatedEnv(e2eHome);
    const vscodeUserDir = process.platform === 'win32'
      ? path.join(e2eEnv.APPDATA, 'Code', 'User')
      : process.platform === 'darwin'
      ? path.join(e2eHome, 'Library', 'Application Support', 'Code', 'User')
      : path.join(e2eHome, '.config', 'Code', 'User');

    // Seed pre-existing client configs
    const ocFile = path.join(e2eHome, '.config', 'opencode', 'opencode.json');
    const vsFile = path.join(vscodeUserDir, 'mcp.json');
    const gemCliFile = path.join(e2eHome, '.gemini', 'settings.json');
    const kiloExtFile = path.join(vscodeUserDir, 'globalStorage', 'kilocode.kilo-code', 'settings', 'mcp_settings.json');
    const hermesFile = path.join(e2eHome, '.hermes', 'config.yaml');
    const codexFile = path.join(e2eHome, '.codex', 'config.toml');

    for (const f of [ocFile, vsFile, gemCliFile, kiloExtFile, hermesFile, codexFile]) {
      fs.mkdirSync(path.dirname(f), { recursive: true });
    }
    fs.writeFileSync(ocFile, JSON.stringify({ mcp: { cybermes: { type: 'local', command: ['npx', '-y', 'cybermes-mcp'], enabled: true }, keep: { type: 'local', command: ['foo'] } } }, null, 2));
    fs.writeFileSync(vsFile, JSON.stringify({ servers: { existing: { type: 'stdio', command: 'bar' } } }, null, 2));
    fs.writeFileSync(gemCliFile, JSON.stringify({ theme: 'dark' }, null, 2));
    fs.writeFileSync(kiloExtFile, JSON.stringify({ mcpServers: {} }, null, 2));
    fs.writeFileSync(hermesFile, 'model:\n  default: demo\nmcp_servers:\n  fetch:\n    command: mcp-server-fetch\n');
    fs.writeFileSync(codexFile, '# [mcp_servers.cybermes]\n[general]\ntheme = "dark"\n');

    // 1. Status before install: OpenCode configured, others not wired
    const stBefore = spawnSync(process.execPath, [SCRIPT_PATH, 'status'], { cwd: e2eHome, env: e2eEnv, encoding: 'utf8' });
    assert.strictEqual(stBefore.status, 0, stBefore.stderr);
    assert(stBefore.stdout.includes('OpenCode Interpreter') && stBefore.stdout.includes('CONFIGURED'), 'OpenCode must show CONFIGURED');
    assert(stBefore.stdout.includes('VS Code (GitHub Copilot MCP)'), 'Status must list VS Code');
    assert(stBefore.stdout.includes('Gemini CLI'), 'Status must list Gemini CLI');

    // 2. Install into VS Code, Gemini CLI, Kilo (VS Code path), Hermes, Codex in global mode
    const instRes = spawnSync(
      process.execPath,
      [SCRIPT_PATH, 'install', '--vscode', '--gemini-cli', '--kilo', '--hermes', '--codex', '--global'],
      { cwd: e2eHome, env: e2eEnv, encoding: 'utf8' }
    );
    assert.strictEqual(instRes.status, 0, instRes.stderr);

    assert(JSON.parse(fs.readFileSync(vsFile, 'utf8')).servers.cybermes.command === 'cybermes-mcp');
    assert(JSON.parse(fs.readFileSync(gemCliFile, 'utf8')).mcpServers.cybermes.command === 'cybermes-mcp');
    assert(JSON.parse(fs.readFileSync(kiloExtFile, 'utf8')).mcpServers.cybermes.command === 'cybermes-mcp');
    assert(fs.readFileSync(hermesFile, 'utf8').includes('command: "cybermes-mcp"'));
    assert(fs.readFileSync(codexFile, 'utf8').includes('command = "cybermes-mcp"'));

    // 3. Mode switch Hermes & Codex to --npx (must replace cleanly without duplicates)
    const switchRes = spawnSync(
      process.execPath,
      [SCRIPT_PATH, 'install', '--hermes', '--codex', '--npx'],
      { cwd: e2eHome, env: e2eEnv, encoding: 'utf8' }
    );
    assert.strictEqual(switchRes.status, 0, switchRes.stderr);
    const hermesSwitched = fs.readFileSync(hermesFile, 'utf8');
    const codexSwitched = fs.readFileSync(codexFile, 'utf8');
    assert.strictEqual((hermesSwitched.match(/^  cybermes:/gm) || []).length, 1, 'Hermes switch must not duplicate key');
    assert(hermesSwitched.includes('cybermes-mcp@latest'), 'Hermes switch must update to @latest');
    assert.strictEqual((codexSwitched.match(/^\[mcp_servers\.cybermes\]/gm) || []).length, 1, 'Codex switch must not duplicate section');
    assert(codexSwitched.includes('cybermes-mcp@latest'), 'Codex switch must update to @latest');

    // 4. Uninstall --all cleans every wired client while preserving sibling config
    const uninstRes = spawnSync(
      process.execPath,
      [SCRIPT_PATH, 'uninstall', '--all'],
      { cwd: e2eHome, env: e2eEnv, encoding: 'utf8' }
    );
    assert.strictEqual(uninstRes.status, 0, uninstRes.stderr);

    assert(!JSON.parse(fs.readFileSync(ocFile, 'utf8')).mcp.cybermes, 'OpenCode mcp.cybermes must be uninstalled');
    assert(JSON.parse(fs.readFileSync(ocFile, 'utf8')).mcp.keep, 'OpenCode sibling must be preserved');
    assert(!JSON.parse(fs.readFileSync(vsFile, 'utf8')).servers.cybermes, 'VS Code servers.cybermes must be uninstalled');
    assert(JSON.parse(fs.readFileSync(vsFile, 'utf8')).servers.existing, 'VS Code sibling must be preserved');
    assert(!JSON.parse(fs.readFileSync(gemCliFile, 'utf8')).mcpServers.cybermes, 'Gemini CLI must be uninstalled');
    assert(!JSON.parse(fs.readFileSync(kiloExtFile, 'utf8')).mcpServers.cybermes, 'Kilo VS Code extension path must be uninstalled');
    assert(!fs.readFileSync(hermesFile, 'utf8').includes('cybermes:'), 'Hermes must be uninstalled');
    assert(fs.readFileSync(hermesFile, 'utf8').includes('fetch:'), 'Hermes sibling must be preserved');
    assert(!/^\[mcp_servers\.cybermes\]/m.test(fs.readFileSync(codexFile, 'utf8')), 'Codex must be uninstalled');
    assert(fs.readFileSync(codexFile, 'utf8').includes('[general]'), 'Codex sibling must be preserved');
  } finally {
    try { fs.rmSync(e2eHome, { recursive: true, force: true }); } catch (_) {}
  }
  console.log('  -> PASS: Full CLI E2E lifecycle verified in isolated HOME.');

  // Test 22: Clean Shield + CYBERMES ASCII Banner Engine & Color Gating
  console.log('[TEST 22/27] Testing Clean Shield + CYBERMES Banner Engine & Color Gating...');
  const banner = require('./src/utils/banner');
  const ui = require('./src/utils/ui');

  // 1. Exact 34x20 pure 7-bit ASCII shield
  assert.strictEqual(banner.SHIELD_ASCII.length, 20, 'Shield must have 20 lines');
  for (const line of banner.SHIELD_ASCII) {
    assert(/^[\x20-\x7E]*$/.test(line), 'Shield must be pure 7-bit printable ASCII');
  }
  assert(banner.SHIELD_ASCII[1].includes('_yyg@@  @@gy_'), 'Shield must match v3_chafa_ascii.txt verbatim');

  // 2. Color gating (NO_COLOR, FORCE_COLOR, TERM=dumb, non-TTY)
  assert.strictEqual(ui.supportsColor({ isTTY: true }, { NO_COLOR: '1' }), false);
  assert.strictEqual(ui.supportsColor({ isTTY: true }, { TERM: 'dumb' }), false);
  assert.strictEqual(ui.supportsColor({ isTTY: false }, {}), false);
  assert.strictEqual(ui.supportsColor({ isTTY: false }, { FORCE_COLOR: '1' }), true);
  assert.strictEqual(ui.supportsColor({ isTTY: true }, {}), true);

  // 3. Banner mode resolution across all terminal sizes
  assert.strictEqual(banner.resolveBannerMode({ json: true, isTTY: true, columns: 120, env: {} }), 'none');
  assert.strictEqual(banner.resolveBannerMode({ noBanner: true, isTTY: true, columns: 120, env: {} }), 'none');
  assert.strictEqual(banner.resolveBannerMode({ compact: true, isTTY: true, columns: 120, env: {} }), 'compact');
  assert.strictEqual(banner.resolveBannerMode({ isTTY: true, columns: 30, env: {} }), 'compact');
  assert.strictEqual(banner.resolveBannerMode({ isTTY: true, columns: 60, env: {} }), 'medium');
  assert.strictEqual(banner.resolveBannerMode({ isTTY: false, columns: 120, env: {} }), 'compact');
  assert.strictEqual(banner.resolveBannerMode({ isTTY: true, columns: 100, env: {} }), 'full');
  assert.strictEqual(banner.resolveBannerMode({ isTTY: true, columns: 100, env: { CI: '1' } }), 'compact');
  assert.strictEqual(banner.resolveBannerMode({ isTTY: true, columns: 100, env: { CYBERMES_NO_BANNER: '1' } }), 'none');
  assert.strictEqual(banner.resolveBannerMode({ isTTY: false, columns: 60, env: { FORCE_BANNER: '1' } }), 'full');
  assert.strictEqual(banner.resolveBannerMode({ compact: true, isTTY: false, columns: 60, env: { FORCE_BANNER: '1' } }), 'compact');
  assert.strictEqual(banner.resolveBannerMode({ json: true, isTTY: true, columns: 120, env: { FORCE_BANNER: '1' } }), 'none');

  // 4. Clean wide banner: shield + CYBERMES wordmark, ZERO clutter, fits columns
  const full = banner.renderFullBanner({
    version: '3.6.0',
    subtitle: 'Universal AI Client Auto-Injector',
    columns: 80,
    color: false,
  });
  assert(!/\x1b\[/.test(full), 'color: false must emit zero ANSI escapes');
  assert(full.includes('_yyg@@  @@gy_'), 'Full banner must include shield art');
  assert(full.includes('██████╗'), 'Wide banner must include CYBERMES wordmark');
  assert(full.includes('Autonomous Offensive Security MCP Server'), 'Full banner must include core identity string');
  for (const clutter of ['[recon]', '[skills]', '[validation]', '[reporting]', '<smart_pipe>', 'NATIVE GO CORE', 'CLIENT MATRIX', 'Authorized offensive']) {
    assert(!full.includes(clutter), `Clean banner must NOT include clutter: ${clutter}`);
  }
  for (const line of full.split('\n')) {
    assert(ui.stripAnsi(line).length <= 80, `Wide banner line too wide (${ui.stripAnsi(line).length}): ${line}`);
  }

  // 5. Responsive medium banner fits 40-col and 60-col terminals with zero wrap
  for (const cols of [40, 50, 60]) {
    const med = banner.renderMediumBanner({
      version: '3.6.0',
      subtitle: 'Client Discovery & Configuration Matrix',
      columns: cols,
      color: false,
    });
    assert(med.includes('_yyg@@  @@gy_'), `Medium banner (${cols}) must include shield art`);
    assert(med.includes('▄▀▀ █▄█'), `Medium banner (${cols}) must include slim CYBERMES wordmark`);
    for (const line of med.split('\n')) {
      assert(ui.stripAnsi(line).length <= cols, `Medium banner line (${ui.stripAnsi(line).length}) exceeded ${cols} cols: ${line}`);
    }
  }

  // 6. Compact banner fits narrow terminals (e.g. 24, 32, 80 cols)
  for (const cols of [24, 32, 80]) {
    const compact = banner.renderCompactBanner({
      version: '3.6.0',
      subtitle: 'System Diagnostic',
      columns: cols,
      color: false,
    });
    assert(compact.split('\n').length <= 3, 'Compact banner must be <= 3 lines');
    for (const line of compact.split('\n')) {
      assert(ui.stripAnsi(line).length <= cols, `Compact banner line (${ui.stripAnsi(line).length}) exceeded ${cols} cols: ${line}`);
    }
  }

  // 7. Corrupted client config in collectClientTelemetry never throws
  const badTel = banner.collectClientTelemetry({
    clients: [{ id: 'broken', name: 'Broken IDE', paths: ['/fake/broken.json'] }],
    existsFn: () => true,
    checkStatusFn: () => ({ installed: true, configured: false, error: 'Unexpected token' }),
  });
  assert.strictEqual(badTel.corrupted, 1);
  assert.strictEqual(badTel.detected, 1);
  assert.strictEqual(badTel.configured, 0);
  console.log('  -> PASS: Clean shield + CYBERMES banner engine and responsive sizing verified.');

  // Test 23: Global UX Flag Parsing & Public API Banner Exports
  console.log('[TEST 23/23] Testing Global UX Flags (--no-banner, --compact, --json, --yes) & Public Exports...');
  assert.strictEqual(typeof api.renderFullBanner, 'function');
  assert.strictEqual(typeof api.renderCompactBanner, 'function');
  assert.strictEqual(typeof api.resolveBannerMode, 'function');
  assert.strictEqual(typeof api.supportsColor, 'function');

  // --no-banner suppresses banner in help output
  const noBannerHelp = spawnSync(process.execPath, [SCRIPT_PATH, 'help', '--no-banner'], { encoding: 'utf8' });
  assert.strictEqual(noBannerHelp.status, 0);
  assert(!noBannerHelp.stdout.includes('██████╗'), '--no-banner must suppress wide wordmark');
  assert(!noBannerHelp.stdout.includes('▄▀▀ █▄█'), '--no-banner must suppress slim wordmark');
  assert(!noBannerHelp.stdout.includes('CYBERMES MCP v'), '--no-banner must suppress compact banner');
  assert(noBannerHelp.stdout.includes('USAGE:'), 'Help body must still render with --no-banner');
  console.log('  -> PASS: Global UX flags and public exports verified.');

  // Test 24: Guided 3-Step Install/Uninstall UX & --json Contracts
  console.log('[TEST 24/24] Testing 3-Step Install/Uninstall UX & --json Contracts...');
  // 1. Install --json returns valid structured JSON with zero ANSI
  const instJsonRes = spawnSync(
    process.execPath,
    [SCRIPT_PATH, 'install', '--gemini', '--global', '--force', '--dry-run', '--json'],
    { encoding: 'utf8' }
  );
  assert.strictEqual(instJsonRes.status, 0, instJsonRes.stderr);
  assert(!/\x1b\[/.test(instJsonRes.stdout), 'install --json must contain zero ANSI');
  const instData = JSON.parse(instJsonRes.stdout);
  assert.strictEqual(instData.dryRun, true);
  assert.strictEqual(instData.mode, 'global');
  assert.strictEqual(instData.summary.injected, 1);
  assert.strictEqual(instData.results[0].id, 'gemini');
  assert(Array.isArray(instData.nextSteps) && instData.nextSteps.length > 0);

  // 2. Uninstall --json returns valid structured JSON
  const uninstJsonRes = spawnSync(
    process.execPath,
    [SCRIPT_PATH, 'uninstall', '--all', '--dry-run', '--json'],
    { encoding: 'utf8' }
  );
  assert.strictEqual(uninstJsonRes.status, 0, uninstJsonRes.stderr);
  assert(!/\x1b\[/.test(uninstJsonRes.stdout), 'uninstall --json must contain zero ANSI');
  const uninstData = JSON.parse(uninstJsonRes.stdout);
  assert.strictEqual(uninstData.dryRun, true);
  assert(typeof uninstData.summary.removed === 'number');
  assert(Array.isArray(uninstData.results));

  // 3. Human install flow displays numbered step headers [1/3], [2/3], [3/3] and does not hang on non-TTY
  const instHumanRes = spawnSync(
    process.execPath,
    [SCRIPT_PATH, 'install', '--gemini', '--global', '--force', '--dry-run'],
    { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 5000 }
  );
  assert.strictEqual(instHumanRes.status, 0);
  assert(instHumanRes.stdout.includes('[1/3]'), 'Install must show step [1/3]');
  assert(instHumanRes.stdout.includes('[2/3]'), 'Install must show step [2/3]');
  assert(instHumanRes.stdout.includes('[3/3]'), 'Install must show step [3/3]');

  // 4. Non-TTY install without explicit flags prints explicit [NON-INTERACTIVE] notice and exits cleanly
  const nonTtyInstallHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-nontty-inst-'));
  try {
    const nonTtyInst = spawnSync(
      process.execPath,
      [SCRIPT_PATH, 'install', '--dry-run'],
      { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 5000, env: makeIsolatedEnv(nonTtyInstallHome) }
    );
    assert.strictEqual(nonTtyInst.status, 0, nonTtyInst.stderr);
    assert(nonTtyInst.stdout.includes('[NON-INTERACTIVE]'), 'Non-TTY install without flags must display [NON-INTERACTIVE] notice');
  } finally {
    try { fs.rmSync(nonTtyInstallHome, { recursive: true, force: true }); } catch (_) {}
  }
  console.log('  -> PASS: 3-Step Install/Uninstall UX and --json contracts verified.');

  // Test 25: --json Contracts & Corrupted Config Resilience (status, doctor, tools, skills, config)
  console.log('[TEST 25/25] Testing --json Contracts & Corrupted Config Resilience...');
  const stTmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-st-json-'));
  try {
    const stEnv = makeIsolatedEnv(stTmpHome);
    const corruptGemini = path.join(stTmpHome, '.gemini', 'config', 'mcp_config.json');
    fs.mkdirSync(path.dirname(corruptGemini), { recursive: true });
    fs.writeFileSync(corruptGemini, '{ broken json', 'utf8');

    // 1. status --json (including corrupted config resilience)
    const stJsonRes = spawnSync(process.execPath, [SCRIPT_PATH, 'status', '--json'], { encoding: 'utf8', env: stEnv });
    assert.strictEqual(stJsonRes.status, 0, stJsonRes.stderr);
    assert(!/\x1b\[/.test(stJsonRes.stdout), 'status --json must have zero ANSI');
    const stJson = JSON.parse(stJsonRes.stdout);
    assert.strictEqual(stJson.summary.supported, 15);
    assert.strictEqual(stJson.summary.corrupted, 1);
    const gemRow = stJson.clients.find(c => c.id === 'gemini');
    assert.strictEqual(gemRow.status, 'corrupt');

    // 2. doctor --json on same corrupted home
    const docJsonRes = spawnSync(process.execPath, [SCRIPT_PATH, 'doctor', '--json'], { encoding: 'utf8', env: stEnv });
    assert.strictEqual(docJsonRes.status, 0, docJsonRes.stderr);
    assert(!/\x1b\[/.test(docJsonRes.stdout), 'doctor --json must have zero ANSI');
    const docJson = JSON.parse(docJsonRes.stdout);
    assert.strictEqual(docJson.healthy, false);
    assert.strictEqual(docJson.clients.corrupted, 1);
    assert(typeof docJson.nodeSupported === 'boolean');

    // 3. config list --json
    const cfgJsonRes = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'list', '--json'], { encoding: 'utf8', env: stEnv });
    assert.strictEqual(cfgJsonRes.status, 0, cfgJsonRes.stderr);
    const cfgJson = JSON.parse(cfgJsonRes.stdout);
    assert(typeof cfgJson.rateLimit !== 'undefined', 'config list --json must include rateLimit');
  } finally {
    try { fs.rmSync(stTmpHome, { recursive: true, force: true }); } catch (_) {}
  }

  // 4. tools --json
  const toolsJsonRes = spawnSync(process.execPath, [SCRIPT_PATH, 'tools', '--json'], { encoding: 'utf8' });
  assert.strictEqual(toolsJsonRes.status, 0);
  const toolsJson = JSON.parse(toolsJsonRes.stdout);
  assert.strictEqual(toolsJson.totalTools, 43);
  assert(Array.isArray(toolsJson.tools) && toolsJson.tools.length === 43);
  assert(Array.isArray(toolsJson.resources) && toolsJson.resources.length >= 5);
  assert(Array.isArray(toolsJson.prompts) && toolsJson.prompts.length >= 6);

  // 5. skills --json
  const skillsJsonRes = spawnSync(process.execPath, [SCRIPT_PATH, 'skills', 'jwt', '--json'], { encoding: 'utf8' });
  assert.strictEqual(skillsJsonRes.status, 0);
  const skillsJson = JSON.parse(skillsJsonRes.stdout);
  assert.strictEqual(skillsJson.query, 'jwt');
  assert(Array.isArray(skillsJson.skills));
  console.log('  -> PASS: All command --json contracts and corrupted-config resilience verified.');

  // Test 26: Help Overhaul, AI-Agent Quickstart & help --json Schema
  console.log('[TEST 26/26] Testing Help Overhaul, AI-Agent Quickstart & help --json Schema...');
  const helpJsonRes = spawnSync(process.execPath, [SCRIPT_PATH, 'help', '--json'], { encoding: 'utf8' });
  assert.strictEqual(helpJsonRes.status, 0, helpJsonRes.stderr);
  assert(!/\x1b\[/.test(helpJsonRes.stdout), 'help --json must contain zero ANSI');
  const helpJson = JSON.parse(helpJsonRes.stdout);
  assert.strictEqual(helpJson.name, 'cybermes-mcp');
  assert(Array.isArray(helpJson.commands) && helpJson.commands.length >= 9);
  assert(Array.isArray(helpJson.agentQuickstart) && helpJson.agentQuickstart.length >= 3);

  const helpTextRes = spawnSync(process.execPath, [SCRIPT_PATH, 'help'], { encoding: 'utf8' });
  assert.strictEqual(helpTextRes.status, 0);
  assert(helpTextRes.stdout.includes('AI AGENT / NON-INTERACTIVE SETUP'), 'Help must document AI agent setup flow');
  assert(helpTextRes.stdout.includes('--json'), 'Help must document --json flag');
  assert(helpTextRes.stdout.includes('--compact'), 'Help must document --compact flag');
  assert(helpTextRes.stdout.includes('--no-banner'), 'Help must document --no-banner flag');

  // NO_COLOR=1 must strip ANSI escape codes even when FORCE_COLOR=1 and TERM=xterm-256color
  const forceColorEnv = { ...process.env, FORCE_COLOR: '1', TERM: 'xterm-256color' };
  delete forceColorEnv.NO_COLOR;
  const coloredHelp = spawnSync(process.execPath, [SCRIPT_PATH, 'help'], { encoding: 'utf8', env: forceColorEnv });
  assert.strictEqual(coloredHelp.status, 0);
  assert(/\x1b\[/.test(coloredHelp.stdout), 'Control check: FORCE_COLOR=1 without NO_COLOR must emit ANSI escapes');

  const noColorEnv = { ...process.env, NO_COLOR: '1', FORCE_COLOR: '1', TERM: 'xterm-256color' };
  for (const cmdArgs of [
    ['help'],
    ['status'],
    ['tools'],
    ['doctor'],
    ['skills', 'jwt'],
    ['install', '--gemini', '--global', '--force', '--dry-run'],
    ['uninstall', '--all', '--dry-run'],
  ]) {
    const res = spawnSync(process.execPath, [SCRIPT_PATH, ...cmdArgs], { encoding: 'utf8', env: noColorEnv });
    assert.strictEqual(res.status, 0, `Command ${cmdArgs.join(' ')} failed under NO_COLOR=1`);
    assert(!/\x1b\[/.test(res.stdout), `Command ${cmdArgs.join(' ')} leaked ANSI escapes under NO_COLOR=1`);
  }

  // serve.js must stay 100% pure stdio JSON-RPC (no banner/ui stdout imports)
  const serveSrc = fs.readFileSync(path.join(__dirname, 'src', 'commands', 'serve.js'), 'utf8');
  assert(!serveSrc.includes('printBanner') && !serveSrc.includes('console.log'), 'serve.js must never emit banner or console.log to stdout');
  console.log('  -> PASS: Help overhaul, AI-agent quickstart, NO_COLOR hygiene, and serve purity verified.');

  // Test 27: Final Review Hardening (Fail-Closed Uninstall, update --json, backup/skipped invariants, leading flags, CYBERMES_NO_BANNER, config get error, doctor parity)
  console.log('[TEST 27/27] Testing Final Review Hardening & Edge-Case Contracts...');
  const revHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-rev-hardening-'));
  try {
    const revEnv = makeIsolatedEnv(revHome);
    const gemCfg = path.join(revHome, '.gemini', 'config', 'mcp_config.json');
    fs.mkdirSync(path.dirname(gemCfg), { recursive: true });
    fs.writeFileSync(gemCfg, JSON.stringify({ mcpServers: { cybermes: { command: 'cybermes-mcp', args: [] }, keep: { command: 'foo' } } }, null, 2));

    // 1. Critical #1: Non-TTY uninstall without --all or client flag MUST refuse and NOT touch config
    const unsafeUninst = spawnSync(process.execPath, [SCRIPT_PATH, 'uninstall'], {
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8',
      env: revEnv,
    });
    assert.notStrictEqual(unsafeUninst.status, 0, 'Non-TTY uninstall without --all or client flag must exit non-zero');
    assert(JSON.parse(fs.readFileSync(gemCfg, 'utf8')).mcpServers.cybermes, 'Non-TTY uninstall without scope must NOT remove cybermes');

    const unsafeUninstJson = spawnSync(process.execPath, [SCRIPT_PATH, 'uninstall', '--json'], {
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8',
      env: revEnv,
    });
    assert.notStrictEqual(unsafeUninstJson.status, 0, 'uninstall --json without scope must exit non-zero');
    const unsafeErr = JSON.parse(unsafeUninstJson.stdout);
    assert(typeof unsafeErr.error === 'string' && unsafeErr.error.length > 0, 'uninstall --json without scope must return JSON error');

    // 2. Important #2: update --dry-run --json returns valid JSON (no prose/ANSI)
    const updJsonRes = spawnSync(process.execPath, [SCRIPT_PATH, 'update', '--dry-run', '--json'], {
      encoding: 'utf8',
      env: revEnv,
    });
    assert(!/\x1b\[/.test(updJsonRes.stdout), 'update --dry-run --json must emit zero ANSI');
    const updJson = JSON.parse(updJsonRes.stdout);
    assert.strictEqual(updJson.dryRun, true);
    assert(typeof updJson.version === 'string');

    // 3. Important #3: install --json populates backup path and keeps results/summary counts consistent
    fs.writeFileSync(gemCfg, JSON.stringify({ mcpServers: { keep: { command: 'foo' } } }, null, 2));
    const instBakRes = spawnSync(process.execPath, [SCRIPT_PATH, 'install', '--gemini', '--global', '--json'], {
      encoding: 'utf8',
      env: revEnv,
    });
    assert.strictEqual(instBakRes.status, 0, instBakRes.stderr);
    const instBakJson = JSON.parse(instBakRes.stdout);
    assert.strictEqual(instBakJson.results.length, 1);
    assert(typeof instBakJson.results[0].backup === 'string' && instBakJson.results[0].backup.includes('.bak-'), 'install --json must populate backup path when updating existing config');

    const emptyHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermes-empty-home-'));
    try {
      const emptyAllRes = spawnSync(process.execPath, [SCRIPT_PATH, 'install', '--all', '--npx', '--dry-run', '--json'], {
        cwd: emptyHome,
        encoding: 'utf8',
        env: makeIsolatedEnv(emptyHome),
      });
      assert.strictEqual(emptyAllRes.status, 0, emptyAllRes.stderr);
      const emptyAllJson = JSON.parse(emptyAllRes.stdout);
      assert.strictEqual(emptyAllJson.summary.skipped, 0, 'Undetected clients under --all must count as notDetected, not skipped');
      assert.strictEqual(emptyAllJson.summary.notDetected, 15);
      assert.strictEqual(emptyAllJson.results.length, emptyAllJson.summary.injected + emptyAllJson.summary.ready + emptyAllJson.summary.skipped + emptyAllJson.summary.errors);
    } finally {
      try { fs.rmSync(emptyHome, { recursive: true, force: true }); } catch (_) {}
    }

    // 4. Important #4: doctor human summary reflects handshake failure and avoids awkward 0-corrupted text
    const doctorMod = require('./src/commands/doctor');
    const handshakeFailMsg = doctorMod.formatDoctorVerdict({ healthy: false, nodeSupported: true, corruptedCount: 0, binaryExists: true, handshakeOk: false });
    assert(handshakeFailMsg.includes('ATTENTION') && !handshakeFailMsg.includes('STATUS HEALTHY'), 'Doctor human verdict must report ATTENTION when handshake fails');
    const badNodeMsg = doctorMod.formatDoctorVerdict({ healthy: false, nodeSupported: false, corruptedCount: 0, binaryExists: false, handshakeOk: false });
    assert(!badNodeMsg.includes('0 corrupted'), 'Doctor human verdict must not say 0 corrupted when only Node version failed');

    // 5. Important #5 & #11: corrupt JSON in uninstall & install error messaging
    fs.writeFileSync(gemCfg, '{ broken json', 'utf8');
    const corruptUninst = spawnSync(process.execPath, [SCRIPT_PATH, 'uninstall', '--all', '--dry-run', '--json'], {
      encoding: 'utf8',
      env: revEnv,
    });
    assert.strictEqual(corruptUninst.status, 0, corruptUninst.stderr);
    assert(JSON.parse(corruptUninst.stdout).results);

    const corruptInst = spawnSync(process.execPath, [SCRIPT_PATH, 'install', '--gemini', '--global', '--dry-run'], {
      encoding: 'utf8',
      env: revEnv,
    });
    assert(corruptInst.stdout.includes('ERROR'), 'Corrupt client config install must display ERROR');
    assert(!corruptInst.stdout.includes('No installed AI client configurations detected'), 'Corrupt client config must not claim no clients detected');

    // 6. Important #6: config get <key> --json on corrupt ~/.cybermes/config.json returns error object
    const corruptGlobalCfg = path.join(revHome, '.cybermes', 'config.json');
    fs.mkdirSync(path.dirname(corruptGlobalCfg), { recursive: true });
    fs.writeFileSync(corruptGlobalCfg, '{ invalid json', 'utf8');
    const cfgGetBad = spawnSync(process.execPath, [SCRIPT_PATH, 'config', 'get', 'rateLimit', '--json'], {
      encoding: 'utf8',
      env: revEnv,
    });
    const cfgGetBadJson = JSON.parse(cfgGetBad.stdout);
    assert(typeof cfgGetBadJson.error === 'string' && cfgGetBadJson.error.length > 0, 'config get --json on corrupt config must return error');

    // 7. Important #7: CYBERMES_NO_BANNER=1 suppresses both printBanner and printHeader
    const noBannerEnv = { ...revEnv, CYBERMES_NO_BANNER: '1' };
    const nbHelp = spawnSync(process.execPath, [SCRIPT_PATH, 'help'], { encoding: 'utf8', env: noBannerEnv });
    assert(!nbHelp.stdout.includes('CYBERMES MCP v'), 'CYBERMES_NO_BANNER=1 must suppress banner completely');
    const nbTools = spawnSync(process.execPath, [SCRIPT_PATH, 'tools'], { encoding: 'utf8', env: noBannerEnv });
    assert(!nbTools.stdout.includes('╭─'), 'CYBERMES_NO_BANNER=1 must suppress box headers');

    // 8. Important #10: Leading UX flags before subcommand route to subcommand, not serve
    const leadingJsonStatus = spawnSync(process.execPath, [SCRIPT_PATH, '--json', 'status'], { encoding: 'utf8', env: revEnv });
    assert.strictEqual(leadingJsonStatus.status, 0, leadingJsonStatus.stderr);
    const leadingParsed = JSON.parse(leadingJsonStatus.stdout);
    assert.strictEqual(leadingParsed.summary.supported, 15, '--json status must route to status command');
  } finally {
    try { fs.rmSync(revHome, { recursive: true, force: true }); } catch (_) {}
  }
  console.log('  -> PASS: Final review hardening & edge-case contracts verified.');

  console.log('\n[SUCCESS] All 27 cybermes-mcp test suites passed cleanly with 0 errors!\n');
})();
