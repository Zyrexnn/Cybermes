/**
 * npm/src/commands/doctor.js
 * Deep diagnostic healthcheck, binary verification & live JSON-RPC MCP handshake test,
 * with actionable remediation hints and machine-readable --json output.
 * 100% Zero external dependencies.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { ANSI, printBanner, printDivider } = require('../utils/ui');
const { VERSION, getPlatformInfo, findLocalDevBinary } = require('../utils/binary');
const { getClientDefinitions } = require('../adapters/clients');
const { checkClientStatus } = require('../adapters/injector');

function testJsonRpcHandshake(binaryPath) {
  return new Promise((resolve) => {
    let resolved = false;
    let toolsFound = 0;
    let buffer = '';

    const timeout = setTimeout(() => {
      if (!resolved) {
        resolved = true;
        try { child.kill(); } catch (_) {}
        resolve({ ok: false, error: 'Handshake timeout (3500ms elapsed)' });
      }
    }, 3500);

    const child = spawn(binaryPath, [], {
      stdio: ['pipe', 'pipe', 'ignore'],
      env: process.env
    });

    child.on('error', (err) => {
      if (!resolved) {
        resolved = true;
        clearTimeout(timeout);
        resolve({ ok: false, error: `Failed to spawn binary: ${err.message}` });
      }
    });

    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString();
      const lines = buffer.split('\n');
      buffer = lines.pop();

      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const msg = JSON.parse(trimmed);
          if (msg.id === 1 && msg.result) {
            const listReq = JSON.stringify({
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/list',
              params: {}
            }) + '\n';
            child.stdin.write(listReq);
          } else if (msg.id === 2 && msg.result && Array.isArray(msg.result.tools)) {
            toolsFound = msg.result.tools.length;
            if (!resolved) {
              resolved = true;
              clearTimeout(timeout);
              try { child.kill(); } catch (_) {}
              resolve({ ok: true, toolsCount: toolsFound, serverInfo: msg.result });
            }
          }
        } catch (_) {}
      }
    });

    const initReq = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'cybermes-doctor', version: VERSION }
      }
    }) + '\n';

    child.stdin.write(initReq);
  });
}

function formatDoctorVerdict({ healthy, nodeSupported, corruptedCount, binaryExists, handshakeOk }) {
  if (healthy) {
    return `  ${ANSI.green}[STATUS HEALTHY]${ANSI.reset} Cybermes MCP diagnostic completed with 0 fatal errors.\n`;
  }
  const issues = [];
  if (!nodeSupported) issues.push('unsupported Node.js runtime (< 18.0.0)');
  if (corruptedCount > 0) issues.push(`${corruptedCount} corrupted client config file(s)`);
  if (binaryExists && !handshakeOk) issues.push('JSON-RPC MCP handshake failed');
  const detail = issues.length > 0 ? issues.join('; ') : 'diagnostic checks reported issues';
  return `  ${ANSI.red}[ATTENTION]${ANSI.reset} Diagnostic issues detected: ${detail}. Review fixes above.\n`;
}

async function runDoctor(options = {}) {
  const isJson = Boolean(options.json);

  // 1. Host Platform & Node.js Runtime
  const { osName, archName, binaryFilename, platform, arch } = getPlatformInfo();
  const nodeVer = process.version;
  const major = parseInt(nodeVer.replace('v', '').split('.')[0], 10);
  const nodeSupported = major >= 18;

  // 2. Binary Resolution
  const localDevBin = findLocalDevBinary();
  let binarySource = 'release-cache';
  let activeBinPath = localDevBin;

  if (localDevBin) {
    binarySource = 'local-repo';
  } else {
    const cachedBin = path.join(os.homedir(), '.cybermes', 'bin', binaryFilename);
    activeBinPath = cachedBin;
  }
  const binaryExists = Boolean(activeBinPath && fs.existsSync(activeBinPath));

  // 3. Live JSON-RPC MCP Handshake
  let handshake = { ok: false, toolsCount: 0, error: 'Binary not cached yet (auto-downloads on first run)' };
  if (binaryExists) {
    const res = await testJsonRpcHandshake(activeBinPath);
    handshake = {
      ok: Boolean(res.ok),
      toolsCount: res.toolsCount || 0,
      error: res.ok ? null : (res.error || 'Unknown handshake error'),
    };
  }

  // 4. Client Configurations Audit
  const clients = getClientDefinitions();
  let configuredCount = 0;
  let corruptedCount = 0;
  const clientItems = [];

  for (const client of clients) {
    const existingPath = client.paths.find(p => fs.existsSync(p));
    if (!existingPath) continue;

    let st;
    try {
      st = checkClientStatus(client, existingPath);
    } catch (err) {
      st = { installed: true, configured: false, path: existingPath, error: err.message };
    }

    if (st.error) {
      corruptedCount++;
      clientItems.push({ id: client.id, name: client.name, status: 'corrupt', path: existingPath, error: st.error });
    } else if (st.configured) {
      configuredCount++;
      clientItems.push({ id: client.id, name: client.name, status: 'configured', path: existingPath, error: null });
    }
  }

  const healthy = nodeSupported && corruptedCount === 0 && (!binaryExists || handshake.ok);

  if (isJson) {
    console.log(JSON.stringify({
      version: VERSION,
      platform,
      arch,
      target: `${osName}-${archName}`,
      nodeVersion: nodeVer,
      nodeSupported,
      binary: {
        source: binarySource,
        path: activeBinPath,
        exists: binaryExists,
      },
      handshake,
      clients: {
        configured: configuredCount,
        corrupted: corruptedCount,
        items: clientItems,
      },
      healthy,
    }, null, 2));
    return;
  }

  printBanner('System Diagnostic & JSON-RPC MCP Handshake Verification', options);

  console.log(`  ${ANSI.bold}[1/4] Environment & Runtime:${ANSI.reset}`);
  console.log(`    • OS Platform & Arch   : ${ANSI.white}${platform} (${arch}) -> ${osName}-${archName}${ANSI.reset}`);
  if (nodeSupported) {
    console.log(`    • Node.js Runtime      : ${ANSI.green}[OK] ${nodeVer} (Supported >= 18.0.0)${ANSI.reset}`);
  } else {
    console.log(`    • Node.js Runtime      : ${ANSI.red}[FAIL] ${nodeVer} (Requires >= 18.0.0)${ANSI.reset}`);
    console.log(`      ${ANSI.dim}Fix: Upgrade Node.js to LTS >= 18 from https://nodejs.org/${ANSI.reset}`);
  }

  console.log(`\n  ${ANSI.bold}[2/4] Native MCP Binary Resolution:${ANSI.reset}`);
  console.log(`    • Binary Source        : ${ANSI.cyan}${binarySource === 'local-repo' ? 'Local Repository Binary' : 'Release Cache (~/.cybermes/bin)'}${ANSI.reset}`);
  console.log(`    • File Location        : ${ANSI.gray}${activeBinPath}${ANSI.reset}`);

  console.log(`\n  ${ANSI.bold}[3/4] Live JSON-RPC MCP Protocol Handshake:${ANSI.reset}`);
  if (binaryExists) {
    if (handshake.ok) {
      console.log(`    • Handshake Test       : ${ANSI.green}[OK] SUCCESS -- Connected (${handshake.toolsCount} Tools Registered)${ANSI.reset}`);
    } else {
      console.log(`    • Handshake Test       : ${ANSI.yellow}[WARN] Standalone binary ready, handshake notice: ${handshake.error}${ANSI.reset}`);
      console.log(`      ${ANSI.dim}Fix: Run 'cybermes-mcp update --force' to refresh the native binary.${ANSI.reset}`);
    }
  } else {
    console.log(`    • Binary Status        : ${ANSI.yellow}[INFO] Binary will be auto-downloaded on first run${ANSI.reset}`);
    console.log(`      ${ANSI.dim}Pre-cache now: cybermes-mcp update --force${ANSI.reset}`);
  }

  console.log(`\n  ${ANSI.bold}[4/4] AI Client Configurations Audit:${ANSI.reset}`);
  for (const item of clientItems) {
    if (item.status === 'corrupt') {
      console.log(`    • ${item.name.padEnd(24)}: ${ANSI.red}[FAIL] Syntax Error in ${item.path}${ANSI.reset}`);
      console.log(`      ${ANSI.dim}Detail: ${item.error}${ANSI.reset}`);
    } else if (item.status === 'configured') {
      console.log(`    • ${item.name.padEnd(24)}: ${ANSI.green}[OK] Active & Configured${ANSI.reset}`);
    }
  }

  if (configuredCount === 0 && corruptedCount === 0) {
    console.log(`    • Notice               : ${ANSI.yellow}No AI clients configured yet. Run ${ANSI.cyan}cybermes-mcp install${ANSI.reset}`);
  }

  printDivider(74);
  console.log(formatDoctorVerdict({
    healthy,
    nodeSupported,
    corruptedCount,
    binaryExists,
    handshakeOk: handshake.ok,
  }));
}

module.exports = {
  runDoctor,
  testJsonRpcHandshake,
  formatDoctorVerdict,
};
