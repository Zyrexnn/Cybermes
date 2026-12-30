/**
 * npm/src/commands/install.js
 * Universal AI client installer with Guided 3-Step Flow, Interactive Checklist Wizard,
 * CLI flag support, and machine-readable --json output for AI agents.
 * 100% Zero external dependencies.
 */

const fs = require('fs');
const path = require('path');
const { ANSI, printBanner, printStepHeader, printDivider, badge } = require('../utils/ui');
const { VERSION } = require('../utils/binary');
const { getClientDefinitions } = require('../adapters/clients');
const { injectClientConfig, checkClientStatus } = require('../adapters/injector');
const { promptRadio, promptCheckbox } = require('../utils/prompt');

function hasCommandOnPath(cmd) {
  const pathEnv = process.env.PATH || '';
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32'
    ? (process.env.PATHEXT || '.EXE;.CMD;.BAT').split(';').filter(Boolean)
    : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, `${cmd}${ext}`);
      try {
        if (!fs.statSync(candidate).isFile()) continue;
        if (process.platform !== 'win32') {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return true;
      } catch (_) {}
    }
  }
  return false;
}

async function runInstaller(options = {}) {
  const isJson = Boolean(options.json);
  const isNonInteractive = isJson || Boolean(options.yes) || !process.stdin.isTTY;

  if (!isJson) {
    printBanner('Universal AI Client Auto-Injector & Setup Wizard', options);
    if (options.dryRun) {
      console.log(`  ${ANSI.yellow}[ DRY RUN ]${ANSI.reset} ${ANSI.gray}Simulation mode active -- No files will be modified on disk.${ANSI.reset}\n`);
    }
  }

  let useGlobal = options.useGlobal;

  // Step 1: Execution Mode Selection
  if (!isJson) {
    printStepHeader(1, 3, 'Execution Mode');
  }

  if (
    useGlobal === undefined &&
    !options.useNpx &&
    !options.useLocal &&
    !isNonInteractive &&
    !options.dryRun &&
    !options.clients &&
    !options.all
  ) {
    const selectedMode = await promptRadio('Choose how AI Clients should launch Cybermes MCP', [
      { id: 'global', name: 'Global Executable (cybermes-mcp)', desc: '-- [Faster, Zero-Latency, Offline Ready]' },
      { id: 'npx', name: 'NPX On-Demand (npx -y cybermes-mcp@latest)', desc: '-- [Always Latest Release, No npm -g needed]' }
    ], 0);

    useGlobal = (selectedMode === 'global');
  } else if (useGlobal === undefined) {
    useGlobal = false;
  }

  const modeKey = options.useLocal && options.localBinPath ? 'local' : (useGlobal ? 'global' : 'npx');
  const modeLabel = modeKey === 'local'
    ? `Local Binary (${options.localBinPath})`
    : (useGlobal ? 'Global Executable (cybermes-mcp)' : 'NPX On-Demand (npx -y cybermes-mcp@latest)');
  const commandSpec = modeKey === 'local'
    ? options.localBinPath
    : (useGlobal ? 'cybermes-mcp' : 'npx -y cybermes-mcp@latest');

  if (!isJson) {
    console.log(`    ${ANSI.gray}Selected:${ANSI.reset} ${ANSI.cyan}Mode: ${modeLabel}${ANSI.reset}`);
    if (modeKey === 'npx' && !hasCommandOnPath('npx')) {
      console.log(`    ${ANSI.yellow}[WARN]${ANSI.reset} 'npx' was not found on PATH -- configured clients will fail to launch until Node.js (with npm/npx) is available.`);
    }
    console.log('');
  }

  const clients = getClientDefinitions(options.useLocal, options.localBinPath, options.workspaceRoot, useGlobal);
  let targetClients = options.clients ? options.clients.split(',').map(s => s.trim().toLowerCase()) : null;

  // Step 2: Target Client Selection
  if (!isJson) {
    printStepHeader(2, 3, 'Target Client Matrix');
  }

  const inspectedClients = clients.map(c => {
    const existingPath = c.paths.find(p => fs.existsSync(p));
    let configured = false;
    if (existingPath) {
      try {
        const st = checkClientStatus(c, existingPath);
        configured = Boolean(st && st.configured);
      } catch (_) {}
    }
    return {
      client: c,
      id: c.id,
      name: c.name,
      checked: Boolean(existingPath),
      installed: Boolean(existingPath),
      configured,
      path: existingPath || c.paths[0],
    };
  });

  if (!targetClients && !options.all && !isNonInteractive && !options.dryRun) {
    const modeSubtitle = `Mode: ${modeLabel}`;
    const selectedIds = await promptCheckbox('Select AI Clients to configure for Cybermes MCP', inspectedClients, modeSubtitle);
    if (!selectedIds || selectedIds.length === 0) {
      console.log(`  ${ANSI.yellow}[INFO]${ANSI.reset} No clients selected. Exiting installer without making changes.\n`);
      return;
    }
    targetClients = selectedIds;
  } else if (!isJson) {
    const detectedCount = inspectedClients.filter(i => i.installed).length;
    if (!targetClients && !options.all) {
      console.log(`    ${ANSI.cyan}[NON-INTERACTIVE]${ANSI.reset} ${ANSI.gray}No TTY prompt; targeting ${detectedCount} detected client(s). Pass --all, --<client>, or --json for explicit automation.${ANSI.reset}`);
    } else if (options.all) {
      console.log(`    ${ANSI.gray}Scope:${ANSI.reset} ${ANSI.white}All detected clients (${detectedCount}/${clients.length})${ANSI.reset}`);
    } else {
      console.log(`    ${ANSI.gray}Targets:${ANSI.reset} ${ANSI.white}${targetClients.join(', ')}${ANSI.reset}${options.force ? ` ${ANSI.yellow}(--force)${ANSI.reset}` : ''}`);
    }
    console.log('');
  }

  // Step 3: Configuration Injection & Verification
  if (!isJson) {
    printStepHeader(3, 3, 'Configuration Injection & Verification', `(Mode: ${modeLabel})`);
    printDivider(74);
  }

  let injectedCount = 0;
  let readyCount = 0;
  let skippedCount = 0;
  let notDetectedCount = 0;
  let errorCount = 0;
  const results = [];

  for (const client of clients) {
    if (targetClients && !targetClients.includes(client.id) && !targetClients.includes(client.name.toLowerCase())) {
      continue;
    }

    let targetPath = client.paths.find(p => fs.existsSync(p));
    if (!targetPath) {
      if (options.force) {
        targetPath = client.paths[0];
      } else {
        if (targetClients) {
          skippedCount++;
          results.push({
            id: client.id,
            name: client.name,
            status: 'skipped',
            path: client.paths[0],
            backup: null,
            details: 'Client config not detected (pass --force to create)',
          });
        } else {
          notDetectedCount++;
        }
        continue;
      }
    }

    const res = injectClientConfig(client, targetPath, options.dryRun);
    const entry = {
      id: client.id,
      name: client.name,
      status: res.status,
      path: res.path || targetPath,
      backup: res.backup || null,
      details: res.details || null,
    };
    results.push(entry);

    if (res.status === 'injected' || res.status === 'dry-run') {
      injectedCount++;
      if (!isJson) {
        const tag = res.status === 'dry-run' ? 'DRY-RUN' : 'INJECTED';
        const tagType = res.status === 'dry-run' ? 'dry-run' : 'injected';
        console.log(`  ${badge(tag, tagType)} ${ANSI.white}${client.name.padEnd(24)}${ANSI.reset} ${ANSI.dim}-> ${entry.path}${ANSI.reset}`);
      }
    } else if (res.status === 'unchanged') {
      readyCount++;
      if (!isJson) {
        console.log(`  ${badge('READY', 'ready')} ${ANSI.white}${client.name.padEnd(24)}${ANSI.reset} ${ANSI.dim}-> ${entry.path} (Up-to-date)${ANSI.reset}`);
      }
    } else if (res.status === 'error') {
      errorCount++;
      if (!isJson) {
        console.log(`  ${badge('ERROR', 'error')} ${ANSI.white}${client.name.padEnd(24)}${ANSI.reset} ${ANSI.red}${res.details}${ANSI.reset}`);
      }
    }
  }

  const nextSteps = [
    `Quit and relaunch your configured AI client(s) from a fresh terminal so PATH includes '${modeKey === 'global' ? 'cybermes-mcp' : 'npx'}'.`,
    'Verify installation & live MCP handshake: cybermes-mcp doctor',
    'Test in AI chat: "Search Cybermes knowledge base for JWT vulnerabilities"',
  ];

  if (isJson) {
    console.log(JSON.stringify({
      version: VERSION,
      dryRun: Boolean(options.dryRun),
      mode: modeKey,
      command: commandSpec,
      results,
      summary: {
        injected: injectedCount,
        ready: readyCount,
        skipped: skippedCount,
        notDetected: notDetectedCount,
        errors: errorCount,
      },
      nextSteps,
    }, null, 2));
    return;
  }

  printDivider(74);

  if (injectedCount > 0 || readyCount > 0) {
    console.log(`\n  ${ANSI.green}[OK] Installation Complete!${ANSI.reset} Configured: ${ANSI.bold}${injectedCount + readyCount}${ANSI.reset} client(s) [${ANSI.cyan}${modeKey.toUpperCase()}${ANSI.reset} mode]`);
    console.log(`
  ${ANSI.bold}NEXT STEPS:${ANSI.reset}
    1. Fully quit and relaunch your selected AI clients (Cursor, Antigravity/Gemini, Claude Desktop, etc.).
       For stdio/${useGlobal ? 'global' : 'npx'} clients, ${ANSI.cyan}bootstrap them from a NEW terminal${ANSI.reset} so they inherit
       an up-to-date PATH -- apps already running may not see ${useGlobal ? 'cybermes-mcp' : 'npx'}.
    2. In your AI chat window, ask:
       ${ANSI.cyan}"Search Cybermes knowledge base for JWT vulnerabilities"${ANSI.reset}
    3. Run ${ANSI.cyan}cybermes-mcp doctor${ANSI.reset} anytime to verify system & handshake health.\n`);
  } else if (errorCount > 0) {
    console.log(`\n  ${ANSI.red}[FAILED]${ANSI.reset} Installation failed for ${ANSI.bold}${errorCount}${ANSI.reset} client(s). Fix the config error(s) above and re-run ${ANSI.cyan}cybermes-mcp install${ANSI.reset}.\n`);
  } else {
    console.log(`  ${ANSI.yellow}[INFO]${ANSI.reset} No installed AI client configurations detected on your system. Use ${ANSI.cyan}--force${ANSI.reset} to create configuration files anyway.\n`);
  }
}

module.exports = {
  runInstaller
};
