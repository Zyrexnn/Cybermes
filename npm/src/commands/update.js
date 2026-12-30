/**
 * npm/src/commands/update.js
 * Upgrade cybermes-mcp global package, fetch latest native binary, and prune stale cache.
 * Supports human terminal UX and machine-readable --json output for AI agents.
 * 100% Zero external dependencies.
 */

const { execSync } = require('child_process');
const { ANSI, paint, supportsColor, printBanner, printDivider, badge, padVisible } = require('../utils/ui');
const { VERSION, getOrDownloadBinary, pruneOldBinaries, testBinaryExecution } = require('../utils/binary');
const { fetchLatestNpmVersion, compareSemver } = require('../utils/updater');

function printStatusBox(current, latest, statusLabel, statusColor = ANSI.green) {
  const width = 74;
  const innerWidth = width - 4;
  const color = supportsColor();
  const border = (s) => paint('crimson', s, color);

  console.log(`  ${border('╭' + '─'.repeat(innerWidth) + '╮')}`);

  const rows = [
    `  ${ANSI.gray}Installed Version :${ANSI.reset} ${ANSI.bold}v${current}${ANSI.reset}`,
    `  ${ANSI.gray}NPM Registry      :${ANSI.reset} ${ANSI.bold}v${latest}${ANSI.reset}`,
    `  ${ANSI.gray}Sync Status       :${ANSI.reset} ${statusColor}${statusLabel}${ANSI.reset}`,
  ];

  for (const r of rows) {
    console.log(`  ${border('│')}${padVisible(r, innerWidth)}${border('│')}`);
  }

  console.log(`  ${border('╰' + '─'.repeat(innerWidth) + '╯')}\n`);
}

async function runUpdate(options = {}) {
  const isJson = Boolean(options && options.json);

  if (!isJson) {
    printBanner('Universal MCP Updater & Engine Synchronizer', options);
    process.stdout.write(`  ${badge('CHECKING', 'info')} Querying npm registry for latest release... `);
  }

  let latestVersion;
  try {
    latestVersion = await fetchLatestNpmVersion();
    if (!isJson) {
      process.stdout.write(`${ANSI.green}OK${ANSI.reset}\n\n`);
    }
  } catch (err) {
    if (isJson) {
      console.log(JSON.stringify({
        version: VERSION,
        latestVersion: null,
        updateAvailable: false,
        dryRun: Boolean(options.dryRun),
        force: Boolean(options.force),
        steps: [],
        error: err.message,
      }, null, 2));
      return;
    }
    process.stdout.write(`${ANSI.red}FAILED${ANSI.reset}\n\n`);
    console.log(`  ${badge('ERROR', 'error')} Unable to fetch release info: ${ANSI.red}${err.message}${ANSI.reset}`);
    console.log(`  ${ANSI.gray}Tip: Check your internet connection or try again later.${ANSI.reset}\n`);
    return;
  }

  const hasUpdate = compareSemver(VERSION, latestVersion);

  if (!hasUpdate && !options.force) {
    if (isJson) {
      console.log(JSON.stringify({
        version: VERSION,
        latestVersion,
        updateAvailable: false,
        dryRun: Boolean(options.dryRun),
        force: false,
        steps: [],
        error: null,
      }, null, 2));
      return;
    }
    printStatusBox(VERSION, latestVersion, 'UP TO DATE (Running Latest)', ANSI.green);
    console.log(`  ${ANSI.teal}[OK] Everything is up to date!${ANSI.reset} No action required.`);
    console.log(`  ${ANSI.dim}Use --force to re-download native engine binaries and refresh cache.${ANSI.reset}\n`);
    return;
  }

  if (!isJson) {
    if (options.force && !hasUpdate) {
      printStatusBox(VERSION, latestVersion, 'FORCED RE-SYNC REQUESTED', ANSI.yellow);
    } else {
      printStatusBox(VERSION, latestVersion, 'UPDATE AVAILABLE', ANSI.yellow);
    }
  }

  if (options.dryRun) {
    if (isJson) {
      console.log(JSON.stringify({
        version: VERSION,
        latestVersion,
        updateAvailable: hasUpdate,
        dryRun: true,
        force: Boolean(options.force),
        steps: [],
        error: null,
      }, null, 2));
      return;
    }
    console.log(`  ${badge('DRY RUN', 'warn')} ${ANSI.gray}Simulation mode active -- No files or packages will be modified.${ANSI.reset}\n`);
    return;
  }

  const steps = [];

  if (!isJson) {
    printDivider(74);
    console.log(`  ${badge('STEP 1/3', 'info')} Updating NPM package (${ANSI.cyan}npm install -g cybermes-mcp@latest${ANSI.reset})...`);
  }

  // 1. Upgrade global npm package
  try {
    execSync('npm install -g cybermes-mcp@latest', { stdio: isJson ? 'pipe' : 'inherit' });
    steps.push({ step: 'npm-global', status: 'success' });
    if (!isJson) {
      console.log(`  ${badge('SUCCESS', 'success')} Global NPM package upgraded successfully.\n`);
    }
  } catch (err) {
    steps.push({ step: 'npm-global', status: 'skipped', details: err.message });
    if (!isJson) {
      console.log(`  ${badge('NOTICE', 'warn')} ${ANSI.gray}Global npm install skipped (not installed globally or missing permissions).${ANSI.reset}\n`);
    }
  }

  // 2. Pre-cache native release engine binary (~/.cybermes/bin)
  if (!isJson) {
    console.log(`  ${badge('STEP 2/3', 'info')} Synchronizing native release binary cache...`);
  }
  try {
    const binPath = await getOrDownloadBinary('release');
    const check = testBinaryExecution(binPath);
    if (check.ok) {
      steps.push({ step: 'binary-cache', status: 'ready', path: binPath });
      if (!isJson) {
        console.log(`  ${badge('READY', 'success')} Release cache verified: ${ANSI.dim}${binPath}${ANSI.reset}\n`);
      }
    } else {
      steps.push({ step: 'binary-cache', status: 'warn', path: binPath, details: check.error });
      if (!isJson) {
        console.log(`  ${badge('WARN', 'warn')} Binary present but execution check returned: ${check.error}\n`);
      }
    }
  } catch (err) {
    steps.push({ step: 'binary-cache', status: 'error', details: err.message });
    if (!isJson) {
      console.log(`  ${badge('ERROR', 'error')} Failed to refresh release binary cache: ${ANSI.red}${err.message}${ANSI.reset}\n`);
    }
  }

  // 3. Prune outdated cache files
  if (!isJson) {
    console.log(`  ${badge('STEP 3/3', 'info')} Pruning obsolete cached binaries...`);
  }
  const pruned = pruneOldBinaries(VERSION);
  steps.push({ step: 'prune-cache', status: 'done', removed: pruned });
  if (!isJson) {
    if (pruned > 0) {
      console.log(`  ${badge('CLEANED', 'success')} Removed ${pruned} older binary build(s).\n`);
    } else {
      console.log(`  ${badge('CLEAN', 'dim')} Binary cache is already optimal.\n`);
    }

    printDivider(74);
    console.log(`\n  ${ANSI.green}${ANSI.bold}[OK] Cybermes MCP update completed successfully!${ANSI.reset}`);
    console.log(`  ${ANSI.gray}Run ${ANSI.cyan}cybermes-mcp doctor${ANSI.gray} to run end-to-end diagnostic checks.${ANSI.reset}\n`);
    return;
  }

  console.log(JSON.stringify({
    version: VERSION,
    latestVersion,
    updateAvailable: hasUpdate,
    dryRun: false,
    force: Boolean(options.force),
    steps,
    error: null,
  }, null, 2));
}

module.exports = {
  runUpdate,
  printStatusBox
};
