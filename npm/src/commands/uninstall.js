/**
 * npm/src/commands/uninstall.js
 * Cleanly remove Cybermes configuration from AI clients with interactive or --json mode.
 * 100% Zero external dependencies.
 */

const fs = require('fs');
const { ANSI, printHeader, printDivider, badge } = require('../utils/ui');
const { VERSION } = require('../utils/binary');
const { getClientDefinitions } = require('../adapters/clients');
const { removeClientConfig, checkClientStatus } = require('../adapters/injector');
const { promptCheckbox } = require('../utils/prompt');

async function runUninstaller(options = {}) {
  const isJson = Boolean(options.json);
  const isNonInteractive = isJson || Boolean(options.yes) || !process.stdin.isTTY;

  if (!isJson) {
    printHeader('CYBERMES MCP -- UNINSTALLER & CLEANUP', `Version: v${VERSION}`, options);
    if (options.dryRun) {
      console.log(`  ${ANSI.yellow}[ DRY RUN ]${ANSI.reset} ${ANSI.gray}Simulation mode active -- No files will be modified.${ANSI.reset}\n`);
    }
  }

  const clients = getClientDefinitions();
  let targetClients = options.clients ? options.clients.split(',').map(s => s.trim().toLowerCase()) : null;

  const configuredItems = clients
    .map(c => {
      const existingPath = c.paths.find(p => fs.existsSync(p));
      if (!existingPath) return null;
      let status;
      try {
        status = checkClientStatus(c, existingPath);
      } catch (_) {
        return null;
      }
      if (!status || !status.configured) return null;
      return {
        id: c.id,
        name: c.name,
        checked: true,
        installed: true,
        configured: true,
        path: existingPath
      };
    })
    .filter(Boolean);

  if (!targetClients && !options.all) {
    if (isNonInteractive) {
      const errMsg = 'Refusing destructive uninstall in non-interactive mode without explicit targets. Pass --all or specify client flags (e.g. --gemini, --cursor).';
      process.exitCode = 1;
      if (isJson) {
        console.log(JSON.stringify({
          version: VERSION,
          dryRun: Boolean(options.dryRun),
          error: errMsg,
          hint: 'cybermes-mcp uninstall --all --json',
          results: [],
          summary: { removed: 0, unchanged: 0, errors: 1 },
        }, null, 2));
      } else {
        console.log(`  ${badge('ABORTED', 'error')} ${ANSI.red}${errMsg}${ANSI.reset}`);
        console.log(`  ${ANSI.gray}Example: ${ANSI.cyan}cybermes-mcp uninstall --all${ANSI.gray} or ${ANSI.cyan}cybermes-mcp uninstall --gemini${ANSI.reset}\n`);
      }
      return;
    }

    if (!options.dryRun) {
      if (configuredItems.length === 0) {
        console.log(`  ${ANSI.green}[OK] System is already clean!${ANSI.reset} ${ANSI.gray}No AI clients currently have Cybermes MCP configured.${ANSI.reset}\n`);
        return;
      }

      const selectedIds = await promptCheckbox('Select AI Clients to remove Cybermes configuration from', configuredItems);
      if (!selectedIds || selectedIds.length === 0) {
        console.log(`  ${ANSI.yellow}[INFO]${ANSI.reset} No clients selected. Exiting uninstaller without changes.\n`);
        return;
      }
      targetClients = selectedIds;
    }
  }

  let removedCount = 0;
  let unchangedCount = 0;
  let errorCount = 0;
  let evaluatedCount = 0;
  const results = [];

  for (const client of clients) {
    if (targetClients && !targetClients.includes(client.id) && !targetClients.includes(client.name.toLowerCase())) {
      continue;
    }

    const existingPath = client.paths.find(p => fs.existsSync(p));
    if (!existingPath) continue;

    evaluatedCount++;
    const res = removeClientConfig(client, existingPath, options.dryRun);
    const entry = {
      id: client.id,
      name: client.name,
      status: res.status,
      path: res.path || existingPath,
      details: res.details || null,
    };
    results.push(entry);

    if (res.status === 'removed' || res.status === 'dry-run') {
      removedCount++;
      if (!isJson) {
        const tag = res.status === 'dry-run' ? 'DRY-RUN' : 'REMOVED';
        const tagType = res.status === 'dry-run' ? 'dry-run' : 'injected';
        console.log(`  ${badge(tag, tagType)} ${ANSI.white}${client.name.padEnd(24)}${ANSI.reset} ${ANSI.dim}-> ${entry.path}${ANSI.reset}`);
      }
    } else if (res.status === 'unchanged') {
      unchangedCount++;
      if (!isJson) {
        console.log(`  ${badge('NOT PRESENT', 'dim')} ${ANSI.white}${client.name.padEnd(24)}${ANSI.reset} ${ANSI.dim}-> ${entry.path} (Not present)${ANSI.reset}`);
      }
    } else if (res.status === 'error') {
      errorCount++;
      if (!isJson) {
        console.log(`  ${badge('ERROR', 'error')} ${ANSI.white}${client.name.padEnd(24)}${ANSI.reset} ${ANSI.red}${res.details}${ANSI.reset}`);
      }
    }
  }

  if (isJson) {
    console.log(JSON.stringify({
      version: VERSION,
      dryRun: Boolean(options.dryRun),
      results,
      summary: {
        removed: removedCount,
        unchanged: unchangedCount,
        errors: errorCount,
      },
    }, null, 2));
    return;
  }

  printDivider(74);

  if (removedCount > 0) {
    console.log(`\n  ${ANSI.green}[OK] Cleanup Complete!${ANSI.reset} Successfully removed Cybermes configuration from ${ANSI.bold}${removedCount}${ANSI.reset} client(s).\n`);
  } else if (evaluatedCount > 0) {
    console.log(`\n  ${ANSI.yellow}[INFO]${ANSI.reset} No active Cybermes MCP configuration was found on evaluated client(s).\n`);
  } else {
    console.log(`\n  ${ANSI.green}[OK] System is already clean!${ANSI.reset} No target client configuration found.\n`);
  }
}

module.exports = {
  runUninstaller
};
