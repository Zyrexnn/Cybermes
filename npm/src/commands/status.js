/**
 * npm/src/commands/status.js
 * Visual discovery matrix of client configs across 15 AI IDEs and CLI agents,
 * with summary telemetry and machine-readable --json output for AI agents.
 * 100% Zero external dependencies.
 */

const fs = require('fs');
const os = require('os');
const { ANSI, printBanner, printDivider, badge } = require('../utils/ui');
const { truncatePath } = require('../utils/prompt');
const { VERSION } = require('../utils/binary');
const { getClientDefinitions } = require('../adapters/clients');
const { checkClientStatus } = require('../adapters/injector');

async function runStatus(options = {}) {
  const isJson = Boolean(options.json);
  const clients = getClientDefinitions();

  let configured = 0;
  let detected = 0;
  let unwired = 0;
  let notDetected = 0;
  let corrupted = 0;

  const rows = clients.map((client) => {
    const existingPath = client.paths.find((p) => fs.existsSync(p));
    const targetPath = existingPath || client.paths[0];
    let st;
    try {
      st = checkClientStatus(client, targetPath);
    } catch (err) {
      st = { installed: Boolean(existingPath), configured: false, path: targetPath, error: err.message };
    }

    let state = 'not_detected';
    if (st.configured) {
      state = 'configured';
      configured++;
      detected++;
    } else if (st.installed) {
      detected++;
      if (st.error) {
        state = 'corrupt';
        corrupted++;
      } else {
        state = 'unwired';
        unwired++;
      }
    } else {
      notDetected++;
    }

    return {
      id: client.id,
      name: client.name,
      status: state,
      configured: Boolean(st.configured),
      installed: Boolean(st.installed),
      path: st.path || targetPath,
      error: st.error || null,
    };
  });

  const summary = {
    configured,
    detected,
    unwired,
    notDetected,
    corrupted,
    supported: clients.length,
  };

  if (isJson) {
    console.log(JSON.stringify({
      version: VERSION,
      platform: os.platform(),
      arch: os.arch(),
      summary,
      clients: rows,
    }, null, 2));
    return;
  }

  printBanner(`Client Discovery & Configuration Matrix (${os.platform()} ${os.arch()})`, options);

  const summaryParts = [
    `${ANSI.green}${configured} configured${ANSI.reset}`,
    `${ANSI.yellow}${unwired} not wired${ANSI.reset}`,
    `${ANSI.darkGray}${notDetected} not detected${ANSI.reset}`,
  ];
  if (corrupted > 0) {
    summaryParts.push(`${ANSI.red}${corrupted} corrupt${ANSI.reset}`);
  }
  console.log(`  ${ANSI.bold}SUMMARY:${ANSI.reset} ${summaryParts.join(' | ')} ${ANSI.dim}(${clients.length} supported)${ANSI.reset}\n`);

  const termWidth = (process.stdout && process.stdout.columns) ? process.stdout.columns : 100;
  const maxPathLen = Math.max(30, termWidth - 50);

  console.log(`  ${ANSI.bold}${'CLIENT / IDE'.padEnd(28)} ${'STATUS'.padEnd(16)} CONFIG LOCATION${ANSI.reset}`);
  printDivider(74);

  for (const row of rows) {
    let statusBadge = badge('NOT DETECTED', 'not_detected');
    let nameStr = `${ANSI.darkGray}${row.name.padEnd(28)}${ANSI.reset}`;
    let pathStr = `${ANSI.darkGray}(Not installed)${ANSI.reset}`;

    if (row.status === 'configured') {
      statusBadge = badge('CONFIGURED', 'configured');
      nameStr = `${ANSI.bold}${ANSI.white}${row.name.padEnd(28)}${ANSI.reset}`;
      pathStr = `${ANSI.gray}${truncatePath(row.path, maxPathLen)}${ANSI.reset}`;
    } else if (row.status === 'corrupt') {
      statusBadge = badge('CORRUPT JSON', 'error');
      nameStr = `${ANSI.red}${row.name.padEnd(28)}${ANSI.reset}`;
      pathStr = `${ANSI.red}${truncatePath(row.path, maxPathLen)} (${row.error})${ANSI.reset}`;
    } else if (row.status === 'unwired') {
      statusBadge = badge('NOT WIRED', 'unwired');
      nameStr = `${ANSI.white}${row.name.padEnd(28)}${ANSI.reset}`;
      pathStr = `${ANSI.yellow}${truncatePath(row.path, maxPathLen)}${ANSI.reset}`;
    }

    console.log(`  ${nameStr} ${statusBadge} ${pathStr}`);
  }

  printDivider(74);
  if (unwired > 0) {
    console.log(`  ${ANSI.gray}Run ${ANSI.cyan}npx cybermes-mcp install${ANSI.gray} to wire ${unwired} detected client(s), or ${ANSI.cyan}cybermes-mcp install --all --npx --json${ANSI.gray} for automation.${ANSI.reset}\n`);
  } else {
    console.log(`  ${ANSI.gray}Run ${ANSI.cyan}cybermes-mcp doctor${ANSI.gray} to verify binary execution & live JSON-RPC handshake.${ANSI.reset}\n`);
  }
}

module.exports = {
  runStatus
};
