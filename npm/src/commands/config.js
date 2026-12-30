/**
 * npm/src/commands/config.js
 * CLI command to view and edit ~/.cybermes/config.json,
 * with machine-readable --json output for AI agents.
 * 100% Zero external dependencies.
 */

const { ANSI, printHeader, printDivider, badge } = require('../utils/ui');
const { loadConfig, setConfigValue, getConfigValue, resetConfig, getConfigPath } = require('../utils/config-store');

async function runConfig(args = [], options = {}) {
  const uxFlags = new Set(['--json', '--compact', '--no-banner', '--yes', '-y']);
  const cleanArgs = (args || []).filter((a) => !uxFlags.has(a));
  const action = (cleanArgs[0] || 'list').toLowerCase();
  const configPath = getConfigPath();
  const isJson = Boolean(options && options.json);

  if (action === 'list' || action === 'show') {
    const cfg = loadConfig();
    if (isJson) {
      console.log(JSON.stringify(cfg, null, 2));
      return;
    }

    printHeader('CYBERMES MCP -- CONFIGURATION', `Store: ${configPath}`, options);

    if (cfg.error) {
      console.log(`  ${badge('ERROR', 'error')} ${cfg.error}\n`);
      return;
    }

    console.log(`  ${ANSI.bold}${'KEY'.padEnd(20)} VALUE${ANSI.reset}`);
    printDivider(68);

    for (const [k, v] of Object.entries(cfg)) {
      if (k === 'autoApprove' && Array.isArray(v)) {
        console.log(`  ${ANSI.cyan}${k.padEnd(20)}${ANSI.reset} ${ANSI.gray}[${v.length} tools enabled]${ANSI.reset}`);
      } else {
        const valStr = typeof v === 'object' ? JSON.stringify(v) : String(v);
        console.log(`  ${ANSI.cyan}${k.padEnd(20)}${ANSI.reset} ${ANSI.white}${valStr || '(not set)'}${ANSI.reset}`);
      }
    }

    printDivider(68);
    console.log(`  ${ANSI.gray}To change a setting: ${ANSI.cyan}cybermes-mcp config set <key> <val>${ANSI.reset}\n`);
    return;
  }

  if (action === 'get') {
    const key = cleanArgs[1];
    if (!key) {
      if (isJson) {
        console.log(JSON.stringify({ error: 'Missing config key' }, null, 2));
      } else {
        console.log(`  ${badge('USAGE', 'warn')} ${ANSI.cyan}cybermes-mcp config get <key>${ANSI.reset}\n`);
      }
      return;
    }
    const cfg = loadConfig();
    if (cfg && cfg.error) {
      if (isJson) {
        console.log(JSON.stringify({ error: cfg.error, path: cfg.rawPath || configPath }, null, 2));
      } else {
        console.log(`  ${badge('ERROR', 'error')} ${cfg.error}\n`);
      }
      return;
    }
    const val = getConfigValue(key);
    if (isJson) {
      console.log(JSON.stringify({ key, value: val }, null, 2));
      return;
    }
    console.log(typeof val === 'object' ? JSON.stringify(val, null, 2) : String(val));
    return;
  }

  if (action === 'set') {
    const key = cleanArgs[1];
    const val = cleanArgs.slice(2).join(' ');
    if (!key || val === undefined || val === '') {
      if (isJson) {
        console.log(JSON.stringify({ error: 'Usage: cybermes-mcp config set <key> <value>' }, null, 2));
      } else {
        console.log(`  ${badge('USAGE', 'warn')} ${ANSI.cyan}cybermes-mcp config set <key> <value>${ANSI.reset}\n`);
      }
      return;
    }
    try {
      setConfigValue(key, val);
      if (isJson) {
        console.log(JSON.stringify({ updated: true, key, value: getConfigValue(key) }, null, 2));
      } else {
        console.log(`  ${badge('UPDATED', 'success')} Configuration updated: ${ANSI.cyan}${key}${ANSI.reset} = ${ANSI.white}${val}${ANSI.reset}\n`);
      }
    } catch (err) {
      if (isJson) {
        console.log(JSON.stringify({ updated: false, error: err.message }, null, 2));
      } else {
        console.log(`  ${badge('ERROR', 'error')} ${err.message}\n`);
      }
    }
    return;
  }

  if (action === 'reset') {
    resetConfig();
    if (isJson) {
      console.log(JSON.stringify({ reset: true, config: loadConfig() }, null, 2));
    } else {
      console.log(`  ${badge('RESET', 'success')} Configuration restored to default values.\n`);
    }
    return;
  }

  if (isJson) {
    console.log(JSON.stringify({ error: `Unknown action: ${action}` }, null, 2));
  } else {
    console.log(`  ${badge('UNKNOWN ACTION', 'warn')} ${action}. Use ${ANSI.cyan}cybermes-mcp config list${ANSI.reset} or ${ANSI.cyan}cybermes-mcp help config${ANSI.reset}\n`);
  }
}

module.exports = {
  runConfig
};
