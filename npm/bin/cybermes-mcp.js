#!/usr/bin/env node

/**
 * Cybermes MCP Server — Zero-Go Modular NPX Launcher & Universal CLI Suite
 * https://github.com/Zyrexnn/Cybermes
 */

const { resolveClientTarget } = require('../src/adapters/clients');
const { findLocalDevBinary } = require('../src/utils/binary');
const { runInstaller } = require('../src/commands/install');
const { runUninstaller } = require('../src/commands/uninstall');
const { runDoctor } = require('../src/commands/doctor');
const { runStatus } = require('../src/commands/status');
const { runTools } = require('../src/commands/tools');
const { runSkills } = require('../src/commands/skills');
const { runConfig } = require('../src/commands/config');
const { runHelp } = require('../src/commands/help');
const { runUpdate } = require('../src/commands/update');
const { runServe } = require('../src/commands/serve');

function parseTargetClients(args) {
  const targeted = new Set();
  const knownGeneralFlags = new Set([
    'install', 'uninstall', 'remove', 'status', 'doctor', 'help', '-help', '--help', '-h',
    'tools', 'skills', 'config', 'update', 'upgrade', '--dry-run', '--force', '--local', '--global', '-g', '--npx', '--all',
    '--json', '--compact', '--no-banner', '--yes', '-y'
  ]);

  for (const arg of args) {
    if (arg.startsWith('--clients=')) {
      const parts = arg.replace('--clients=', '').split(',');
      for (const p of parts) {
        const id = resolveClientTarget(p);
        if (id) targeted.add(id);
      }
      continue;
    }

    if (knownGeneralFlags.has(arg.toLowerCase())) continue;

    const matchedId = resolveClientTarget(arg);
    if (matchedId) {
      targeted.add(matchedId);
    }
  }

  return targeted.size > 0 ? Array.from(targeted) : null;
}

async function main() {
  const args = process.argv.slice(2);
  const globalUxFlagSet = new Set(['--json', '--compact', '--no-banner', '--yes', '-y']);
  const cmdIndex = args.findIndex((a) => !globalUxFlagSet.has(a.toLowerCase()));
  const firstArg = cmdIndex >= 0 ? args[cmdIndex].toLowerCase() : '';
  const subArgs = cmdIndex >= 0 ? args.slice(cmdIndex + 1) : [];
  const targetClients = parseTargetClients(args);
  const useGlobal = (args.includes('--global') || args.includes('-g')) ? true : (args.includes('--npx') ? false : undefined);
  const useNpx = args.includes('--npx');
  const dryRun = args.includes('--dry-run');
  const useLocal = args.includes('--local');
  const localBin = useLocal ? findLocalDevBinary() : null;
  const json = args.includes('--json');
  const compact = args.includes('--compact');
  const noBanner = args.includes('--no-banner') || json;
  const yes = args.includes('--yes') || args.includes('-y');
  const uxOpts = { json, compact, noBanner, yes };

  // 1. Help Commands: -help, --help, -h, help, help <cmd>
  if (firstArg === 'help' || firstArg === '-help' || firstArg === '--help' || firstArg === '-h') {
    runHelp(subArgs, uxOpts);
    return;
  }

  // 2. Install Command: install, -i, --install
  if (firstArg === 'install' || firstArg === '--install' || firstArg === '-i') {
    const force = args.includes('--force');
    const all = args.includes('--all');
    await runInstaller({
      dryRun,
      force,
      all,
      useLocal,
      useGlobal,
      useNpx,
      localBinPath: localBin,
      clients: targetClients ? targetClients.join(',') : null,
      ...uxOpts,
    });
    return;
  }

  // 3. Doctor Command: doctor
  if (firstArg === 'doctor') {
    await runDoctor(uxOpts);
    return;
  }

  // 4. Status Command: status
  if (firstArg === 'status') {
    await runStatus(uxOpts);
    return;
  }

  // 5. Tools Catalog: tools, --tools
  if (firstArg === 'tools' || firstArg === '--tools') {
    await runTools(uxOpts);
    return;
  }

  // 6. Skills SOP Search: skills
  if (firstArg === 'skills' || firstArg === '--skills') {
    await runSkills(subArgs, uxOpts);
    return;
  }

  // 7. Config Manager: config
  if (firstArg === 'config') {
    await runConfig(subArgs, uxOpts);
    return;
  }

  // 8. Update Command: update, upgrade
  if (firstArg === 'update' || firstArg === 'upgrade') {
    const force = args.includes('--force');
    await runUpdate({ dryRun, force, ...uxOpts });
    return;
  }

  // 9. Uninstall Command: uninstall, remove
  if (firstArg === 'uninstall' || firstArg === '--uninstall' || firstArg === 'remove') {
    const all = args.includes('--all');
    await runUninstaller({
      dryRun,
      all,
      clients: targetClients ? targetClients.join(',') : null,
      ...uxOpts,
    });
    return;
  }

  // 10. Quick target flag directly (e.g. npx cybermes-mcp --kilo)
  if (targetClients && (firstArg.startsWith('--') || firstArg.startsWith('-'))) {
    const force = args.includes('--force');
    await runInstaller({
      dryRun,
      force,
      useLocal,
      useGlobal,
      useNpx,
      localBinPath: localBin,
      clients: targetClients.join(','),
      ...uxOpts,
    });
    return;
  }

  // 11. Default: Execute native MCP Server over stdio (strictly zero stdout contamination)
  await runServe(args);
}

main();
