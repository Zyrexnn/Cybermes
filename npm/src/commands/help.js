/**
 * npm/src/commands/help.js
 * Comprehensive CLI documentation, 3-step setup guide, AI-agent quickstart,
 * contextual command help, and machine-readable --json CLI schema.
 * Supports: -help, --help, -h, help, help <command>, help --json
 * 100% Zero external dependencies.
 */

const { ANSI, printBanner, printHeader } = require('../utils/ui');
const { VERSION } = require('../utils/binary');

function getHelpSchema() {
  return {
    name: 'cybermes-mcp',
    version: VERSION,
    transport: 'stdio JSON-RPC 2.0',
    commands: [
      { name: '(default)', description: 'Start the native Cybermes MCP Server over stdio (JSON-RPC 2.0)' },
      { name: 'install', description: 'Auto-inject MCP configuration (3-step wizard or non-interactive flags)' },
      { name: 'doctor', description: 'Deep healthcheck, binary verification & live JSON-RPC handshake test' },
      { name: 'status', description: 'Display configuration & connection matrix across all 15 supported AI clients' },
      { name: 'tools', description: 'Display complete catalog of 43 active MCP tools, safety tiers & resources' },
      { name: 'skills [query]', description: 'Search & inspect 200+ offline offensive security playbooks & SOPs' },
      { name: 'config [action]', description: 'Manage global settings in ~/.cybermes/config.json (list/get/set/reset)' },
      { name: 'update', aliases: ['upgrade'], description: 'Upgrade global npm package, binary engine & prune cache' },
      { name: 'uninstall', aliases: ['remove'], description: 'Cleanly remove Cybermes MCP configuration from AI IDEs' },
      { name: 'help [cmd]', aliases: ['-h', '--help', '-help'], description: 'Display CLI documentation or contextual help' },
    ],
    clientFlags: [
      { flags: ['--gemini', '--antigravity'], client: 'Google Antigravity / Gemini IDE' },
      { flags: ['--gemini-cli'], client: 'Google Gemini CLI (~/.gemini/settings.json)' },
      { flags: ['--vscode', '--copilot'], client: 'VS Code Native MCP / GitHub Copilot' },
      { flags: ['--cursor'], client: 'Cursor IDE' },
      { flags: ['--claude', '--desktop'], client: 'Claude Desktop' },
      { flags: ['--kilo', '--kilo-code'], client: 'Kilo Code IDE & VS Code Extension' },
      { flags: ['--opencode'], client: 'OpenCode Interpreter' },
      { flags: ['--windsurf'], client: 'Windsurf IDE (Codeium)' },
      { flags: ['--cline'], client: 'Cline (VS Code Extension)' },
      { flags: ['--roo', '--roo-code'], client: 'Roo Code (VS Code Extension)' },
      { flags: ['--claude-code'], client: 'Claude Code CLI' },
      { flags: ['--continue'], client: 'Continue.dev' },
      { flags: ['--zed'], client: 'Zed Editor' },
      { flags: ['--hermes'], client: 'Hermes Agent' },
      { flags: ['--codex'], client: 'Codex CLI' },
      { flags: ['--all'], client: 'Target all detected clients' },
    ],
    options: [
      { flags: ['--global', '-g'], description: "Wire clients to spawn global 'cybermes-mcp' command" },
      { flags: ['--npx'], description: "Wire clients to spawn on-demand 'npx -y cybermes-mcp@latest'" },
      { flags: ['--local'], description: 'Wire client directly to local repo binary (bin/cybermes-mcp or tools/bin/cybermes-mcp)' },
      { flags: ['--dry-run'], description: 'Preview configuration changes without writing files to disk' },
      { flags: ['--force'], description: 'Create configuration files even if client is not detected' },
      { flags: ['--yes', '-y'], description: 'Skip interactive prompts and accept detected defaults' },
      { flags: ['--json'], description: 'Emit pure machine-readable JSON to stdout (suppresses banner & ANSI)' },
      { flags: ['--compact'], description: 'Use compact 3-line tactical header instead of full ASCII shield banner' },
      { flags: ['--no-banner'], description: 'Suppress banner header completely' },
    ],
    agentQuickstart: [
      { step: 1, label: 'Discover installed clients', command: 'npx -y cybermes-mcp status --json' },
      { step: 2, label: 'Preview injection safely', command: 'npx -y cybermes-mcp install --all --npx --dry-run --json' },
      { step: 3, label: 'Apply configuration', command: 'npx -y cybermes-mcp install --all --npx --yes --json' },
      { step: 4, label: 'Verify binary & MCP handshake', command: 'npx -y cybermes-mcp doctor --json' },
    ],
  };
}

function printGeneralHelp(options = {}) {
  printBanner('Autonomous Offensive Security & Diagnostic Model Context Protocol', options);

  console.log(`  ${ANSI.bold}USAGE:${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp${ANSI.reset} [command] [options/flags]
    ${ANSI.cyan}cybermes-mcp${ANSI.reset} [command] [options/flags]

  ${ANSI.bold}3-STEP SETUP WORKFLOW:${ANSI.reset}
    ${ANSI.crimson}[1/3]${ANSI.reset} Inspect detected IDEs : ${ANSI.cyan}npx -y cybermes-mcp status${ANSI.reset}
    ${ANSI.crimson}[2/3]${ANSI.reset} Wire MCP clients      : ${ANSI.cyan}npx -y cybermes-mcp install${ANSI.reset}
    ${ANSI.crimson}[3/3]${ANSI.reset} Verify MCP handshake  : ${ANSI.cyan}npx -y cybermes-mcp doctor${ANSI.reset}

  ${ANSI.bold}AI AGENT / NON-INTERACTIVE SETUP:${ANSI.reset}
    ${ANSI.dim}# Zero prompts, zero ANSI noise, pure JSON output for autonomous setup:${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp status --json${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp install --all --npx --dry-run --json${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp install --all --npx --yes --json${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp doctor --json${ANSI.reset}

  ${ANSI.bold}CORE COMMANDS:${ANSI.reset}
    ${ANSI.green}(no command)${ANSI.reset}         Start the native Cybermes MCP Server over stdio (JSON-RPC 2.0)
    ${ANSI.green}install${ANSI.reset}              Auto-inject MCP configuration (Interactive 3-Step Wizard or flags)
    ${ANSI.green}doctor${ANSI.reset}               Deep healthcheck, binary verification & JSON-RPC handshake test
    ${ANSI.green}status${ANSI.reset}               Display configuration & connection matrix for all 15 AI clients
    ${ANSI.green}tools${ANSI.reset}                Display complete catalog of 43 MCP tools, safety tiers & SOPs
    ${ANSI.green}skills [query]${ANSI.reset}       Search & inspect 200+ offline security playbooks & SOPs
    ${ANSI.green}config [action]${ANSI.reset}      Manage global settings in ~/.cybermes/config.json (get/set/list)
    ${ANSI.green}update, upgrade${ANSI.reset}      Upgrade global npm package, binary engine & prune cache
    ${ANSI.green}uninstall${ANSI.reset}            Cleanly remove Cybermes MCP configuration from AI IDEs
    ${ANSI.green}help, -help, --help${ANSI.reset}  Display this documentation or contextual help for a command

  ${ANSI.bold}TARGET CLIENT FLAGS (Install / Configure specific IDEs only):${ANSI.reset}
    ${ANSI.cyan}--gemini, --antigravity${ANSI.reset}   Google Antigravity / Gemini IDE
    ${ANSI.cyan}--gemini-cli${ANSI.reset}              Google Gemini CLI (~/.gemini/settings.json)
    ${ANSI.cyan}--vscode, --copilot${ANSI.reset}       VS Code Native MCP / GitHub Copilot
    ${ANSI.cyan}--cursor${ANSI.reset}                  Cursor IDE
    ${ANSI.cyan}--claude, --desktop${ANSI.reset}       Claude Desktop
    ${ANSI.cyan}--kilo, --kilo-code${ANSI.reset}       Kilo Code IDE & VS Code Extension
    ${ANSI.cyan}--opencode${ANSI.reset}                OpenCode Interpreter
    ${ANSI.cyan}--windsurf${ANSI.reset}                Windsurf IDE (Codeium)
    ${ANSI.cyan}--cline${ANSI.reset}                   Cline (VS Code Extension)
    ${ANSI.cyan}--roo, --roo-code${ANSI.reset}         Roo Code (VS Code Extension)
    ${ANSI.cyan}--claude-code${ANSI.reset}             Claude Code CLI
    ${ANSI.cyan}--continue${ANSI.reset}                Continue.dev
    ${ANSI.cyan}--zed${ANSI.reset}                     Zed Editor
    ${ANSI.cyan}--hermes${ANSI.reset}                  Hermes Agent
    ${ANSI.cyan}--codex${ANSI.reset}                   Codex CLI
    ${ANSI.cyan}--all${ANSI.reset}                     Target all detected clients

  ${ANSI.bold}EXECUTION & UX OPTIONS:${ANSI.reset}
    ${ANSI.yellow}--global, -g${ANSI.reset}            Wire clients to spawn global 'cybermes-mcp' command
    ${ANSI.yellow}--npx${ANSI.reset}                   Wire clients to spawn on-demand 'npx -y cybermes-mcp@latest'
    ${ANSI.yellow}--local${ANSI.reset}                 Wire client directly to local binary (bin/cybermes-mcp)
    ${ANSI.yellow}--dry-run${ANSI.reset}               Preview configuration changes without writing files to disk
    ${ANSI.yellow}--force${ANSI.reset}                 Force configuration file creation even if client is not detected
    ${ANSI.yellow}--yes, -y${ANSI.reset}               Skip interactive prompts (auto-accept detected defaults)
    ${ANSI.yellow}--json${ANSI.reset}                  Emit machine-readable JSON output (implies --no-banner)
    ${ANSI.yellow}--compact${ANSI.reset}               Force compact 3-line tactical header instead of full ASCII shield
    ${ANSI.yellow}--no-banner${ANSI.reset}             Suppress banner output completely (env: CYBERMES_NO_BANNER=1)

  ${ANSI.bold}POPULAR EXAMPLES:${ANSI.reset}
    # 1. Start interactive 3-step setup wizard:
    ${ANSI.cyan}npx -y cybermes-mcp install${ANSI.reset}

    # 2. 1-Click install into Gemini and Cursor with global command:
    ${ANSI.cyan}cybermes-mcp install --gemini --cursor --global${ANSI.reset}

    # 3. Perform deep diagnostic & live MCP handshake test:
    ${ANSI.cyan}npx -y cybermes-mcp doctor${ANSI.reset}

    # 4. View active 43-tool matrix, safety tiers & permissions:
    ${ANSI.cyan}npx -y cybermes-mcp tools${ANSI.reset}

    # 5. Search offensive security skills:
    ${ANSI.cyan}npx -y cybermes-mcp skills jwt${ANSI.reset}

    # 6. Get help for a specific command (or full CLI schema as JSON):
    ${ANSI.cyan}npx -y cybermes-mcp help install${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp help --json${ANSI.reset}
`);
}

function printInstallHelp(options = {}) {
  printHeader('CYBERMES MCP -- INSTALL COMMAND HELP', 'Guided 3-step interactive and automated AI Client configuration', options);
  console.log(`  ${ANSI.bold}USAGE:${ANSI.reset}
    ${ANSI.cyan}cybermes-mcp install${ANSI.reset} [client-flags] [options]

  ${ANSI.bold}BEHAVIOR:${ANSI.reset}
    • Without flags in a TTY: Launches the ${ANSI.green}3-Step Interactive Checklist Wizard${ANSI.reset}.
    • With flags (e.g. ${ANSI.cyan}--kilo --global${ANSI.reset}): Injects directly into specified clients.
    • With ${ANSI.cyan}--yes --json${ANSI.reset}: Non-interactive agent mode returning structured JSON results.
    • Automatic backups (${ANSI.yellow}.bak-TIMESTAMP${ANSI.reset}) are created before modifying existing files.

  ${ANSI.bold}EXAMPLES:${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp install${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp install --kilo --gemini${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp install --all --global --yes --json${ANSI.reset}
    ${ANSI.cyan}npx -y cybermes-mcp install --claude --dry-run --json${ANSI.reset}
`);
}

function printDoctorHelp(options = {}) {
  printHeader('CYBERMES MCP -- DOCTOR COMMAND HELP', 'Diagnostic & JSON-RPC MCP handshake verification', options);
  console.log(`  ${ANSI.bold}USAGE:${ANSI.reset}
    ${ANSI.cyan}cybermes-mcp doctor${ANSI.reset} [--json] [--compact] [--no-banner]

  ${ANSI.bold}CHECKS PERFORMED:${ANSI.reset}
    1. Host OS platform and CPU architecture compatibility.
    2. Node.js runtime version compatibility (>=18.0.0).
    3. Native Go binary resolution, execution test, and version extraction.
    4. Live dry-run MCP handshake (JSON-RPC 2.0 initialize & tools/list).
    5. Client configuration syntax audits (JSON/JSONC/YAML/TOML) with fix hints.
`);
}

function printConfigHelp(options = {}) {
  printHeader('CYBERMES MCP -- CONFIG COMMAND HELP', 'Manage global preferences (~/.cybermes/config.json)', options);
  console.log(`  ${ANSI.bold}USAGE:${ANSI.reset}
    ${ANSI.cyan}cybermes-mcp config list [--json]${ANSI.reset}    View all persistent configuration values
    ${ANSI.cyan}cybermes-mcp config get <key> [--json]${ANSI.reset} Get a specific setting value
    ${ANSI.cyan}cybermes-mcp config set <key> <val>${ANSI.reset}  Set a persistent setting value
    ${ANSI.cyan}cybermes-mcp config reset${ANSI.reset}            Reset configuration to factory defaults

  ${ANSI.bold}CONFIGURABLE KEYS:${ANSI.reset}
    • ${ANSI.bold}workspace${ANSI.reset}   : Default directory for target recon & findings (e.g. C:\\Recon)
    • ${ANSI.bold}binaryMode${ANSI.reset}  : 'auto', 'local', or 'release'
    • ${ANSI.bold}rateLimit${ANSI.reset}   : Default requests/sec safety ceiling (default: 10)
`);
}

function printUpdateHelp(options = {}) {
  printHeader('CYBERMES MCP -- UPDATE COMMAND HELP', 'Upgrade package, native binary engine & prune cache', options);
  console.log(`  ${ANSI.bold}USAGE:${ANSI.reset}
    ${ANSI.cyan}cybermes-mcp update${ANSI.reset} [options]
    ${ANSI.cyan}cybermes-mcp upgrade${ANSI.reset} [options]

  ${ANSI.bold}OPTIONS:${ANSI.reset}
    ${ANSI.yellow}--force${ANSI.reset}      Force re-download of binaries even if already up to date
    ${ANSI.yellow}--dry-run${ANSI.reset}    Check for updates without modifying files or installing packages

  ${ANSI.bold}WHAT IT DOES:${ANSI.reset}
    1. Checks official NPM registry for the newest release of cybermes-mcp.
    2. Runs 'npm install -g cybermes-mcp@latest' if installed globally.
    3. Pre-caches and validates native Go binary engine for target platform.
    4. Automatically purges older binary versions from ~/.cybermes/bin/.
`);
}

function runHelp(args = [], options = {}) {
  if (options && options.json) {
    console.log(JSON.stringify(getHelpSchema(), null, 2));
    return;
  }

  const cleanArgs = (args || []).filter((a) => !a.startsWith('-'));
  const sub = (cleanArgs[0] || '').toLowerCase();
  if (sub === 'install') {
    printInstallHelp(options);
  } else if (sub === 'doctor' || sub === 'status') {
    printDoctorHelp(options);
  } else if (sub === 'config') {
    printConfigHelp(options);
  } else if (sub === 'update' || sub === 'upgrade') {
    printUpdateHelp(options);
  } else {
    printGeneralHelp(options);
  }
}

module.exports = {
  runHelp,
  getHelpSchema,
};
