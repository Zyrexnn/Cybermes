/**
 * npm/src/utils/banner.js
 * Pure 7-bit ASCII 3-KINGDOMS offensive banner engine, compact tactical header,
 * and live client telemetry collector.
 * 100% Zero external dependencies.
 */

const fs = require('fs');
const os = require('os');
const { getClientDefinitions } = require('../adapters/clients');
const { checkClientStatus } = require('../adapters/injector');

let DEFAULT_VERSION = '3.6.0';
try {
  DEFAULT_VERSION = require('../../package.json').version || '3.6.0';
} catch (_) {}

const DEFAULT_TOOLS_COUNT = 43;

// Verbatim 34x20 pure 7-bit ASCII shield generated from assets/bannerterbaru.jpeg
// via: chafa --format=symbols --symbols=ascii --colors=none --size=34x20
const SHIELD_ASCII = [
  '                                  ',
  '          _yyg@@  @@gy_           ',
  '      _yg@@@@@@@ y@@@@@@@gy_      ',
  '  yg@@@@@@@@@@~_a@@@@@@@@@@@@@gy  ',
  '  @@@@@@F~`vF y@@@@@~  `~5R@@@@@  ',
  ' 4@@@$      y@@@@@~_y_      $@@@L ',
  ' 4@@@$_   y@@@@@~_g@@@@y_   $@@@L ',
  ' "4@@@@g_~R@@@F   ~4@@@@@@g_$@@@F ',
  '  _`5@@@@g_~F        ~5@@@@@@@@@  ',
  '  @$_`5@@@@g_       _$g_~~@@@@@@  ',
  '  $@@$,`4@@@@g_    y@@@@F  `~R@$  ',
  '  4@@@$  `5@@@@$  y@@@@~   $gy_~  ',
  '   @@@@$   `FF~_yg@@@@~   g@@@F   ',
  '    4@@@$_ _yg@@@@@@@^  _@@@@F    ',
  '     4@@@@$@@@@@@F~    y@@@@F     ',
  '      ~@@@@@@P~`    ya@@@@@~      ',
  '        ~RF~_ygg_ya@@@@@@~        ',
  '           ?@@@@@@@@@@F`          ',
  '             `~R@@@F`             ',
  '                ``                ',
];

const PALETTE = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  crimson: '\x1b[38;2;239;68;68m',
  brightRed: '\x1b[38;2;248;113;113m',
  silver: '\x1b[38;2;241;245;249m',
  steel: '\x1b[38;2;148;163;184m',
  slate: '\x1b[38;2;100;116;139m',
  cyan: '\x1b[38;2;56;189;248m',
  green: '\x1b[38;2;34;197;94m',
  yellow: '\x1b[38;2;234;179;8m',
};

function c(code, text, enabled) {
  if (!enabled || !code) return text;
  return `${code}${text}${PALETTE.reset}`;
}

function centerLine(plainText, width = 74) {
  const pad = Math.max(0, Math.floor((width - plainText.length) / 2));
  return ' '.repeat(pad) + plainText;
}

/**
 * Safely collects live client configuration counts without throwing on corrupt files.
 */
function collectClientTelemetry(opts = {}) {
  const clients = opts.clients || getClientDefinitions();
  const existsFn = opts.existsFn || ((p) => fs.existsSync(p));
  const checkStatusFn = opts.checkStatusFn || checkClientStatus;

  let configured = 0;
  let detected = 0;
  let corrupted = 0;
  const configuredNames = [];

  for (const client of clients) {
    try {
      const existingPath = Array.isArray(client.paths)
        ? client.paths.find((p) => {
            try {
              return existsFn(p);
            } catch (_) {
              return false;
            }
          })
        : null;

      if (!existingPath) continue;
      detected++;

      const st = checkStatusFn(client, existingPath);
      if (st && st.error) {
        corrupted++;
      } else if (st && st.configured) {
        configured++;
        configuredNames.push(client.name);
      }
    } catch (_) {
      corrupted++;
    }
  }

  return {
    configured,
    detected,
    supported: clients.length,
    configuredNames,
    corrupted,
  };
}

/**
 * Resolves banner display mode based on flags, TTY state, width, and env vars.
 * @returns {'none' | 'compact' | 'full'}
 */
function resolveBannerMode(opts = {}) {
  const env = opts.env !== undefined ? opts.env : process.env;
  if (opts.json || opts.noBanner) return 'none';
  if (env && (env.CYBERMES_NO_BANNER === '1' || env.CYBERMES_NO_BANNER === 'true')) {
    return 'none';
  }
  if (opts.compact) return 'compact';
  if (opts.forceBanner || (env && (env.FORCE_BANNER === '1' || env.FORCE_BANNER === 'true'))) {
    return 'full';
  }
  if (env && (env.CI === '1' || env.CI === 'true')) {
    return 'compact';
  }

  const isTTY = opts.isTTY !== undefined ? opts.isTTY : Boolean(process.stdout && process.stdout.isTTY);
  const columns = opts.columns !== undefined ? opts.columns : ((process.stdout && process.stdout.columns) || 80);

  if (!isTTY || columns < 76) return 'compact';
  return 'full';
}

function formatClientMatrixLine(configuredNames, maxPlainWidth = 72) {
  if (!Array.isArray(configuredNames) || configuredNames.length === 0) {
    return {
      plain: "0 wired -- run 'cybermes-mcp install'",
      items: [],
      extra: 0,
    };
  }

  const shown = [];
  let plain = '';

  for (let i = 0; i < configuredNames.length; i++) {
    const entry = `${configuredNames[i]} [OK]`;
    const remainingAfter = configuredNames.length - (i + 1);
    const suffixReserve = remainingAfter > 0 ? ` (+${remainingAfter} more)`.length : 0;
    const candidate = shown.length === 0 ? entry : `${plain}, ${entry}`;

    if (shown.length > 0 && candidate.length + suffixReserve > maxPlainWidth) {
      break;
    }
    shown.push(configuredNames[i]);
    plain = candidate;
  }

  const extra = configuredNames.length - shown.length;
  if (extra > 0) {
    plain = `${plain} (+${extra} more)`;
  }

  return { plain, items: shown, extra };
}

/**
 * Renders the full 3-KINGDOMS offensive security ASCII banner (<= 76 visible cols).
 */
function renderFullBanner(opts = {}) {
  const version = opts.version || DEFAULT_VERSION;
  const subtitle = opts.subtitle || '';
  const platform = opts.platform || os.platform();
  const arch = opts.arch || os.arch();
  const toolsCount = opts.toolsCount || DEFAULT_TOOLS_COUNT;
  const telemetry = opts.telemetry || collectClientTelemetry();
  const color = Boolean(opts.color);

  const lines = [];
  const canvasWidth = 74;

  const leftWing = {
    3: '   [recon]          ',
    4: '      \\___\\         ',
    9: '     *              ',
    12: '  [validation]      ',
    13: '      \\___          ',
  };

  const rightWing = {
    3: '          [skills]  ',
    4: '         ___/       ',
    5: '        /           ',
    9: '              *     ',
    12: '      [reporting]   ',
    13: '          ___/      ',
  };

  const blankWing = ' '.repeat(20);

  lines.push('');
  lines.push(c(PALETTE.steel, '  <Cybermes MCP Server. Autonomous Offensive Security MCP Server.>', color));
  lines.push(
    '  ' +
      c(PALETTE.silver + PALETTE.bold, '[CYBERMES]', color) +
      c(PALETTE.slate, '     .       *    ', color) +
      c(PALETTE.silver, '[knowledge]', color) +
      c(PALETTE.slate, '    *       .     ', color) +
      c(PALETTE.silver + PALETTE.bold, `[v${version}]`, color)
  );
  lines.push(c(PALETTE.slate, '     :                           |           .                :', color));

  for (let i = 0; i < SHIELD_ASCII.length; i++) {
    const lRaw = leftWing[i] || blankWing;
    const rRaw = rightWing[i] || blankWing;
    const shieldRow = SHIELD_ASCII[i];

    const lStyled = i === 3 || i === 12 ? c(PALETTE.silver, lRaw, color) : c(PALETTE.slate, lRaw, color);
    const rStyled = i === 3 || i === 12 ? c(PALETTE.silver, rRaw, color) : c(PALETTE.slate, rRaw, color);
    const sStyled = c(PALETTE.silver, shieldRow, color);

    lines.push(lStyled + sStyled + rStyled);
  }

  lines.push(c(PALETTE.slate, '     .              .           _|||||_          .              .', color));
  lines.push(c(PALETTE.slate, '             ___________________/|||||\\___________________', color));
  lines.push(c(PALETTE.steel, '  -------<smart_pipe>-<secret_scan>-<search_knowledge>-<reports>-------', color));
  lines.push('');

  lines.push(c(PALETTE.crimson + PALETTE.bold, centerLine('--=< NATIVE GO CORE >=--', canvasWidth), color));
  lines.push(c(PALETTE.silver, centerLine('recon, knowledge, validation, reporting, skills', canvasWidth), color));
  lines.push('');

  lines.push(c(PALETTE.crimson + PALETTE.bold, centerLine('--=( CLIENT MATRIX )=--', canvasWidth), color));
  const matrix = formatClientMatrixLine(telemetry.configuredNames, 70);
  const matrixPad = ' '.repeat(Math.max(0, Math.floor((canvasWidth - matrix.plain.length) / 2)));
  if (matrix.items.length > 0) {
    const styledItems = matrix.items
      .map((name) => `${c(PALETTE.silver, name, color)} ${c(PALETTE.green, '[OK]', color)}`)
      .join(c(PALETTE.slate, ', ', color));
    const extraStr = matrix.extra > 0 ? c(PALETTE.steel, ` (+${matrix.extra} more)`, color) : '';
    lines.push(matrixPad + styledItems + extraStr);
  } else {
    lines.push(matrixPad + c(PALETTE.yellow, matrix.plain, color));
  }

  lines.push('');

  const engineLine = `  Engine: cybermes-mcp v${version} (${platform} ${arch}) | stdio JSON-RPC | Tools: ${toolsCount}`;
  let clientsLine = `  Clients: ${telemetry.configured} configured / ${telemetry.detected} detected / ${telemetry.supported} supported`;
  if (telemetry.corrupted > 0) {
    clientsLine += ` | ${telemetry.corrupted} corrupt`;
  }

  lines.push(c(PALETTE.steel, engineLine, color));
  lines.push(c(PALETTE.steel, clientsLine, color));
  if (subtitle) {
    const clippedSub = subtitle.length > 66 ? subtitle.slice(0, 63) + '...' : subtitle;
    lines.push(c(PALETTE.cyan, `  Mode: ${clippedSub}`, color));
  }
  lines.push(c(PALETTE.crimson, '  Authorized offensive security engagements only.', color));
  lines.push('');

  return lines.join('\n');
}

/**
 * Renders a concise 3-4 line tactical header for narrow terminals, pipes, and AI agents.
 */
function renderCompactBanner(opts = {}) {
  const version = opts.version || DEFAULT_VERSION;
  const subtitle = opts.subtitle || '';
  const platform = opts.platform || os.platform();
  const arch = opts.arch || os.arch();
  const toolsCount = opts.toolsCount || DEFAULT_TOOLS_COUNT;
  const telemetry = opts.telemetry || collectClientTelemetry();
  const color = Boolean(opts.color);

  const lines = [
    c(PALETTE.crimson + PALETTE.bold, `CYBERMES MCP v${version}`, color) +
      c(PALETTE.steel, ' -- ', color) +
      c(PALETTE.silver, 'Autonomous Offensive Security MCP Server', color),
    c(
      PALETTE.steel,
      `Engine: ${platform} ${arch} | stdio JSON-RPC | Tools: ${toolsCount} | Clients: ${telemetry.configured}/${telemetry.detected}/${telemetry.supported}`,
      color
    ),
  ];

  if (subtitle) {
    lines.push(c(PALETTE.cyan, `> ${subtitle}`, color));
  }

  return lines.join('\n');
}

module.exports = {
  SHIELD_ASCII,
  DEFAULT_TOOLS_COUNT,
  collectClientTelemetry,
  resolveBannerMode,
  renderFullBanner,
  renderCompactBanner,
};
