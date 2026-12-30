/**
 * npm/src/utils/banner.js
 * Clean, responsive ASCII banner engine for Cybermes MCP:
 *   - Pure 7-bit ASCII 34x20 shield logo (verbatim from v3_chafa_ascii.txt)
 *   - Crisp CYBERMES ASCII wordmark directly beneath the shield
 *   - Adapts cleanly to all terminal widths (wide / medium / narrow / non-TTY)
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

// Wide CYBERMES wordmark (68 cols) — used when terminal width >= 72
const WORDMARK_WIDE = [
  '██████╗██╗   ██╗██████╗ ███████╗██████╗ ███╗   ███╗███████╗███████╗',
  '██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗████╗ ████║██╔════╝██╔════╝',
  '██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝██╔████╔██║█████╗  ███████╗',
  '██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗██║╚██╔╝██║██╔══╝  ╚════██║',
  '╚██████╗   ██║   ██████╔╝███████╗██║  ██║██║ ╚═╝ ██║███████╗███████║',
  ' ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝╚══════╝',
];

// Compact CYBERMES wordmark (33 cols) — used when 38 <= terminal width < 72
const WORDMARK_SLIM = [
  '▄▀▀ █▄█ ██▄ ██▀ █▀▄ █▄ ▄█ ██▀ ▄▀▀',
  '▀▄▄  █  █▄█ █▄▄ █▀▄ █ ▀ █ █▄▄ ▄██',
];

const PALETTE = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  crimson: '\x1b[38;2;239;68;68m',
  silver: '\x1b[38;2;241;245;249m',
  steel: '\x1b[38;2;148;163;184m',
  cyan: '\x1b[38;2;56;189;248m',
};

function c(code, text, enabled) {
  if (!enabled || !code) return text;
  return `${code}${text}${PALETTE.reset}`;
}

function colorGradient(text, fromRgb, toRgb, enabled) {
  if (!enabled) return text;
  let out = '';
  const len = text.length;
  for (let i = 0; i < len; i++) {
    const ch = text[i];
    if (ch === ' ') {
      out += ch;
      continue;
    }
    const t = len > 1 ? i / (len - 1) : 0;
    const r = Math.round(fromRgb[0] + t * (toRgb[0] - fromRgb[0]));
    const g = Math.round(fromRgb[1] + t * (toRgb[1] - fromRgb[1]));
    const b = Math.round(fromRgb[2] + t * (toRgb[2] - fromRgb[2]));
    out += `\x1b[38;2;${r};${g};${b}m${ch}`;
  }
  return out + PALETTE.reset;
}

function padLeftForCenter(visibleLen, targetWidth) {
  return ' '.repeat(Math.max(0, Math.floor((targetWidth - visibleLen) / 2)));
}

function fitText(text, maxWidth) {
  if (!text || text.length <= maxWidth) return text;
  if (maxWidth <= 3) return text.slice(0, Math.max(0, maxWidth));
  return text.slice(0, maxWidth - 3) + '...';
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
 * @returns {'none' | 'compact' | 'medium' | 'full'}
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

  if (!isTTY || columns < 38) return 'compact';
  if (columns < 72) return 'medium';
  return 'full';
}

function renderShieldAndWordmark(wordmark, canvasWidth, color, version, subtitle) {
  const lines = [''];

  // Skip completely blank top line when rendering so vertical spacing stays crisp
  const shieldRows = SHIELD_ASCII.filter((row, idx) => idx > 0 || row.trim().length > 0);
  const shieldWidth = 34;
  const shieldPad = padLeftForCenter(shieldWidth, canvasWidth);

  for (const row of shieldRows) {
    lines.push(shieldPad + c(PALETTE.silver, row, color));
  }

  lines.push('');

  const wordmarkWidth = wordmark.reduce((max, r) => Math.max(max, r.length), 0);
  const wordmarkPad = padLeftForCenter(wordmarkWidth, canvasWidth);
  for (const row of wordmark) {
    lines.push(wordmarkPad + colorGradient(row, [239, 68, 68], [248, 250, 252], color));
  }

  lines.push('');

  const fullTagline = `Autonomous Offensive Security MCP Server v${version}`;
  const tagline = fullTagline.length <= canvasWidth
    ? fullTagline
    : fitText(`Offensive Security MCP Server v${version}`, canvasWidth);
  lines.push(padLeftForCenter(tagline.length, canvasWidth) + c(PALETTE.steel, tagline, color));

  if (subtitle) {
    const cleanSub = fitText(subtitle, canvasWidth);
    lines.push(padLeftForCenter(cleanSub.length, canvasWidth) + c(PALETTE.cyan, cleanSub, color));
  }

  lines.push('');
  return lines.join('\n');
}

/**
 * Renders the clean ASCII shield + CYBERMES wordmark banner.
 * Automatically picks wide (68-col) or slim (33-col) wordmark based on terminal width.
 */
function renderFullBanner(opts = {}) {
  const version = opts.version || DEFAULT_VERSION;
  const subtitle = opts.subtitle || '';
  const color = Boolean(opts.color);
  const rawCols = opts.columns !== undefined ? opts.columns : ((process.stdout && process.stdout.columns) || 80);
  const columns = Math.max(36, rawCols);

  if (columns < 72) {
    const canvasWidth = Math.min(columns, 68);
    return renderShieldAndWordmark(WORDMARK_SLIM, canvasWidth, color, version, subtitle);
  }

  const canvasWidth = Math.min(columns, 72);
  return renderShieldAndWordmark(WORDMARK_WIDE, canvasWidth, color, version, subtitle);
}

/**
 * Renders the clean medium banner (34-col shield + 33-col slim CYBERMES wordmark).
 */
function renderMediumBanner(opts = {}) {
  const version = opts.version || DEFAULT_VERSION;
  const subtitle = opts.subtitle || '';
  const color = Boolean(opts.color);
  const rawCols = opts.columns !== undefined ? opts.columns : ((process.stdout && process.stdout.columns) || 50);
  const canvasWidth = Math.max(34, Math.min(rawCols, 71));
  return renderShieldAndWordmark(WORDMARK_SLIM, canvasWidth, color, version, subtitle);
}

/**
 * Renders a concise 2-3 line header for very narrow terminals, pipes, and AI agents.
 */
function renderCompactBanner(opts = {}) {
  const version = opts.version || DEFAULT_VERSION;
  const subtitle = opts.subtitle || '';
  const color = Boolean(opts.color);
  const rawCols = opts.columns !== undefined ? opts.columns : ((process.stdout && process.stdout.columns) || 80);
  const maxWidth = Math.max(20, rawCols);

  const prefix = `CYBERMES MCP v${version}`;
  const fullLine = `${prefix} -- Autonomous Offensive Security MCP Server`;
  const midLine = `${prefix} -- Offensive Security MCP`;
  let titleLine;
  if (fullLine.length <= maxWidth) {
    titleLine = c(PALETTE.crimson + PALETTE.bold, prefix, color) + c(PALETTE.steel, fullLine.slice(prefix.length), color);
  } else if (midLine.length <= maxWidth) {
    titleLine = c(PALETTE.crimson + PALETTE.bold, prefix, color) + c(PALETTE.steel, midLine.slice(prefix.length), color);
  } else {
    titleLine = c(PALETTE.crimson + PALETTE.bold, fitText(prefix, maxWidth), color);
  }

  const lines = [titleLine];
  if (subtitle) {
    lines.push(c(PALETTE.cyan, fitText(subtitle, maxWidth), color));
  }

  return lines.join('\n');
}

module.exports = {
  SHIELD_ASCII,
  WORDMARK_WIDE,
  WORDMARK_SLIM,
  DEFAULT_TOOLS_COUNT,
  collectClientTelemetry,
  resolveBannerMode,
  renderFullBanner,
  renderMediumBanner,
  renderCompactBanner,
};
