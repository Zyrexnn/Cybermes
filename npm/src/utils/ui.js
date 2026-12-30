/**
 * npm/src/utils/ui.js
 * Offensive Cybersecurity Truecolor Engine, Color/TTY Gating, Banner Dispatcher, and UI Tokens.
 * 100% Zero external dependencies.
 */

const {
  resolveBannerMode,
  renderFullBanner,
  renderMediumBanner,
  renderCompactBanner,
} = require('./banner');

const RAW_ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  italic: '\x1b[3m',
  underline: '\x1b[4m',
  crimson: '\x1b[38;2;239;68;68m',
  brightRed: '\x1b[38;2;248;113;113m',
  steel: '\x1b[38;2;148;163;184m',
  silver: '\x1b[38;2;241;245;249m',
  cyan: '\x1b[38;2;56;189;248m',
  teal: '\x1b[38;2;20;184;166m',
  green: '\x1b[38;2;34;197;94m',
  yellow: '\x1b[38;2;234;179;8m',
  red: '\x1b[38;2;239;68;68m',
  purple: '\x1b[38;2;168;85;247m',
  gray: '\x1b[38;2;148;163;184m',
  darkGray: '\x1b[38;2;71;85;105m',
  white: '\x1b[38;2;248;250;252m',
};

function supportsColor(stream = process.stdout, env = process.env) {
  if (env && Object.prototype.hasOwnProperty.call(env, 'NO_COLOR') && env.NO_COLOR !== '') {
    return false;
  }
  if (env && env.TERM === 'dumb') {
    return false;
  }
  if (env && Object.prototype.hasOwnProperty.call(env, 'FORCE_COLOR')) {
    return env.FORCE_COLOR !== '0' && env.FORCE_COLOR !== 'false';
  }
  return Boolean(stream && stream.isTTY);
}

// Dynamic proxy so legacy template literals using `${ANSI.cyan}...${ANSI.reset}`
// automatically respect NO_COLOR / non-TTY / FORCE_COLOR at runtime.
const ANSI = new Proxy(RAW_ANSI, {
  get(target, prop) {
    if (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(target, prop)) {
      return supportsColor() ? target[prop] : '';
    }
    return target[prop];
  },
});

function paint(ansiCode, text, enabled = supportsColor()) {
  if (!enabled || !ansiCode) return String(text);
  const code = RAW_ANSI[ansiCode] || ansiCode;
  return `${code}${text}${RAW_ANSI.reset}`;
}

function gradient(text, fromRgb = [239, 68, 68], toRgb = [56, 189, 248]) {
  if (!supportsColor()) return String(text);
  let result = '';
  const len = text.length;
  for (let i = 0; i < len; i++) {
    const factor = len > 1 ? i / (len - 1) : 0;
    const r = Math.round(fromRgb[0] + factor * (toRgb[0] - fromRgb[0]));
    const g = Math.round(fromRgb[1] + factor * (toRgb[1] - fromRgb[1]));
    const b = Math.round(fromRgb[2] + factor * (toRgb[2] - fromRgb[2]));
    result += `\x1b[38;2;${r};${g};${b}m${text[i]}`;
  }
  return result + RAW_ANSI.reset;
}

let PKG_VERSION = '3.6.0';
try {
  PKG_VERSION = require('../../package.json').version || '3.6.0';
} catch (_) {}

function printBanner(subtitle = '', opts = {}) {
  const mode = resolveBannerMode(opts);
  if (mode === 'none') return;

  const color = supportsColor();
  const columns = opts.columns !== undefined ? opts.columns : ((process.stdout && process.stdout.columns) || 80);
  const renderOpts = {
    version: PKG_VERSION,
    subtitle,
    columns,
    color,
  };

  if (mode === 'full') {
    console.log(renderFullBanner(renderOpts));
  } else if (mode === 'medium') {
    console.log(renderMediumBanner(renderOpts));
  } else {
    console.log(renderCompactBanner(renderOpts));
    console.log('');
  }
}

function printHeader(title, subtitle = '', opts = {}) {
  const envNoBanner = process.env && (process.env.CYBERMES_NO_BANNER === '1' || process.env.CYBERMES_NO_BANNER === 'true');
  if (envNoBanner || (opts && (opts.json || opts.noBanner))) return;
  const width = 74;
  const color = supportsColor();
  const border = (s) => paint('crimson', s, color);

  console.log('\n' + border('╭' + '─'.repeat(width - 2) + '╮'));
  console.log(border('│  ') + paint(RAW_ANSI.bold + RAW_ANSI.white, title.padEnd(width - 5), color) + border('│'));
  if (subtitle) {
    const sub = subtitle.length <= width - 5 ? subtitle : subtitle.substring(0, width - 8) + '...';
    console.log(border('│  ') + paint('gray', sub.padEnd(width - 5), color) + border('│'));
  }
  console.log(border('╰' + '─'.repeat(width - 2) + '╯') + '\n');
}

function printStepHeader(step, total, title, detail = '') {
  const color = supportsColor();
  const tag = paint(RAW_ANSI.bold + RAW_ANSI.crimson, `[${step}/${total}]`, color);
  const heading = paint(RAW_ANSI.bold + RAW_ANSI.white, title, color);
  const extra = detail ? ' ' + paint('gray', detail, color) : '';
  console.log(`  ${tag} ${heading}${extra}`);
}

function badge(text, type = 'info') {
  const padded = text.padEnd(12);
  const color = supportsColor();
  switch (type) {
    case 'success':
    case 'injected':
    case 'pass':
    case 'configured':
      return paint('green', '[ ' + padded + ' ]', color);
    case 'warn':
    case 'ready':
    case 'unwired':
      return paint('yellow', '[ ' + padded + ' ]', color);
    case 'error':
    case 'fail':
      return paint('crimson', '[ ' + padded + ' ]', color);
    case 'dry-run':
    case 'info':
      return paint('cyan', '[ ' + padded + ' ]', color);
    case 'dim':
    case 'not_detected':
    default:
      return paint('darkGray', '[ ' + padded + ' ]', color);
  }
}

function printDivider(len = 74) {
  console.log('  ' + paint('darkGray', '─'.repeat(len - 4)));
}

function stripAnsi(str) {
  return typeof str === 'string' ? str.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '') : '';
}

function padVisible(content, targetWidth) {
  const visibleLen = stripAnsi(content).length;
  const padding = Math.max(0, targetWidth - visibleLen);
  return content + ' '.repeat(padding);
}

module.exports = {
  ANSI,
  RAW_ANSI,
  supportsColor,
  paint,
  gradient,
  printBanner,
  printHeader,
  printStepHeader,
  badge,
  printDivider,
  stripAnsi,
  padVisible,
};
