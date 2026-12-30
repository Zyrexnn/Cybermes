/**
 * npm/src/utils/prompt.js
 * Zero-dependency interactive checkbox, radio selection, and confirmation menus using native Node.js readline.
 * Includes dynamic frame tracking, universal line-erasing, smart path truncation, and terminal cursor lifecycle management.
 */

const readline = require('readline');
const { ANSI, RAW_ANSI, paint, supportsColor } = require('./ui');

function getTerminalWidth() {
  return (process.stdout && process.stdout.columns) ? process.stdout.columns : 80;
}

function truncatePath(pathStr, maxLen = 45) {
  if (!pathStr || typeof pathStr !== 'string' || pathStr.length <= maxLen) return pathStr;
  const startLen = Math.max(8, Math.floor((maxLen - 3) * 0.35));
  const endLen = Math.max(12, (maxLen - 3) - startLen);
  return pathStr.substring(0, startLen) + '...' + pathStr.substring(pathStr.length - endLen);
}

function hideCursor() {
  if (process.stdout.isTTY) {
    process.stdout.write('\x1b[?25l');
  }
}

function showCursor() {
  if (process.stdout.isTTY) {
    process.stdout.write('\x1b[?25h');
  }
}

/**
 * Single-select radio prompt.
 * @param {string} title
 * @param {Array<{id: string, name: string, desc?: string}>} options
 * @param {number} defaultIndex
 * @returns {Promise<string>} Selected option ID
 */
function promptRadio(title, options, defaultIndex = 0) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      return resolve(options[defaultIndex] ? options[defaultIndex].id : options[0].id);
    }

    let cursor = Math.max(0, Math.min(defaultIndex, options.length - 1));
    let lastRenderedLineCount = 0;

    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: true
    });

    readline.emitKeypressEvents(process.stdin, rl);
    if (process.stdin.isTTY) {
      process.stdin.setRawMode(true);
    }
    hideCursor();

    const cleanTitle = title.replace(/[:\s]+$/, '');

    function render() {
      if (lastRenderedLineCount > 0) {
        readline.cursorTo(process.stdout, 0);
        readline.moveCursor(process.stdout, 0, -lastRenderedLineCount);
      }

      const color = supportsColor();
      let linesRendered = 0;
      function writeLine(str = '') {
        process.stdout.write(`\x1b[2K\r${str}\n`);
        linesRendered++;
      }

      writeLine(`  ${paint(RAW_ANSI.bold + RAW_ANSI.crimson, '>', color)} ${paint(RAW_ANSI.bold + RAW_ANSI.white, cleanTitle + ':', color)}`);
      writeLine(`    ${paint('dim', 'Use [↑/↓] to navigate, [Enter] to select, [Ctrl+C] to abort', color)}`);

      options.forEach((opt, idx) => {
        const isCurrent = idx === cursor;
        const pointer = isCurrent ? paint('crimson', '❯', color) : ' ';
        const radio = isCurrent ? paint('green', '(•)', color) : paint('darkGray', '( )', color);
        const nameStr = isCurrent
          ? paint(RAW_ANSI.bold + RAW_ANSI.white, opt.name, color)
          : paint('gray', opt.name, color);
        const descStr = opt.desc ? ' ' + paint('dim', opt.desc, color) : '';

        writeLine(`  ${pointer} ${radio} ${nameStr}${descStr}`);
      });

      lastRenderedLineCount = linesRendered;
    }

    render();

    function cleanup() {
      showCursor();
      process.stdin.removeListener('keypress', onKeyPress);
      if (process.stdin.isTTY) {
        process.stdin.setRawMode(false);
      }
      rl.close();
    }

    function onKeyPress(str, key) {
      if (!key) return;

      if (key.ctrl && key.name === 'c') {
        cleanup();
        console.log(`\n  ${ANSI.yellow}[ABORTED] Operation cancelled by user.${ANSI.reset}\n`);
        process.exit(0);
      }

      if (key.name === 'up') {
        cursor = (cursor - 1 + options.length) % options.length;
        render();
      } else if (key.name === 'down') {
        cursor = (cursor + 1) % options.length;
        render();
      } else if (key.name === 'return' || key.name === 'enter') {
        cleanup();
        console.log('');
        resolve(options[cursor].id);
      }
    }

    process.stdin.on('keypress', onKeyPress);
  });
}

/**
 * Multi-select checkbox prompt.
 * @param {string} title
 * @param {Array<{id: string, name: string, checked: boolean, installed?: boolean, configured?: boolean, path?: string}>} items
 * @param {string} subtitle
 * @returns {Promise<Array<string>>} Selected item IDs
 */
function promptCheckbox(title, items, subtitle = '') {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      return resolve(items.filter(i => i.checked).map(i => i.id));
    }

    const state = items.map(item => ({ ...item }));
    let cursor = 0;
    let lastRenderedLineCount = 0;

    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: true
    });

    readline.emitKeypressEvents(process.stdin, rl);
    if (process.stdin.isTTY) {
      process.stdin.setRawMode(true);
    }
    hideCursor();

    const cleanTitle = title.replace(/[:\s]+$/, '');

    function render() {
      if (lastRenderedLineCount > 0) {
        readline.cursorTo(process.stdout, 0);
        readline.moveCursor(process.stdout, 0, -lastRenderedLineCount);
      }

      const color = supportsColor();
      let linesRendered = 0;
      function writeLine(str = '') {
        process.stdout.write(`\x1b[2K\r${str}\n`);
        linesRendered++;
      }

      const termWidth = getTerminalWidth();
      const maxPathLen = Math.max(20, termWidth - 52);

      writeLine(`  ${paint(RAW_ANSI.bold + RAW_ANSI.crimson, '>', color)} ${paint(RAW_ANSI.bold + RAW_ANSI.white, cleanTitle + ':', color)}`);
      if (subtitle) {
        writeLine(`    ${paint('cyan', subtitle, color)}`);
      }
      writeLine(`    ${paint('dim', 'Use [↑/↓] move, [Space] toggle, [a] toggle all, [Enter] confirm', color)}`);

      state.forEach((item, idx) => {
        const isCurrent = idx === cursor;
        const pointer = isCurrent ? paint('crimson', '❯', color) : ' ';
        const box = item.checked ? paint('green', '[x]', color) : paint('darkGray', '[ ]', color);
        const nameStr = isCurrent
          ? paint(RAW_ANSI.bold + RAW_ANSI.white, item.name.padEnd(28), color)
          : paint('gray', item.name.padEnd(28), color);

        let pathBadge = '';
        if (item.configured) {
          const displayPath = truncatePath(item.path, maxPathLen);
          pathBadge = `${paint('green', '[CONFIGURED]', color)} ${paint('dim', displayPath, color)}`;
        } else if (item.installed) {
          const displayPath = truncatePath(item.path, maxPathLen);
          pathBadge = `${paint('cyan', '[DETECTED]  ', color)} ${paint('dim', displayPath, color)}`;
        } else {
          pathBadge = paint('darkGray', '[NOT FOUND] ', color);
        }

        writeLine(`  ${pointer} ${box} ${nameStr} ${pathBadge}`);
      });

      lastRenderedLineCount = linesRendered;
    }

    render();

    function cleanup() {
      showCursor();
      process.stdin.removeListener('keypress', onKeyPress);
      if (process.stdin.isTTY) {
        process.stdin.setRawMode(false);
      }
      rl.close();
    }

    function onKeyPress(str, key) {
      if (!key) return;

      if (key.ctrl && key.name === 'c') {
        cleanup();
        console.log(`\n  ${ANSI.yellow}[ABORTED] Operation cancelled by user.${ANSI.reset}\n`);
        process.exit(0);
      }

      if (key.name === 'up') {
        cursor = (cursor - 1 + state.length) % state.length;
        render();
      } else if (key.name === 'down') {
        cursor = (cursor + 1) % state.length;
        render();
      } else if (key.name === 'space') {
        state[cursor].checked = !state[cursor].checked;
        render();
      } else if (key.name === 'a') {
        const allChecked = state.every(i => i.checked);
        state.forEach(i => i.checked = !allChecked);
        render();
      } else if (key.name === 'return' || key.name === 'enter') {
        cleanup();
        console.log('');
        const selectedIds = state.filter(i => i.checked).map(i => i.id);
        resolve(selectedIds);
      }
    }

    process.stdin.on('keypress', onKeyPress);
  });
}

function promptConfirm(question, defaultYes = true) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) return resolve(defaultYes);

    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout
    });

    const hint = defaultYes ? '[Y/n]' : '[y/N]';
    rl.question(`  ${ANSI.yellow}? ${question} ${ANSI.dim}${hint}${ANSI.reset}: `, (answer) => {
      rl.close();
      const clean = answer.trim().toLowerCase();
      if (!clean) return resolve(defaultYes);
      resolve(clean === 'y' || clean === 'yes');
    });
  });
}

process.on('exit', () => {
  showCursor();
});

module.exports = {
  truncatePath,
  promptRadio,
  promptCheckbox,
  promptConfirm
};
