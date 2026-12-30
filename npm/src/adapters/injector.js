/**
 * npm/src/adapters/injector.js
 * Universal client injector, uninstaller, and status evaluator.
 * Supports JSON, JSONC, YAML, and TOML configuration files.
 * 100% Zero external dependencies.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function createBackup(filePath) {
  if (fs.existsSync(filePath)) {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = `${filePath}.bak-${timestamp}`;
    fs.copyFileSync(filePath, backupPath);
    if (process.platform !== 'win32') {
      try {
        const mode = fs.statSync(filePath).mode & 0o777;
        fs.chmodSync(backupPath, mode);
      } catch (_) {}
    }
    return backupPath;
  }
  return null;
}

function atomicWriteFile(filePath, content) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  let existingMode = null;
  if (fs.existsSync(filePath)) {
    try {
      existingMode = fs.statSync(filePath).mode & 0o777;
    } catch (_) {}
  }
  const rand = crypto.randomBytes(6).toString('hex');
  const tempPath = path.join(dir, `.${path.basename(filePath)}.tmp.${process.pid}.${rand}`);
  try {
    fs.writeFileSync(tempPath, content, {
      encoding: 'utf8',
      mode: existingMode !== null ? existingMode : undefined,
    });
    if (existingMode !== null && process.platform !== 'win32') {
      fs.chmodSync(tempPath, existingMode);
    }
    fs.renameSync(tempPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
    } catch (_) {}
    throw err;
  }
}

function safeReadJson(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    const content = fs.readFileSync(filePath, 'utf8').trim();
    if (!content) return {};
    try {
      return JSON.parse(content);
    } catch (_) {
      const clean = content
        .replace(/("(?:\\.|[^"\\])*")|\/\/.*$|\/\*[\s\S]*?\*\//gm, (m, g1) => g1 || '')
        .replace(/,\s*([}\]])/g, '$1');
      return JSON.parse(clean);
    }
  } catch (err) {
    return { _parseError: err.message };
  }
}

function safeWriteJson(filePath, data, isDryRun) {
  if (isDryRun) return true;
  atomicWriteFile(filePath, JSON.stringify(data, null, 2) + '\n');
  return true;
}

function getIndentWidth(line) {
  const m = line.match(/^([ \t]*)/);
  return m ? m[1].length : 0;
}

function findYamlMcpServersSection(lines) {
  for (let i = 0; i < lines.length; i++) {
    if (/^mcp_servers:\s*(?:\{\s*\}|\[\s*\])?\s*(?:#.*)?$/.test(lines[i])) {
      let end = lines.length;
      for (let j = i + 1; j < lines.length; j++) {
        const line = lines[j];
        if (!line.trim() || /^\s*#/.test(line)) continue;
        if (getIndentWidth(line) === 0) {
          end = j;
          break;
        }
      }
      return { headerIdx: i, endIdx: end };
    }
  }
  return null;
}

function findYamlCybermesRange(lines) {
  const section = findYamlMcpServersSection(lines);
  if (!section) return null;

  for (let i = section.headerIdx + 1; i < section.endIdx; i++) {
    const m = lines[i].match(/^([ \t]+)cybermes:\s*(?:#.*)?$/);
    if (!m) continue;
    const keyIndent = m[1].length;
    let end = section.endIdx;
    for (let j = i + 1; j < section.endIdx; j++) {
      const line = lines[j];
      if (!line.trim() || /^\s*#/.test(line)) continue;
      if (getIndentWidth(line) <= keyIndent) {
        end = j;
        break;
      }
    }
    while (end > i + 1 && !lines[end - 1].trim()) {
      end--;
    }
    return { start: i, end, indent: m[1] };
  }
  return null;
}

function buildYamlCybermesLines(definition, indent = '  ') {
  const cmdStr = JSON.stringify(definition.command);
  const argsStr = JSON.stringify(definition.args);
  return [
    `${indent}cybermes:`,
    `${indent}  command: ${cmdStr}`,
    `${indent}  args: ${argsStr}`,
  ];
}

function findTomlCybermesRange(lines) {
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*\[mcp_servers\.cybermes\]\s*(?:#.*)?$/.test(lines[i])) {
      let end = lines.length;
      for (let j = i + 1; j < lines.length; j++) {
        if (/^\s*\[/.test(lines[j])) {
          end = j;
          break;
        }
      }
      while (end > i + 1 && !lines[end - 1].trim()) {
        end--;
      }
      return { start: i, end };
    }
  }
  return null;
}

function buildTomlCybermesLines(definition) {
  const cmdStr = JSON.stringify(definition.command);
  const argsArr = definition.args.map(a => JSON.stringify(a)).join(', ');
  return [
    '[mcp_servers.cybermes]',
    `command = ${cmdStr}`,
    `args = [${argsArr}]`,
  ];
}

function removeTomlCybermes(content) {
  const lines = content.split(/\r?\n/);
  const kept = [];
  let skipping = false;
  let removedAny = false;

  for (const line of lines) {
    if (/^\s*\[mcp_servers\.cybermes(?:\.[^\]]+)?\]\s*(?:#.*)?$/.test(line)) {
      skipping = true;
      removedAny = true;
      continue;
    }
    if (skipping && /^\s*\[/.test(line)) {
      skipping = false;
    }
    if (!skipping) {
      kept.push(line);
    }
  }

  if (!removedAny) {
    return { removed: false, content };
  }

  const collapsed = kept.join('\n').replace(/\n{3,}/g, '\n\n').trim();
  return { removed: true, content: collapsed ? `${collapsed}\n` : '' };
}

function injectClientConfig(client, filePath, isDryRun) {
  const result = { client: client.name, path: filePath, status: 'unknown', backup: null, details: '' };

  if (client.type === 'json-mcpServers' || client.type === 'json-cline') {
    let json = safeReadJson(filePath);
    if (json && json._parseError) {
      result.status = 'error';
      result.details = `Invalid JSON syntax: ${json._parseError}`;
      return result;
    }
    if (!json) json = {};

    json.mcpServers = json.mcpServers || {};
    const existing = json.mcpServers.cybermes;
    if (existing && JSON.stringify(existing) === JSON.stringify(client.definition)) {
      result.status = 'unchanged';
      result.details = 'Already up-to-date';
      return result;
    }

    json.mcpServers.cybermes = client.definition;

    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'injected';
      result.backup = bak || null;
      result.details = bak ? `Updated (backup: ${path.basename(bak)})` : 'Created new config';
    } else {
      result.status = 'dry-run';
      result.details = 'Would inject mcpServers.cybermes';
    }
    return result;
  }

  if (client.type === 'json-vscode-servers') {
    let json = safeReadJson(filePath);
    if (json && json._parseError) {
      result.status = 'error';
      result.details = `Invalid JSON syntax: ${json._parseError}`;
      return result;
    }
    if (!json) json = {};

    json.servers = json.servers || {};
    const existing = json.servers.cybermes;
    if (existing && JSON.stringify(existing) === JSON.stringify(client.definition)) {
      result.status = 'unchanged';
      result.details = 'Already up-to-date';
      return result;
    }

    json.servers.cybermes = client.definition;

    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'injected';
      result.backup = bak || null;
      result.details = bak ? `Updated (backup: ${path.basename(bak)})` : 'Created new config';
    } else {
      result.status = 'dry-run';
      result.details = 'Would inject servers.cybermes';
    }
    return result;
  }

  if (client.type === 'json-mcp_servers' || client.type === 'json-opencode') {
    let json = safeReadJson(filePath);
    if (json && json._parseError) {
      result.status = 'error';
      result.details = `Invalid JSON syntax: ${json._parseError}`;
      return result;
    }
    if (!json) json = {};

    const opencodeEntry = {
      type: 'local',
      command: [client.definition.command, ...client.definition.args],
      enabled: true,
    };

    if (json.mcp || (!json.mcp_servers && !json.mcpServers)) {
      json.mcp = json.mcp || {};
      const existing = json.mcp.cybermes;
      if (existing && JSON.stringify(existing) === JSON.stringify(opencodeEntry)) {
        result.status = 'unchanged';
        result.details = 'Already up-to-date';
        return result;
      }
      json.mcp.cybermes = opencodeEntry;
    } else {
      json.mcp_servers = json.mcp_servers || {};
      const existing = json.mcp_servers.cybermes;
      if (existing && JSON.stringify(existing) === JSON.stringify(client.definition)) {
        result.status = 'unchanged';
        result.details = 'Already up-to-date';
        return result;
      }
      json.mcp_servers.cybermes = client.definition;
    }

    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'injected';
      result.backup = bak || null;
      result.details = bak ? `Updated (backup: ${path.basename(bak)})` : 'Created new config';
    } else {
      result.status = 'dry-run';
      result.details = 'Would inject mcp.cybermes';
    }
    return result;
  }

  if (client.type === 'json-continue') {
    let json = safeReadJson(filePath);
    if (json && json._parseError) {
      result.status = 'error';
      result.details = `Invalid JSON syntax: ${json._parseError}`;
      return result;
    }
    if (!json) json = {};

    json.experimental = json.experimental || {};
    json.experimental.modelContextProtocolServers = json.experimental.modelContextProtocolServers || [];

    const idx = json.experimental.modelContextProtocolServers.findIndex(s => s.name === 'cybermes');
    if (idx >= 0 && JSON.stringify(json.experimental.modelContextProtocolServers[idx]) === JSON.stringify(client.definition)) {
      result.status = 'unchanged';
      result.details = 'Already up-to-date';
      return result;
    }

    if (idx >= 0) {
      json.experimental.modelContextProtocolServers[idx] = client.definition;
    } else {
      json.experimental.modelContextProtocolServers.push(client.definition);
    }

    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'injected';
      result.backup = bak || null;
      result.details = bak ? `Updated (backup: ${path.basename(bak)})` : 'Created new config';
    } else {
      result.status = 'dry-run';
      result.details = 'Would inject experimental.modelContextProtocolServers entry';
    }
    return result;
  }

  if (client.type === 'json-zed') {
    let json = safeReadJson(filePath);
    if (json && json._parseError) {
      result.status = 'error';
      result.details = `Invalid JSON syntax: ${json._parseError}`;
      return result;
    }
    if (!json) json = {};

    json.context_servers = json.context_servers || {};
    const existing = json.context_servers.cybermes;
    if (existing && JSON.stringify(existing) === JSON.stringify(client.definition)) {
      result.status = 'unchanged';
      result.details = 'Already up-to-date';
      return result;
    }

    json.context_servers.cybermes = client.definition;

    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'injected';
      result.backup = bak || null;
      result.details = bak ? `Updated (backup: ${path.basename(bak)})` : 'Created new config';
    } else {
      result.status = 'dry-run';
      result.details = 'Would inject context_servers.cybermes';
    }
    return result;
  }

  if (client.type === 'yaml-hermes') {
    let existingContent = '';
    if (fs.existsSync(filePath)) {
      existingContent = fs.readFileSync(filePath, 'utf8');
    }

    const lines = existingContent ? existingContent.split(/\r?\n/) : [];
    const existingRange = findYamlCybermesRange(lines);
    const section = findYamlMcpServersSection(lines);
    const targetLines = buildYamlCybermesLines(client.definition, existingRange ? existingRange.indent : '  ');

    let newContent = '';
    if (existingRange) {
      const currentBlock = lines.slice(existingRange.start, existingRange.end).map(l => l.trimEnd()).join('\n');
      const targetBlock = targetLines.join('\n');
      if (currentBlock === targetBlock) {
        result.status = 'unchanged';
        result.details = 'Already up-to-date in YAML';
        return result;
      }
      const updated = [
        ...lines.slice(0, existingRange.start),
        ...targetLines,
        ...lines.slice(existingRange.end),
      ];
      newContent = updated.join('\n').replace(/\n*$/, '\n');
    } else if (section) {
      const updated = [...lines];
      if (/^mcp_servers:\s*(?:\{\s*\}|\[\s*\])/.test(updated[section.headerIdx])) {
        updated[section.headerIdx] = 'mcp_servers:';
      }
      updated.splice(section.headerIdx + 1, 0, ...targetLines);
      newContent = updated.join('\n').replace(/\n*$/, '\n');
    } else {
      const prefix = existingContent ? (existingContent.endsWith('\n') ? '\n' : '\n\n') : '';
      newContent = existingContent + prefix + `mcp_servers:\n${targetLines.join('\n')}\n`;
    }

    if (!isDryRun) {
      const bak = createBackup(filePath);
      atomicWriteFile(filePath, newContent);
      result.status = 'injected';
      result.backup = bak || null;
      result.details = bak ? `Updated (backup: ${path.basename(bak)})` : 'Created config with mcp_servers.cybermes';
    } else {
      result.status = 'dry-run';
      result.details = 'Would inject cybermes into YAML';
    }
    return result;
  }

  if (client.type === 'toml-codex') {
    let existingContent = '';
    if (fs.existsSync(filePath)) {
      existingContent = fs.readFileSync(filePath, 'utf8');
    }

    const lines = existingContent ? existingContent.split(/\r?\n/) : [];
    const existingRange = findTomlCybermesRange(lines);
    const targetLines = buildTomlCybermesLines(client.definition);

    let newContent = '';
    if (existingRange) {
      const currentBlock = lines.slice(existingRange.start, existingRange.end).map(l => l.trimEnd()).join('\n');
      const targetBlock = targetLines.join('\n');
      if (currentBlock === targetBlock) {
        result.status = 'unchanged';
        result.details = 'Already up-to-date in TOML';
        return result;
      }
      const updated = [
        ...lines.slice(0, existingRange.start),
        ...targetLines,
        ...lines.slice(existingRange.end),
      ];
      newContent = updated.join('\n').replace(/\n*$/, '\n');
    } else {
      const prefix = existingContent ? (existingContent.endsWith('\n') ? '\n' : '\n\n') : '';
      newContent = existingContent + prefix + `${targetLines.join('\n')}\n`;
    }

    if (!isDryRun) {
      const bak = createBackup(filePath);
      atomicWriteFile(filePath, newContent);
      result.status = 'injected';
      result.backup = bak || null;
      result.details = bak ? `Updated (backup: ${path.basename(bak)})` : 'Created config with [mcp_servers.cybermes]';
    } else {
      result.status = 'dry-run';
      result.details = 'Would inject TOML block';
    }
    return result;
  }

  return result;
}

function removeClientConfig(client, filePath, isDryRun) {
  const result = { client: client.name, path: filePath, status: 'unknown', details: '' };
  if (!fs.existsSync(filePath)) {
    result.status = 'not_found';
    result.details = 'File does not exist';
    return result;
  }

  if (client.type === 'json-mcpServers' || client.type === 'json-cline') {
    const json = safeReadJson(filePath);
    if (!json || json._parseError || !json.mcpServers || !json.mcpServers.cybermes) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    delete json.mcpServers.cybermes;
    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'removed';
      result.details = bak ? `Cleaned (backup: ${path.basename(bak)})` : 'Removed';
    } else {
      result.status = 'dry-run';
      result.details = 'Would remove mcpServers.cybermes';
    }
    return result;
  }

  if (client.type === 'json-vscode-servers') {
    const json = safeReadJson(filePath);
    if (!json || json._parseError || !json.servers || !json.servers.cybermes) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    delete json.servers.cybermes;
    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'removed';
      result.details = bak ? `Cleaned (backup: ${path.basename(bak)})` : 'Removed';
    } else {
      result.status = 'dry-run';
      result.details = 'Would remove servers.cybermes';
    }
    return result;
  }

  if (client.type === 'json-mcp_servers' || client.type === 'json-opencode') {
    const json = safeReadJson(filePath);
    if (!json || json._parseError) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    let removedAny = false;
    if (json.mcp && json.mcp.cybermes) {
      delete json.mcp.cybermes;
      removedAny = true;
    }
    if (json.mcp_servers && json.mcp_servers.cybermes) {
      delete json.mcp_servers.cybermes;
      removedAny = true;
    }
    if (!removedAny) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'removed';
      result.details = bak ? `Cleaned (backup: ${path.basename(bak)})` : 'Removed';
    } else {
      result.status = 'dry-run';
      result.details = 'Would remove mcp/mcp_servers cybermes entry';
    }
    return result;
  }

  if (client.type === 'json-continue') {
    const json = safeReadJson(filePath);
    if (!json || json._parseError || !json.experimental || !Array.isArray(json.experimental.modelContextProtocolServers)) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    const initialLen = json.experimental.modelContextProtocolServers.length;
    json.experimental.modelContextProtocolServers = json.experimental.modelContextProtocolServers.filter(s => s.name !== 'cybermes');
    if (json.experimental.modelContextProtocolServers.length === initialLen) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'removed';
      result.details = bak ? `Cleaned (backup: ${path.basename(bak)})` : 'Removed';
    } else {
      result.status = 'dry-run';
      result.details = 'Would remove from experimental.modelContextProtocolServers';
    }
    return result;
  }

  if (client.type === 'json-zed') {
    const json = safeReadJson(filePath);
    if (!json || json._parseError || !json.context_servers || !json.context_servers.cybermes) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    delete json.context_servers.cybermes;
    if (!isDryRun) {
      const bak = createBackup(filePath);
      safeWriteJson(filePath, json, false);
      result.status = 'removed';
      result.details = bak ? `Cleaned (backup: ${path.basename(bak)})` : 'Removed';
    } else {
      result.status = 'dry-run';
      result.details = 'Would remove context_servers.cybermes';
    }
    return result;
  }

  if (client.type === 'yaml-hermes') {
    let content = '';
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch (_) {
      result.status = 'error';
      result.details = 'Unable to read YAML config file';
      return result;
    }
    const lines = content.split(/\r?\n/);
    const range = findYamlCybermesRange(lines);
    if (!range) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    const remaining = [...lines.slice(0, range.start), ...lines.slice(range.end)];
    const cleaned = remaining.join('\n').replace(/\n{3,}/g, '\n\n').trim();
    if (!isDryRun) {
      const bak = createBackup(filePath);
      atomicWriteFile(filePath, cleaned ? `${cleaned}\n` : '');
      result.status = 'removed';
      result.details = bak ? `Cleaned (backup: ${path.basename(bak)})` : 'Removed';
    } else {
      result.status = 'dry-run';
      result.details = 'Would remove cybermes block from YAML';
    }
    return result;
  }

  if (client.type === 'toml-codex') {
    let content = '';
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch (_) {
      result.status = 'error';
      result.details = 'Unable to read TOML config file';
      return result;
    }
    const { removed, content: cleaned } = removeTomlCybermes(content);
    if (!removed) {
      result.status = 'unchanged';
      result.details = 'Cybermes not present';
      return result;
    }
    if (!isDryRun) {
      const bak = createBackup(filePath);
      atomicWriteFile(filePath, cleaned);
      result.status = 'removed';
      result.details = bak ? `Cleaned (backup: ${path.basename(bak)})` : 'Removed';
    } else {
      result.status = 'dry-run';
      result.details = 'Would remove [mcp_servers.cybermes] section';
    }
    return result;
  }

  result.status = 'skipped';
  result.details = 'Unsupported config format';
  return result;
}

function checkClientStatus(client, filePath) {
  if (!fs.existsSync(filePath)) {
    return { client: client.name, path: filePath, installed: false, configured: false, details: 'Not detected' };
  }

  if (client.type === 'json-mcpServers' || client.type === 'json-cline') {
    const json = safeReadJson(filePath);
    if (json && json._parseError) {
      return { client: client.name, path: filePath, installed: true, configured: false, error: json._parseError, details: 'Corrupted JSON' };
    }
    const hasCybermes = Boolean(json && json.mcpServers && json.mcpServers.cybermes);
    return { client: client.name, path: filePath, installed: true, configured: hasCybermes, details: hasCybermes ? 'Configured' : 'Client detected (Cybermes missing)' };
  }

  if (client.type === 'json-vscode-servers') {
    const json = safeReadJson(filePath);
    if (json && json._parseError) {
      return { client: client.name, path: filePath, installed: true, configured: false, error: json._parseError, details: 'Corrupted JSON' };
    }
    const hasCybermes = Boolean(json && json.servers && json.servers.cybermes);
    return { client: client.name, path: filePath, installed: true, configured: hasCybermes, details: hasCybermes ? 'Configured' : 'Client detected (Cybermes missing)' };
  }

  if (client.type === 'json-mcp_servers' || client.type === 'json-opencode') {
    const json = safeReadJson(filePath);
    if (json && json._parseError) {
      return { client: client.name, path: filePath, installed: true, configured: false, error: json._parseError, details: 'Corrupted JSON' };
    }
    const hasCybermes = Boolean(
      json && ((json.mcp && json.mcp.cybermes) || (json.mcp_servers && json.mcp_servers.cybermes))
    );
    return { client: client.name, path: filePath, installed: true, configured: hasCybermes, details: hasCybermes ? 'Configured' : 'Client detected (Cybermes missing)' };
  }

  if (client.type === 'json-continue') {
    const json = safeReadJson(filePath);
    if (json && json._parseError) {
      return { client: client.name, path: filePath, installed: true, configured: false, error: json._parseError, details: 'Corrupted JSON' };
    }
    const list = (json && json.experimental && json.experimental.modelContextProtocolServers) || [];
    const hasCybermes = list.some(s => s.name === 'cybermes');
    return { client: client.name, path: filePath, installed: true, configured: hasCybermes, details: hasCybermes ? 'Configured' : 'Client detected (Cybermes missing)' };
  }

  if (client.type === 'json-zed') {
    const json = safeReadJson(filePath);
    if (json && json._parseError) {
      return { client: client.name, path: filePath, installed: true, configured: false, error: json._parseError, details: 'Corrupted JSON' };
    }
    const hasCybermes = Boolean(json && json.context_servers && json.context_servers.cybermes);
    return { client: client.name, path: filePath, installed: true, configured: hasCybermes, details: hasCybermes ? 'Configured' : 'Client detected (Cybermes missing)' };
  }

  if (client.type === 'yaml-hermes') {
    try {
      const content = fs.readFileSync(filePath, 'utf8');
      const hasCybermes = Boolean(findYamlCybermesRange(content.split(/\r?\n/)));
      return { client: client.name, path: filePath, installed: true, configured: hasCybermes, details: hasCybermes ? 'Configured' : 'Client detected (Cybermes missing)' };
    } catch (_) {
      return { client: client.name, path: filePath, installed: true, configured: false, details: 'Read error' };
    }
  }

  if (client.type === 'toml-codex') {
    try {
      const content = fs.readFileSync(filePath, 'utf8');
      const hasCybermes = Boolean(findTomlCybermesRange(content.split(/\r?\n/)));
      return { client: client.name, path: filePath, installed: true, configured: hasCybermes, details: hasCybermes ? 'Configured' : 'Client detected (Cybermes missing)' };
    } catch (_) {
      return { client: client.name, path: filePath, installed: true, configured: false, details: 'Read error' };
    }
  }

  return { client: client.name, path: filePath, installed: true, configured: false, details: 'Unknown format' };
}

module.exports = {
  createBackup,
  atomicWriteFile,
  safeReadJson,
  safeWriteJson,
  injectClientConfig,
  removeClientConfig,
  checkClientStatus
};
