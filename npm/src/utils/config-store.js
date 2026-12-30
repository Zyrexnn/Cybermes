/**
 * npm/src/utils/config-store.js
 * Persistent settings manager for ~/.cybermes/config.json
 * 100% Zero external dependencies.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { DEFAULT_AUTO_APPROVE } = require('../adapters/clients');

function getConfigDir() {
  return path.join(os.homedir(), '.cybermes');
}

function getConfigPath() {
  return path.join(getConfigDir(), 'config.json');
}

function loadConfig() {
  const configPath = getConfigPath();
  if (!fs.existsSync(configPath)) {
    return {
      version: '1.0',
      workspace: '',
      binaryMode: 'auto', // 'auto', 'local', 'release'
      rateLimit: 10,
      autoApprove: [...DEFAULT_AUTO_APPROVE],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
  }
  try {
    const raw = fs.readFileSync(configPath, 'utf8').trim();
    return JSON.parse(raw);
  } catch (err) {
    return {
      error: `Failed to parse config: ${err.message}`,
      rawPath: configPath
    };
  }
}

function saveConfig(config) {
  const dir = getConfigDir();
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  config.updatedAt = new Date().toISOString();
  const targetPath = getConfigPath();
  let existingMode = null;
  if (fs.existsSync(targetPath)) {
    try { existingMode = fs.statSync(targetPath).mode & 0o777; } catch (_) {}
  }
  const tmpPath = path.join(dir, `.config.json.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`);
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(config, null, 2) + '\n', {
      encoding: 'utf8',
      mode: existingMode !== null ? existingMode : undefined,
    });
    if (existingMode !== null && process.platform !== 'win32') {
      fs.chmodSync(tmpPath, existingMode);
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch (_) {}
    throw err;
  }
  return true;
}

function setConfigValue(key, value) {
  const config = loadConfig();
  if (config.error) {
    throw new Error(config.error);
  }
  
  if (value === 'true') value = true;
  else if (value === 'false') value = false;
  else if (!isNaN(Number(value)) && value.trim() !== '') value = Number(value);

  config[key] = value;
  saveConfig(config);
  return config;
}

function getConfigValue(key) {
  const config = loadConfig();
  return config[key];
}

function resetConfig() {
  const configPath = getConfigPath();
  if (fs.existsSync(configPath)) {
    fs.unlinkSync(configPath);
  }
  return loadConfig();
}

module.exports = {
  getConfigDir,
  getConfigPath,
  loadConfig,
  saveConfig,
  setConfigValue,
  getConfigValue,
  resetConfig
};
