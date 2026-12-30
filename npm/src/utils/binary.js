/**
 * npm/src/utils/binary.js
 * Platform detection, local compilation lookup, and GitHub release binary management.
 * 100% Zero external dependencies.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');
const { spawnSync } = require('child_process');
const { ANSI } = require('./ui');

const VERSION = require('../../package.json').version || '3.6.0';
const REPO = 'Zyrexnn/Cybermes';
const ALLOWED_DOWNLOAD_HOSTS = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

function isAllowedDownloadUrl(urlStr) {
  if (typeof urlStr !== 'string' || !urlStr.trim()) return false;
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'https:') return false;
    return ALLOWED_DOWNLOAD_HOSTS.has(parsed.hostname.toLowerCase());
  } catch (_) {
    return false;
  }
}

function parseChecksums(checksumText) {
  const map = new Map();
  if (typeof checksumText !== 'string') return map;
  const lines = checksumText.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (!match) continue;
    const hex = match[1].toLowerCase();
    const rawName = match[2].trim().replace(/\\/g, '/');
    const baseName = path.posix.basename(rawName);
    if (baseName) {
      map.set(baseName, hex);
    }
  }
  return map;
}

function verifyFileSha256(filePath, expectedHex) {
  return new Promise((resolve, reject) => {
    if (typeof expectedHex !== 'string' || !/^[a-fA-F0-9]{64}$/.test(expectedHex.trim())) {
      return resolve(false);
    }
    const normalizedExpected = expectedHex.trim().toLowerCase();
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => {
      const actualHex = hash.digest('hex').toLowerCase();
      try {
        const ok = crypto.timingSafeEqual(
          Buffer.from(actualHex, 'hex'),
          Buffer.from(normalizedExpected, 'hex')
        );
        resolve(ok);
      } catch (_) {
        resolve(false);
      }
    });
  });
}

function getPlatformInfo() {
  const platform = os.platform();
  const arch = os.arch();

  let osName = '';
  let archName = '';
  let ext = '';

  if (platform === 'win32') {
    osName = 'windows';
    ext = '.exe';
  } else if (platform === 'linux') {
    osName = 'linux';
  } else if (platform === 'darwin') {
    osName = 'darwin';
  } else {
    throw new Error(`Unsupported OS platform: ${platform}`);
  }

  if (arch === 'x64') {
    archName = 'amd64';
  } else if (arch === 'arm64') {
    archName = platform === 'win32' ? 'amd64' : 'arm64';
  } else {
    throw new Error(`Unsupported CPU architecture: ${arch}`);
  }

  const binaryFilename = `cybermes-mcp-v${VERSION}-${osName}-${archName}${ext}`;
  return { osName, archName, ext, binaryFilename, platform, arch };
}

function findLocalDevBinary(options = {}) {
  const isWin = os.platform() === 'win32';
  const binName = `cybermes-mcp${isWin ? '.exe' : ''}`;

  const roots = Array.isArray(options.searchRoots) && options.searchRoots.length > 0
    ? options.searchRoots
    : [path.resolve(__dirname, '..', '..', '..'), process.cwd()];

  const candidates = [];
  for (const root of roots) {
    candidates.push(
      path.resolve(root, 'tools', 'bin', binName),
      path.resolve(root, 'bin', binName),
      path.resolve(root, binName)
    );
  }

  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return candidate;
      }
    } catch (_) {}
  }
  return null;
}

function fetchText(url, options = {}) {
  const httpsGet = options.httpsGet || https.get;
  const timeoutMs = options.timeoutMs || 15000;
  const maxRedirects = options.maxRedirects || 5;

  return new Promise((resolve, reject) => {
    function get(currentUrl, redirectCount = 0) {
      if (redirectCount > maxRedirects) {
        return reject(new Error('Too many HTTP redirects while fetching checksums'));
      }
      if (!isAllowedDownloadUrl(currentUrl)) {
        return reject(new Error(`Blocked download from untrusted or non-HTTPS URL: ${currentUrl}`));
      }

      const req = httpsGet(currentUrl, { headers: { 'User-Agent': `cybermes-mcp/${VERSION}` } }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, currentUrl).toString();
          } catch (_) {
            return reject(new Error(`Invalid redirect location: ${res.headers.location}`));
          }
          return get(nextUrl, redirectCount + 1);
        }

        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`Failed to fetch checksums: HTTP ${res.statusCode} ${res.statusMessage || ''}`.trim()));
        }

        const chunks = [];
        res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        res.on('error', reject);
      });

      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error(`Timeout (${timeoutMs}ms) while fetching ${currentUrl}`));
      });
      req.on('error', reject);
    }

    get(url);
  });
}

async function downloadBinary(url, destPath, options = {}) {
  const httpsGet = options.httpsGet || https.get;
  const timeoutMs = options.timeoutMs || 60000;
  const maxRedirects = options.maxRedirects || 5;

  if (!isAllowedDownloadUrl(url)) {
    throw new Error(`Blocked download from untrusted or non-HTTPS URL: ${url}`);
  }

  let expectedHash = null;
  if (options.checksumUrl) {
    if (!options.filename) {
      throw new Error('Checksum verification requires target filename');
    }
    const checksumText = await fetchText(options.checksumUrl, {
      httpsGet,
      timeoutMs: Math.min(timeoutMs, 15000),
      maxRedirects,
    });
    const checksums = parseChecksums(checksumText);
    expectedHash = checksums.get(options.filename);
    if (!expectedHash) {
      throw new Error(`SHA-256 checksum entry missing for ${options.filename} in checksums.txt`);
    }
  }

  return new Promise((resolve, reject) => {
    process.stderr.write(`[cybermes-mcp] Downloading native binary from GitHub Releases...\n`);
    process.stderr.write(`[cybermes-mcp] URL: ${url}\n`);

    function get(currentUrl, redirectCount = 0) {
      if (redirectCount > maxRedirects) {
        return reject(new Error('Too many HTTP redirects'));
      }
      if (!isAllowedDownloadUrl(currentUrl)) {
        return reject(new Error(`Blocked redirect to untrusted or non-HTTPS URL: ${currentUrl}`));
      }

      const req = httpsGet(currentUrl, { headers: { 'User-Agent': `cybermes-mcp/${VERSION}` } }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, currentUrl).toString();
          } catch (_) {
            return reject(new Error(`Invalid redirect location: ${res.headers.location}`));
          }
          return get(nextUrl, redirectCount + 1);
        }

        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`Failed to download binary: HTTP ${res.statusCode} ${res.statusMessage || ''}`.trim()));
        }

        const rand = crypto.randomBytes(4).toString('hex');
        const tempPath = `${destPath}.tmp.${process.pid}.${rand}`;
        const fileStream = fs.createWriteStream(tempPath);
        let settled = false;

        const failAndCleanup = (err) => {
          if (settled) return;
          settled = true;
          try { fileStream.destroy(); } catch (_) {}
          try { if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath); } catch (_) {}
          reject(err);
        };

        res.on('error', failAndCleanup);
        fileStream.on('error', failAndCleanup);
        res.pipe(fileStream);

        fileStream.on('finish', () => {
          fileStream.close(async (closeErr) => {
            if (closeErr) return failAndCleanup(closeErr);
            try {
              if (expectedHash) {
                const valid = await verifyFileSha256(tempPath, expectedHash);
                if (!valid) {
                  return failAndCleanup(new Error(`SHA-256 checksum mismatch for ${options.filename || path.basename(destPath)}`));
                }
              }
              if (os.platform() !== 'win32') {
                fs.chmodSync(tempPath, 0o755);
              }
              fs.renameSync(tempPath, destPath);
              if (!settled) {
                settled = true;
                process.stderr.write(`[cybermes-mcp] Download verified & saved to ${destPath}\n`);
                resolve(destPath);
              }
            } catch (err) {
              failAndCleanup(err);
            }
          });
        });
      });

      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error(`Timeout (${timeoutMs}ms) while downloading ${currentUrl}`));
      });
      req.on('error', reject);
    }

    get(url);
  });
}

async function getOrDownloadBinary(preferMode = 'auto') {
  if (preferMode !== 'release') {
    const localDevBin = findLocalDevBinary();
    if (localDevBin) {
      return localDevBin;
    }
  }

  const { binaryFilename } = getPlatformInfo();
  const cacheDir = path.join(os.homedir(), '.cybermes', 'bin');
  const cachedBinPath = path.join(cacheDir, binaryFilename);

  if (fs.existsSync(cachedBinPath)) {
    try {
      if (fs.statSync(cachedBinPath).isFile()) {
        if (os.platform() !== 'win32') {
          fs.chmodSync(cachedBinPath, 0o755);
        }
        return cachedBinPath;
      }
    } catch (_) {}
  }

  if (!fs.existsSync(cacheDir)) {
    fs.mkdirSync(cacheDir, { recursive: true });
  }

  const downloadUrl = `https://github.com/${REPO}/releases/download/v${VERSION}/${binaryFilename}`;
  const checksumUrl = `https://github.com/${REPO}/releases/download/v${VERSION}/checksums.txt`;
  return await downloadBinary(downloadUrl, cachedBinPath, {
    checksumUrl,
    filename: binaryFilename,
  });
}

function testBinaryExecution(binaryPath) {
  if (!binaryPath || !fs.existsSync(binaryPath)) {
    return { ok: false, error: 'Binary path does not exist' };
  }
  try {
    const res = spawnSync(binaryPath, ['-h'], { encoding: 'utf8', timeout: 3000 });
    return { ok: true, output: res.stdout || res.stderr || 'Ready' };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

function pruneOldBinaries(keepVersion) {
  const cacheDir = path.join(os.homedir(), '.cybermes', 'bin');
  if (!fs.existsSync(cacheDir)) return 0;

  let pruned = 0;
  try {
    const files = fs.readdirSync(cacheDir);
    const keepPattern = `-v${keepVersion}-`;
    for (const f of files) {
      if (f.startsWith('cybermes-mcp-') && !f.includes(keepPattern)) {
        try {
          fs.unlinkSync(path.join(cacheDir, f));
          pruned++;
        } catch (_) {}
      }
    }
  } catch (_) {}
  return pruned;
}

module.exports = {
  VERSION,
  REPO,
  ALLOWED_DOWNLOAD_HOSTS,
  isAllowedDownloadUrl,
  parseChecksums,
  verifyFileSha256,
  downloadBinary,
  getPlatformInfo,
  findLocalDevBinary,
  getOrDownloadBinary,
  testBinaryExecution,
  pruneOldBinaries
};
