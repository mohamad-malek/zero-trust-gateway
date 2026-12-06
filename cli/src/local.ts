import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdtempSync, openSync,
  readSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { isIP } from 'node:net';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { parseDocument } from 'yaml';
import { CliError, EXIT, isRecord, isoTime } from './contract.js';

const TOKEN_LIMIT = 8192;
const ACCESS_TOKEN = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]{43}$/;

interface LocalConfig {
  origin: string;
  gatewayHost: string;
  gatewayPort: number;
  knownHostsFile: string;
  caFile: string;
  directory: string;
}

interface SavedToken {
  origin: string;
  accessToken: string;
  expiresAt: string;
}

function checkDirectory(path: string, privateDirectory: boolean): void {
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() ||
      (privateDirectory ? (stat.mode & 0o777) !== 0o700 : (stat.mode & 0o022) !== 0)) {
    throw new Error('Unsafe configuration directory');
  }
}

// Open first and check that same file descriptor. O_NONBLOCK avoids waiting on a FIFO.
function readFile(path: string, limit: number, privateFile = false): Buffer {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    const uid = process.getuid?.();
    const mode = stat.mode & 0o777;
    if (!stat.isFile() || stat.size === 0 || stat.size > limit ||
        (privateFile
          ? stat.uid !== uid || mode !== 0o600 || stat.nlink !== 1
          : (stat.uid !== uid && stat.uid !== 0) || (mode & 0o022) !== 0)) {
      throw new Error('Unsafe file');
    }
    const bytes = Buffer.alloc(limit + 1);
    let read = 0;
    while (read < bytes.length) {
      const length = readSync(fd, bytes, read, bytes.length - read, null);
      if (length === 0) break;
      read += length;
    }
    if (read === 0 || read > limit) throw new Error('Invalid file size');
    return bytes.subarray(0, read);
  } finally {
    closeSync(fd);
  }
}

function absoluteFile(value: unknown): value is string {
  return typeof value === 'string' && isAbsolute(value) && !/[\x00-\x1f\x7f]/.test(value);
}

function validHost(host: string): boolean {
  return isIP(host) !== 0 ||
    (host.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(host));
}

export function loadConfig(home = homedir()): LocalConfig {
  try {
    const parent = join(home, '.config');
    const directory = join(parent, 'gw');
    checkDirectory(home, false);
    checkDirectory(parent, false);
    checkDirectory(directory, true);
    const document = parseDocument(readFile(join(directory, 'config.yaml'), 16384).toString('utf8'));
    if (document.errors.length || document.warnings.length) throw new Error('Invalid YAML');
    const value: unknown = document.toJS({ maxAliasCount: 0 });
    if (!isRecord(value) ||
        Object.keys(value).some((key) => !['apiUrl', 'caFile', 'gatewayHost', 'gatewayPort', 'knownHostsFile'].includes(key))) {
      throw new Error('Invalid configuration');
    }
    const { apiUrl, caFile, gatewayHost, knownHostsFile } = value;
    const gatewayPort = Object.hasOwn(value, 'gatewayPort') ? value.gatewayPort : 22;
    if (typeof apiUrl !== 'string' || !/^https:\/\/[^/\s?#\\]+\/?$/.test(apiUrl) ||
        typeof gatewayHost !== 'string' || !validHost(gatewayHost) ||
        !absoluteFile(caFile) || !absoluteFile(knownHostsFile) ||
        typeof gatewayPort !== 'number' || !Number.isInteger(gatewayPort) || gatewayPort < 1 || gatewayPort > 65535) {
      throw new Error('Invalid configuration');
    }
    const api = new URL(apiUrl);
    if (api.protocol !== 'https:' || api.username || api.password || apiUrl.includes('@')) {
      throw new Error('Invalid origin');
    }
    return { origin: api.origin, caFile, gatewayHost, gatewayPort, knownHostsFile, directory };
  } catch {
    throw new CliError('Invalid or unsafe ~/.config/gw/config.yaml. See the CLI README.');
  }
}

export function readTrustFile(path: string): Buffer {
  try {
    return readFile(path, 256 * 1024);
  } catch {
    throw new CliError('Cannot read a trusted CA or Gateway known_hosts file.');
  }
}

// The API verifies the JWT signature and account state. Only check the expiry
// and access-token claims locally so a stale or wrong-purpose token stays local.
function validToken(value: unknown, origin: string): value is SavedToken {
  if (!isRecord(value) || value.origin !== origin || typeof value.accessToken !== 'string' ||
      value.accessToken.length > 4096) {
    return false;
  }
  const parts = ACCESS_TOKEN.exec(value.accessToken);
  if (!parts?.[1] || !parts[2]) return false;
  const expires = isoTime(value.expiresAt);
  if (!(expires > Date.now())) return false;
  try {
    const header: unknown = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const claims: unknown = JSON.parse(Buffer.from(parts[2], 'base64url').toString('utf8'));
    return isRecord(header) && header.alg === 'HS256' && header.typ === 'JWT' &&
      isRecord(claims) && claims.typ === 'access' && claims.iss === 'zero-trust-gateway' &&
      claims.aud === 'zero-trust-gateway-api' && typeof claims.exp === 'number' &&
      typeof claims.iat === 'number' && Number.isSafeInteger(claims.iat) &&
      Number.isSafeInteger(claims.exp) && claims.exp - claims.iat === 1800 &&
      claims.exp * 1000 === expires;
  } catch {
    return false;
  }
}

export function loadToken(config: LocalConfig): string {
  try {
    const token: unknown = JSON.parse(readFile(join(config.directory, 'token'), TOKEN_LIMIT, true).toString('utf8'));
    if (validToken(token, config.origin)) return token.accessToken;
  } catch {
    // Report the same message for a missing, invalid or unsafe token.
  }
  throw new CliError('No usable session for this API. Run gw login.', EXIT.denied);
}

export function saveLogin(config: LocalConfig, response: unknown): void {
  if (!isRecord(response) || response.tokenType !== 'Bearer' || response.expiresIn !== 1800) {
    throw new CliError('Invalid login response.');
  }
  const token = { origin: config.origin, accessToken: response.accessToken, expiresAt: response.expiresAt };
  if (!validToken(token, config.origin)) throw new CliError('Invalid login response.');

  let temporary: string | undefined;
  try {
    checkDirectory(config.directory, true);
    temporary = mkdtempSync(join(config.directory, '.token-'));
    const path = join(temporary, 'token');
    const fd = openSync(path, 'wx', 0o600);
    try {
      writeFileSync(fd, JSON.stringify(token) + '\n');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(path, join(config.directory, 'token'));
  } catch {
    throw new CliError('Could not save the session securely.');
  } finally {
    if (temporary) rmSync(temporary, { recursive: true, force: true });
  }
}
