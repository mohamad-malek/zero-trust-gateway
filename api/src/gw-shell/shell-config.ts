/**
 * Settings of the gateway shell's SESSION stage, read from one root-owned
 * file (never from the environment: the stage runs as a service account
 * through sudo, and an attacker-chosen environment must not change where the
 * credential is read from or which ssh runs).
 *
 *   /etc/gw/gw-shell.json   {"apiPort": 3000,
 *                            "tokenFile": "/etc/gw/internal-token",
 *                            "knownHostsFile": "/etc/gw/known_hosts",
 *                            "runtimeDir": "/run/gw-shell"}
 *
 * All keys are optional; the values above are the defaults. The file must be
 * a regular file owned by root and not writable by group or others. The API
 * address is always the loopback address: the credential is sent over plain
 * HTTP and must never leave the host.
 */
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
} from 'node:fs';
import { isAbsolute, normalize } from 'node:path';

export const DEFAULT_CONFIG_FILE = '/etc/gw/gw-shell.json';

export interface ShellConfig {
  readonly apiPort: number;
  readonly tokenFile: string;
  readonly knownHostsFile: string;
  /** Private directory for the throw-away key (a 0700 subdirectory each). */
  readonly runtimeDir: string;
  /** Fixed executables (no PATH lookup). */
  readonly sshPath: string;
  readonly sshKeygenPath: string;
  /** coreutils timeout: the deadline backstop that outlives this process. */
  readonly timeoutPath: string;
  /**
   * Session recordings (<dir>/<session id>.cast). Must exist, owned by the
   * shell's service account, group = the API's group, mode 2750. A session
   * that cannot be recorded is not started (fail closed).
   */
  readonly recordingDir: string;
}

export const DEFAULT_SHELL_CONFIG: ShellConfig = Object.freeze({
  apiPort: 3000,
  tokenFile: '/etc/gw/internal-token',
  knownHostsFile: '/etc/gw/known_hosts',
  runtimeDir: '/run/gw-shell',
  sshPath: '/usr/bin/ssh',
  sshKeygenPath: '/usr/bin/ssh-keygen',
  timeoutPath: '/usr/bin/timeout',
  recordingDir: '/var/lib/gw/recordings',
});

export class ShellConfigError extends Error {
  constructor() {
    super('invalid gateway shell configuration');
    this.name = 'ShellConfigError';
  }
}

/** Absolute, normalised path without control characters or spaces. */
export function isCleanPath(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 1 &&
    value.length <= 4_096 &&
    isAbsolute(value) &&
    normalize(value) === value &&
    !value.endsWith('/') &&
    /^[\x21-\x7e]+$/.test(value)
  );
}

const KEYS = [
  'apiPort',
  'tokenFile',
  'knownHostsFile',
  'runtimeDir',
  'recordingDir',
];

/** Validated settings from parsed JSON (defaults fill missing keys). */
export function parseShellConfig(value: unknown): ShellConfig {
  if (
    typeof value !== 'object' ||
    value === null ||
    Array.isArray(value) ||
    Object.keys(value).some((key) => !KEYS.includes(key))
  ) {
    throw new ShellConfigError();
  }
  const o = value as Record<string, unknown>;
  const apiPort = o['apiPort'] ?? DEFAULT_SHELL_CONFIG.apiPort;
  const paths = {
    tokenFile: o['tokenFile'] ?? DEFAULT_SHELL_CONFIG.tokenFile,
    knownHostsFile: o['knownHostsFile'] ?? DEFAULT_SHELL_CONFIG.knownHostsFile,
    runtimeDir: o['runtimeDir'] ?? DEFAULT_SHELL_CONFIG.runtimeDir,
    recordingDir: o['recordingDir'] ?? DEFAULT_SHELL_CONFIG.recordingDir,
  };
  if (
    typeof apiPort !== 'number' ||
    !Number.isInteger(apiPort) ||
    apiPort < 1 ||
    apiPort > 65_535 ||
    !isCleanPath(paths.tokenFile) ||
    !isCleanPath(paths.knownHostsFile) ||
    !isCleanPath(paths.runtimeDir) ||
    !isCleanPath(paths.recordingDir)
  ) {
    throw new ShellConfigError();
  }
  return Object.freeze({
    ...DEFAULT_SHELL_CONFIG,
    apiPort,
    tokenFile: paths.tokenFile,
    knownHostsFile: paths.knownHostsFile,
    runtimeDir: paths.runtimeDir,
    recordingDir: paths.recordingDir,
  });
}

/** Reads the settings file; a missing file means the defaults. */
export function loadShellConfig(
  file: string = DEFAULT_CONFIG_FILE,
  ownerUid = 0,
): ShellConfig {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error: unknown) {
    if ((error as { code?: unknown }).code === 'ENOENT') {
      return DEFAULT_SHELL_CONFIG;
    }
    throw new ShellConfigError();
  }
  try {
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.uid !== ownerUid ||
      (info.mode & 0o022) !== 0 ||
      info.size > 4_096
    ) {
      throw new ShellConfigError();
    }
    return parseShellConfig(JSON.parse(readFileSync(fd, 'utf8')) as unknown);
  } catch {
    throw new ShellConfigError();
  } finally {
    closeSync(fd);
  }
}

/** The service credential: a file owned by this user, readable only by it. */
export function readToken(
  file: string,
  uid: number = process.getuid?.() ?? -1,
): string {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch {
    throw new ShellConfigError();
  }
  try {
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.uid !== uid ||
      (info.mode & 0o077) !== 0 ||
      info.size > 1_024
    ) {
      throw new ShellConfigError();
    }
    const token = readFileSync(fd, 'latin1').trim();
    if (!/^[\x21-\x7e]{32,256}$/.test(token)) {
      throw new ShellConfigError();
    }
    return token;
  } catch {
    throw new ShellConfigError();
  } finally {
    closeSync(fd);
  }
}
