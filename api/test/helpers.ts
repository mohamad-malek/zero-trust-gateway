import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createConnection, createServer } from 'node:net';
import type { AddressInfo } from 'node:net';
import { networkInterfaces } from 'node:os';
import { join } from 'node:path';
import { appTestEnv } from './support/auth-test-env';

export const API_ROOT = join(__dirname, '..');
export const COMPILED_MAIN = join(API_ROOT, 'dist', 'main.js');

/** The `npm start` command documented in package.json. */
export function readStartScript(): string {
  const manifest = JSON.parse(
    readFileSync(join(API_ROOT, 'package.json'), 'utf8'),
  ) as { scripts?: Record<string, string> };
  return manifest.scripts?.['start'] ?? '';
}

/** Reserves a free TCP port on 127.0.0.1 and releases it. */
export async function getFreeLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

/** First non-internal IPv4 address of this machine, if any. */
export function findNonLoopbackIPv4(): string | undefined {
  for (const entries of Object.values(networkInterfaces())) {
    for (const entry of entries ?? []) {
      if (entry.family === 'IPv4' && !entry.internal) {
        return entry.address;
      }
    }
  }
  return undefined;
}

/** Resolves to the connection outcome: 'connected' or the error code. */
export async function tryConnect(host: string, port: number): Promise<string> {
  return new Promise((resolve) => {
    const socket = createConnection({ host, port });
    socket.setTimeout(3000);
    socket.once('connect', () => {
      socket.destroy();
      resolve('connected');
    });
    socket.once('timeout', () => {
      socket.destroy();
      resolve('ETIMEDOUT');
    });
    socket.once('error', (error: NodeJS.ErrnoException) => {
      resolve(error.code ?? 'ERROR');
    });
  });
}

export interface TcpListener {
  readonly localAddress: string;
  readonly port: number;
}

/**
 * Reads LISTEN sockets from /proc/net/tcp and /proc/net/tcp6 (Linux only).
 * Returns undefined when /proc is unavailable.
 */
export function readProcListeners(): TcpListener[] | undefined {
  const files = ['/proc/net/tcp', '/proc/net/tcp6'];
  if (!files.every((file) => existsSync(file))) {
    return undefined;
  }
  const listeners: TcpListener[] = [];
  for (const file of files) {
    const lines = readFileSync(file, 'utf8').trim().split('\n').slice(1);
    for (const line of lines) {
      const [, local, , state] = line.trim().split(/\s+/);
      if (state !== '0A' || local === undefined) {
        continue; // 0A = TCP_LISTEN
      }
      const [hexAddress = '', hexPort = '0'] = local.split(':');
      listeners.push({
        localAddress: decodeProcAddress(hexAddress),
        port: parseInt(hexPort, 16),
      });
    }
  }
  return listeners;
}

function decodeProcAddress(hex: string): string {
  if (hex.length === 8) {
    // IPv4, stored little-endian.
    const bytes = hex.match(/../g) ?? [];
    return bytes
      .reverse()
      .map((b) => parseInt(b, 16))
      .join('.');
  }
  return hex === '00000000000000000000000000000000' ? '::' : `ipv6:${hex}`;
}

export interface RunningProcess {
  readonly child: ChildProcess;
  readonly output: () => string;
  readonly exited: Promise<{ code: number | null; signal: string | null }>;
}

export interface SpawnOptions {
  /** Node.js arguments; defaults to running dist/main.js directly. */
  readonly nodeArgs?: readonly string[];
  /** Working directory; defaults to the api/ folder. */
  readonly cwd?: string;
}

/**
 * Starts the compiled API with a minimal, explicit environment
 * (the developer's own environment variables are not passed through, and
 * no .env file is loaded unless nodeArgs ask for one). Synthetic database
 * and authentication settings (appTestEnv) are included so startup
 * validation passes; `env` overrides them.
 */
export function spawnApi(
  env: Record<string, string>,
  options: SpawnOptions = {},
): RunningProcess {
  let output = '';
  const child = spawn(process.execPath, options.nodeArgs ?? [COMPILED_MAIN], {
    cwd: options.cwd ?? API_ROOT,
    env: {
      PATH: process.env['PATH'] ?? '',
      NO_COLOR: '1',
      ...appTestEnv(),
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout?.on('data', (chunk: Buffer) => (output += chunk.toString()));
  child.stderr?.on('data', (chunk: Buffer) => (output += chunk.toString()));
  const exited = new Promise<{ code: number | null; signal: string | null }>(
    (resolve) =>
      child.once('exit', (code, signal) => resolve({ code, signal })),
  );
  return { child, output: () => output, exited };
}

/** Waits until the given text appears in the process output. */
export async function waitForOutput(
  proc: RunningProcess,
  text: string,
  timeoutMs = 15000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!proc.output().includes(text)) {
    if (proc.child.exitCode !== null || proc.child.signalCode !== null) {
      throw new Error(`process exited before printing "${text}"`);
    }
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for "${text}"`);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

/** Waits for exit, failing if the process does not exit in time. */
export async function waitForExit(
  proc: RunningProcess,
  timeoutMs = 15000,
): Promise<{ code: number | null; signal: string | null }> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error('process did not exit in time')),
      timeoutMs,
    );
  });
  try {
    return await Promise.race([proc.exited, timeout]);
  } finally {
    clearTimeout(timer);
  }
}
