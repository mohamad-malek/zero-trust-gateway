/**
 * The compiled session stage, killed without a chance to clean up.
 *
 * If the session stage dies with SIGKILL, the second-hop ssh must not keep
 * running past the authorized deadline: certificate expiry alone never ends
 * an established SSH connection. The runner starts ssh under `timeout`, which
 * outlives the runner and ends ssh at the deadline plus a short backstop.
 *
 * A fake API (loopback HTTP) and a fake ssh script stand in for the real
 * ones: this is NOT a real SSH connection (Gate G). It runs against `dist/`,
 * so it belongs to the e2e suite (`npm run test:e2e` builds first).
 */
import { spawn } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIST = join(__dirname, '..', 'dist');
const CERT = 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ';
const SESSION_ID = '5b6c7d8e-9f01-4a2b-8c3d-4e5f60718293';

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function until(condition: () => boolean, ms: number): Promise<boolean> {
  const stop = Date.now() + ms;
  while (Date.now() < stop) {
    if (condition()) return true;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return condition();
}

describe('session stage killed with SIGKILL (compiled code, fake API, fake ssh)', () => {
  let work: string;
  let server: Server;
  let port: number;
  let sshPid: number | null = null;

  beforeEach(async () => {
    sshPid = null;
    work = mkdtempSync(join(tmpdir(), 'zt-orphan-'));
    mkdirSync(join(work, 'run'), { mode: 0o700 });
    mkdirSync(join(work, 'rec'), { mode: 0o750 });
    server = createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        const grant = req.url === '/api/v1/internal/grants/check';
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify(
            grant
              ? {
                  allowed: true,
                  sessionId: SESSION_ID,
                  target: { hostname: 'web01', ip: '10.10.10.101', port: 22 },
                  loginUser: 'alice',
                  expiresAt: '2026-12-06T13:00:00.000Z',
                  remainingSeconds: 1,
                  sourceAddress: '10.10.10.20',
                  certificate: CERT,
                }
              : { ended: true },
          ),
        );
      });
    });
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve),
    );
    port = (server.address() as AddressInfo).port;
  });

  afterEach(async () => {
    if (sshPid !== null && alive(sshPid)) process.kill(sshPid, 'SIGKILL');
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(work, { recursive: true, force: true });
  });

  it('ends the ssh process at the deadline plus the backstop, not never', async () => {
    const ssh = join(work, 'ssh');
    writeFileSync(
      ssh,
      `#!/bin/sh\necho $$ > '${work}/ssh.pid'\necho READY\nexec sleep 300\n`,
    );
    chmodSync(ssh, 0o700);
    const helper = join(work, 'helper.js');
    writeFileSync(
      helper,
      `const { runGatewaySession } = require(${JSON.stringify(join(DIST, 'gw-shell', 'session-runner.js'))});
const { DEFAULT_SHELL_CONFIG } = require(${JSON.stringify(join(DIST, 'gw-shell', 'shell-config.js'))});
runGatewaySession(
  { target: 'web01', username: 'alice', certificate: ${JSON.stringify(CERT)} },
  {
    config: { ...DEFAULT_SHELL_CONFIG, apiPort: ${port}, runtimeDir: ${JSON.stringify(join(work, 'run'))}, recordingDir: ${JSON.stringify(join(work, 'rec'))}, sshPath: ${JSON.stringify(ssh)} },
    token: 'S'.repeat(48),
    stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, signals: process,
    backstopSeconds: 1, stopGraceMs: 1000,
  },
).then((code) => process.exit(code));
`,
    );
    const runner = spawn(process.execPath, [helper], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const pidFile = join(work, 'ssh.pid');
    expect(await until(() => existsSync(pidFile), 10_000)).toBe(true);
    await until(() => readFileSync(pidFile, 'utf8').trim() !== '', 2_000);
    sshPid = Number(readFileSync(pidFile, 'utf8').trim());
    expect(alive(sshPid)).toBe(true);

    // The session stage dies without any chance to stop ssh.
    runner.kill('SIGKILL');
    await new Promise((resolve) => runner.on('close', resolve));
    expect(alive(sshPid)).toBe(true);

    // Deadline (1 s) + backstop (1 s) + kill-after (1 s), with slack: ssh is
    // gone long before its own 300 s sleep would end.
    const gone = await until(() => !alive(sshPid as number), 8_000);
    expect(gone).toBe(true);
  }, 30_000);
});
