import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import type { Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  COMPILED_MAIN,
  findNonLoopbackIPv4,
  getFreeLoopbackPort,
  readProcListeners,
  readStartScript,
  spawnApi,
  tryConnect,
  waitForExit,
  waitForOutput,
} from './helpers';
import type { RunningProcess, SpawnOptions } from './helpers';

/**
 * Runs the real compiled application (dist/main.js) as a child process.
 * `npm run test:e2e` builds it first.
 */
describe('Compiled application process (e2e)', () => {
  const running: RunningProcess[] = [];

  function start(
    env: Record<string, string>,
    options: SpawnOptions = {},
  ): RunningProcess {
    const proc = spawnApi(env, options);
    running.push(proc);
    return proc;
  }

  beforeAll(() => {
    if (!existsSync(COMPILED_MAIN)) {
      throw new Error('dist/main.js is missing: run "npm run build" first');
    }
  });

  afterEach(async () => {
    // Never leave a child process running, even when a test fails.
    for (const proc of running.splice(0)) {
      if (proc.child.exitCode === null && proc.child.signalCode === null) {
        proc.child.kill('SIGKILL');
        await proc.exited;
      }
    }
  });

  describe('valid startup', () => {
    let proc: RunningProcess;
    let port: number;

    beforeEach(async () => {
      port = await getFreeLoopbackPort();
      proc = start({ PORT: String(port) });
      await waitForOutput(proc, `Listening on http://127.0.0.1:${port}`);
    });

    it('answers GET /api/v1/health with 200 {"status":"ok"} over real HTTP', async () => {
      const response = await fetch(`http://127.0.0.1:${port}/api/v1/health`);

      expect(response.status).toBe(200);
      expect(response.headers.get('x-powered-by')).toBeNull();
      expect(await response.text()).toBe('{"status":"ok"}');
    });

    const procIt = readProcListeners() ? it : it.skip;
    procIt('kernel shows exactly one LISTEN socket, on 127.0.0.1', () => {
      const listeners = (readProcListeners() ?? []).filter(
        (l) => l.port === port,
      );

      expect(listeners).toEqual([{ localAddress: '127.0.0.1', port }]);
    });

    const externalIp = findNonLoopbackIPv4();
    const externalIt = externalIp ? it : it.skip;
    externalIt(
      `refuses connections on a non-loopback address (${externalIp ?? 'none found'})`,
      async () => {
        expect(await tryConnect(externalIp as string, port)).toBe(
          'ECONNREFUSED',
        );
        expect(await tryConnect('127.0.0.1', port)).toBe('connected');
      },
    );

    it('shuts down cleanly on SIGTERM and releases the port', async () => {
      proc.child.kill('SIGTERM');
      const result = await waitForExit(proc, 10000);

      // Nest closes the app, then re-raises the signal to terminate.
      expect(result.code === 0 || result.signal === 'SIGTERM').toBe(true);
      expect(proc.output()).not.toMatch(/\n\s+at /);
      expect(await tryConnect('127.0.0.1', port)).toBe('ECONNREFUSED');
    });

    it('shuts down cleanly on SIGINT', async () => {
      proc.child.kill('SIGINT');
      const result = await waitForExit(proc, 10000);

      expect(result.code === 0 || result.signal === 'SIGINT').toBe(true);
      expect(await tryConnect('127.0.0.1', port)).toBe('ECONNREFUSED');
    });
  });

  describe('trusted proxy digest in the compiled application', () => {
    it('is applied by main.ts: right token trusted, wrong token refused', async () => {
      const proxyToken = 'cd34'.repeat(16);
      const port = await getFreeLoopbackPort();
      const proc = start({
        PORT: String(port),
        GW_PROXY_TOKEN_SHA256: createHash('sha256')
          .update(proxyToken)
          .digest('hex'),
      });
      await waitForOutput(proc, `Listening on http://127.0.0.1:${port}`);
      const url = `http://127.0.0.1:${port}/api/v1/health`;
      const good = await fetch(url, {
        headers: {
          'X-GW-Proxy-Token': proxyToken,
          'X-GW-Client-IP': '10.10.10.1',
        },
      });
      const wrong = await fetch(url, {
        headers: {
          'X-GW-Proxy-Token': 'ab12'.repeat(16),
          'X-GW-Client-IP': '10.10.10.1',
        },
      });
      const noIp = await fetch(url, {
        headers: { 'X-GW-Proxy-Token': proxyToken },
      });

      expect([good.status, wrong.status, noIp.status]).toEqual([200, 401, 400]);
      expect(proc.output()).not.toContain(proxyToken);
    });
  });

  describe('startup failure exits non-zero without listening', () => {
    async function expectStartupFailure(
      env: Record<string, string>,
      expectedMessage: RegExp,
    ): Promise<void> {
      const proc = start(env);
      const result = await waitForExit(proc);

      expect(result).toEqual({ code: 1, signal: null });
      expect(proc.output()).toMatch(expectedMessage);
      expect(proc.output()).not.toContain('Listening on');
      expect(proc.output()).not.toMatch(/\n\s+at /);
    }

    it.each(['abc', '0', '-1', '65536', '3000.5', '', '0x10'])(
      'invalid PORT=%j',
      async (value) => {
        await expectStartupFailure(
          { PORT: value },
          /Invalid configuration: PORT must be a whole number from 1 to 65535/,
        );
      },
    );

    it.each(['0.0.0.0', '::', 'localhost', '10.10.10.20'])(
      'non-loopback HOST=%j',
      async (value) => {
        await expectStartupFailure(
          { HOST: value, PORT: String(await getFreeLoopbackPort()) },
          /Invalid configuration: HOST must be 127\.0\.0\.1/,
        );
      },
    );

    it.each([
      '',
      'a'.repeat(63),
      'g'.repeat(64),
      `${'a'.repeat(64)}\n`,
      'SENTINEL_PROXY_SECRET_not_a_digest',
    ])('malformed GW_PROXY_TOKEN_SHA256=%j', async (value) => {
      const proc = start({
        GW_PROXY_TOKEN_SHA256: value,
        PORT: String(await getFreeLoopbackPort()),
      });
      const result = await waitForExit(proc);

      expect(result).toEqual({ code: 1, signal: null });
      expect(proc.output()).toMatch(
        /Invalid configuration: GW_PROXY_TOKEN_SHA256 must be a SHA-256 digest of 64 hexadecimal characters/,
      );
      expect(proc.output()).not.toContain('Listening on');
      expect(proc.output()).not.toContain('SENTINEL_PROXY_SECRET');
    });

    it('port already in use: safe message, Nest internal error withheld', async () => {
      const blocker: Server = createServer();
      await new Promise<void>((resolve) =>
        blocker.listen(0, '127.0.0.1', resolve),
      );
      const { port } = blocker.address() as { port: number };
      try {
        const proc = start({ PORT: String(port) });
        const result = await waitForExit(proc);
        const output = proc.output();

        expect(result).toEqual({ code: 1, signal: null });
        expect(output).toContain(
          '[Bootstrap] Startup failed: port is already in use',
        );
        // NestJS's own listen-error log line is replaced by the fixed text.
        expect(output).toContain(
          '[NestApplication] Internal error (details withheld)',
        );
        expect(output).not.toMatch(/EADDRINUSE|address already in use/);
        expect(output).not.toContain(`127.0.0.1:${port}`);
        expect(output).not.toMatch(/\n\s+at /);
      } finally {
        await new Promise<void>((resolve) => blocker.close(() => resolve()));
      }
    });
  });

  describe('malformed requests leave no sensitive data in server logs', () => {
    it('logs nothing containing the submitted values', async () => {
      const SENTINEL = 'SENTINEL_LOG_a77e';
      const port = await getFreeLoopbackPort();
      const proc = start({ PORT: String(port) });
      await waitForOutput(proc, `Listening on http://127.0.0.1:${port}`);
      const url = `http://127.0.0.1:${port}/api/v1/health`;

      const responses = await Promise.all([
        fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: SENTINEL,
        }),
        fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': `application/json; charset=${SENTINEL}` },
          body: '{}',
        }),
        fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: `{"a":"${SENTINEL}${'a'.repeat(150_000)}"}`,
        }),
      ]);
      const bodies = await Promise.all(responses.map((r) => r.text()));

      expect(responses.map((r) => r.status)).toEqual([400, 415, 413]);
      for (const body of bodies) {
        expect(body).not.toContain(SENTINEL);
      }
      expect(proc.output()).not.toContain(SENTINEL);
      expect(proc.output()).not.toMatch(/ERROR|\n\s+at /);
    });
  });

  describe('documented start command and optional .env file', () => {
    const tempDirs: string[] = [];

    /** A temporary working directory holding an optional .env file. */
    function tempWorkDir(envFile?: string): string {
      const dir = mkdtempSync(join(tmpdir(), 'ztgw-api-env-'));
      tempDirs.push(dir);
      if (envFile !== undefined) {
        writeFileSync(join(dir, '.env'), envFile, { mode: 0o600 });
      }
      return dir;
    }

    /** Node arguments of `npm start`, with dist/main.js made absolute. */
    function startCommandArgs(): string[] {
      const [command, ...args] = readStartScript().split(' ');
      expect(command).toBe('node');
      return args.map((arg) => (arg === 'dist/main.js' ? COMPILED_MAIN : arg));
    }

    afterEach(() => {
      for (const dir of tempDirs.splice(0)) {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it('npm start is the expected command', () => {
      expect(readStartScript()).toBe(
        'node --enable-source-maps --env-file-if-exists=.env dist/main.js',
      );
    });

    it('loads PORT from .env in the working directory', async () => {
      const port = await getFreeLoopbackPort();
      const cwd = tempWorkDir(`# temporary test configuration\nPORT=${port}\n`);
      const proc = start({}, { nodeArgs: startCommandArgs(), cwd });

      await waitForOutput(proc, `Listening on http://127.0.0.1:${port}`);
      const response = await fetch(`http://127.0.0.1:${port}/api/v1/health`);
      expect(response.status).toBe(200);
    });

    it('starts without a .env file (the file is optional)', async () => {
      const port = await getFreeLoopbackPort();
      const cwd = tempWorkDir();
      const proc = start(
        { PORT: String(port) },
        { nodeArgs: startCommandArgs(), cwd },
      );

      await waitForOutput(proc, `Listening on http://127.0.0.1:${port}`);
    });

    it('an explicit environment variable takes precedence over .env', async () => {
      const filePort = await getFreeLoopbackPort();
      const envPort = await getFreeLoopbackPort();
      const cwd = tempWorkDir(`PORT=${filePort}\n`);
      const proc = start(
        { PORT: String(envPort) },
        { nodeArgs: startCommandArgs(), cwd },
      );

      await waitForOutput(proc, `Listening on http://127.0.0.1:${envPort}`);
    });

    it('invalid values in .env are rejected (exit code 1)', async () => {
      const cwd = tempWorkDir('PORT=not-a-port\n');
      const proc = start({}, { nodeArgs: startCommandArgs(), cwd });
      const result = await waitForExit(proc);

      expect(result).toEqual({ code: 1, signal: null });
      expect(proc.output()).toContain('Invalid configuration: PORT');
      expect(proc.output()).not.toContain('not-a-port');
    });

    it('a non-loopback HOST in .env is rejected (exit code 1)', async () => {
      const port = await getFreeLoopbackPort();
      const cwd = tempWorkDir(`PORT=${port}\nHOST=0.0.0.0\n`);
      const proc = start({}, { nodeArgs: startCommandArgs(), cwd });
      const result = await waitForExit(proc);

      expect(result).toEqual({ code: 1, signal: null });
      expect(proc.output()).toContain('Invalid configuration: HOST');
    });
  });
});
