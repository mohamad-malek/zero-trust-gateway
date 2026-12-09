/**
 * The session lifecycle against a FAKE API (a local HTTP server) and a FAKE
 * ssh (a shell script). The real ssh-keygen makes the throw-away key. This
 * proves the relay, the deadline, signals, disconnects, failure handling
 * and cleanup. It does NOT prove a real second SSH connection: that needs a
 * target sshd (integration, Gate G).
 */
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough, Writable } from 'node:stream';
import {
  DEADLINE_MESSAGE,
  DENIED_MESSAGE,
  END_NOT_RECORDED_MESSAGE,
  FAILED_MESSAGE,
  runGatewaySession,
  UNAVAILABLE_MESSAGE,
  type RunnerDeps,
  type SessionRequest,
  type TerminalInput,
} from './session-runner';
import { DEFAULT_SHELL_CONFIG, type ShellConfig } from './shell-config';

const SESSION_ID = '5b6c7d8e-9f01-4a2b-8c3d-4e5f60718293';
const TOKEN = 'S'.repeat(48);
const CERT = 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ';
const REQUEST: SessionRequest = {
  target: 'web01',
  username: 'alice',
  certificate: CERT,
};

type Scenario =
  'echo' | 'sleep' | 'ignore-term' | 'fail255' | 'exit7' | 'greet' | 'noecho';

function fakeSsh(dir: string, scenario: Scenario): string {
  const log = join(dir, 'fake-ssh');
  const script = `#!/bin/sh
printf '%s\\n' "$@" > '${log}.args'
env > '${log}.env'
key=""; prev=""
for a in "$@"; do if [ "$prev" = "-i" ]; then key="$a"; fi; prev="$a"; done
kdir=$(dirname "$key")
ls "$kdir" > '${log}.dir'
stat -c '%a' "$kdir" > '${log}.dirmode'
stat -c '%a' "$key" > '${log}.keymode'
case '${scenario}' in
  echo) echo READY; exec cat ;;
  sleep) echo READY; exec sleep 60 ;;
  ignore-term) trap '' TERM; echo READY; while :; do sleep 0.1; done ;;
  fail255) echo 'Host key verification failed.' >&2; exit 255 ;;
  exit7) echo bye; exit 7 ;;
  greet) echo hello-from-target; exit 0 ;;
  noecho) printf 'Password: '; read -r pw; echo; echo AUTH-OK; exec cat ;;
esac
`;
  writeFileSync(log, script);
  chmodSync(log, 0o700);
  return log;
}

interface FakeApi {
  readonly port: number;
  readonly checks: {
    auth: string | undefined;
    body: Record<string, unknown>;
  }[];
  readonly ends: {
    auth: string | undefined;
    path: string;
    body: Record<string, unknown>;
  }[];
  checkBehavior: (body: Record<string, unknown>) => {
    status: number;
    json: unknown;
  };
  endStatuses: number[];
  /** Phase 3: what the heartbeat answers, and what was delivered. */
  terminate: boolean;
  heartbeats: number;
  holdHeartbeat: boolean;
  commands: Record<string, unknown>[];
  commandStatus: number;
  commandRequests: number;
  close(): Promise<void>;
}

function grantJson(over: Record<string, unknown> = {}): unknown {
  return {
    allowed: true,
    sessionId: SESSION_ID,
    target: { hostname: 'web01', ip: '10.10.10.101', port: 22 },
    loginUser: 'alice',
    expiresAt: '2026-12-06T13:00:00.000Z',
    remainingSeconds: 60,
    sourceAddress: '10.10.10.20',
    certificate: CERT,
    ...over,
  };
}

async function startFakeApi(): Promise<FakeApi> {
  const checks: FakeApi['checks'] = [];
  const ends: FakeApi['ends'] = [];
  const api: FakeApi = {
    port: 0,
    checks,
    ends,
    checkBehavior: () => ({ status: 200, json: grantJson() }),
    endStatuses: [],
    terminate: false,
    heartbeats: 0,
    holdHeartbeat: false,
    commands: [],
    commandStatus: 200,
    commandRequests: 0,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
  const read = (req: IncomingMessage): Promise<Record<string, unknown>> =>
    new Promise((resolve) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () =>
        resolve(
          JSON.parse(Buffer.concat(chunks).toString()) as Record<
            string,
            unknown
          >,
        ),
      );
    });
  const server: Server = createServer((req, res) => {
    void read(req).then((body) => {
      const auth = req.headers.authorization;
      let status: number;
      let json: unknown = {};
      if (req.url === '/api/v1/internal/grants/check') {
        checks.push({ auth, body });
        ({ status, json } = api.checkBehavior(body));
      } else if (req.url?.endsWith('/heartbeat') === true) {
        api.heartbeats += 1;
        if (api.holdHeartbeat) return;
        status = 200;
        json = { terminate: api.terminate };
      } else if (req.url?.endsWith('/commands') === true) {
        api.commandRequests += 1;
        status = api.commandStatus;
        if (status === 200) {
          api.commands.push(
            ...((body['commands'] as Record<string, unknown>[] | undefined) ??
              []),
          );
          json = { stored: 1 };
        }
      } else if (req.url?.startsWith('/api/v1/internal/sessions/') === true) {
        ends.push({ auth, path: req.url, body });
        status = api.endStatuses.shift() ?? 200;
        json = status === 200 ? { ended: true } : { statusCode: status };
      } else {
        status = 404;
      }
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(json));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  (api as { port: number }).port = (server.address() as AddressInfo).port;
  return api;
}

class Capture extends Writable {
  text = '';
  override _write(chunk: Buffer, _enc: BufferEncoding, cb: () => void): void {
    this.text += chunk.toString();
    cb();
  }
}

async function waitFor(condition: () => boolean, ms = 5_000): Promise<void> {
  const until = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > until) throw new Error('timeout waiting for condition');
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

describe('gateway session (fake API, fake ssh, real ssh-keygen)', () => {
  let work: string;
  let runtime: string;
  let recordings: string;
  let api: FakeApi;

  beforeEach(async () => {
    work = mkdtempSync(join(tmpdir(), 'zt-runner-'));
    runtime = join(work, 'run');
    mkdirSync(runtime, { mode: 0o700 });
    recordings = join(work, 'rec');
    mkdirSync(recordings, { mode: 0o750 });
    api = await startFakeApi();
  });
  afterEach(async () => {
    await api.close();
    rmSync(work, { recursive: true, force: true });
  });

  interface Harness {
    stdin: PassThrough & TerminalInput;
    stdout: Capture;
    stderr: Capture;
    signals: EventEmitter;
    deps: RunnerDeps;
  }

  function harness(
    scenario: Scenario,
    over: Partial<ShellConfig> = {},
    extra: Partial<RunnerDeps> = {},
  ): Harness {
    const stdin = new PassThrough() as PassThrough & TerminalInput;
    const stdout = new Capture();
    const stderr = new Capture();
    const signals = new EventEmitter();
    const config: ShellConfig = {
      ...DEFAULT_SHELL_CONFIG,
      apiPort: api.port,
      runtimeDir: runtime,
      recordingDir: recordings,
      knownHostsFile: '/etc/gw/known_hosts',
      sshPath: fakeSsh(work, scenario),
      ...over,
    };
    return {
      stdin,
      stdout,
      stderr,
      signals,
      deps: {
        config,
        token: TOKEN,
        stdin,
        stdout,
        stderr,
        signals,
        term: 'xterm',
        stopGraceMs: 300,
        endRetryMs: 10,
        heartbeatMs: 100,
        ...extra,
      },
    };
  }

  const runtimeEntries = (): string[] => readdirSync(runtime);
  const logged = (name: string): string =>
    readFileSync(join(work, `fake-ssh.${name}`), 'utf8');

  // ------------------------------------------------------------------
  it('valid flow: claims, connects with the throw-away key, relays both ways, reports the end, cleans up', async () => {
    const h = harness('echo');
    const done = runGatewaySession(REQUEST, h.deps);
    await waitFor(() => h.stdout.text.includes('READY'));
    h.stdin.write('ls -la\n');
    await waitFor(() => h.stdout.text.includes('ls -la'));
    h.stdin.end();
    const code = await done;

    // The API got the credential, the certificate and ONLY the public key.
    expect(api.checks).toHaveLength(1);
    expect(api.checks[0]?.auth).toBe(`Bearer ${TOKEN}`);
    const asked = api.checks[0]?.body as Record<string, string>;
    expect(Object.keys(asked).sort()).toEqual([
      'certificate',
      'publicKey',
      'target',
      'username',
    ]);
    expect(asked['target']).toBe('web01');
    expect(asked['username']).toBe('alice');
    expect(asked['certificate']).toBe(CERT);
    expect(asked['publicKey']).toMatch(/^ssh-ed25519 [A-Za-z0-9+/]{68}$/);
    expect(JSON.stringify(asked)).not.toContain('PRIVATE');

    // ssh got the trusted address from the API answer, strict host keys.
    const args = logged('args').split('\n');
    expect(args.slice(-3, -1)).toEqual(['--', '10.10.10.101']);
    expect(args).toContain('StrictHostKeyChecking=yes');
    expect(args).toContain('alice');
    // The key directory was private while ssh ran: key + certificate only.
    expect(logged('dir').trim().split('\n').sort()).toEqual([
      'id',
      'id-cert.pub',
      'id.pub',
    ]);
    expect(logged('dirmode').trim()).toBe('700');
    expect(logged('keymode').trim()).toBe('600');

    // Minimal environment for ssh: no agent, no token, no API settings.
    const env = logged('env');
    expect(env).not.toContain(TOKEN);
    expect(env).not.toContain('SSH_AUTH_SOCK');
    expect(env).toContain('TERM=xterm');

    // Relay accounting and the end report.
    expect(code).toBe(1); // we closed it (client gone): not a clean target exit
    expect(api.ends).toHaveLength(1);
    expect(api.ends[0]?.auth).toBe(`Bearer ${TOKEN}`);
    expect(api.ends[0]?.path).toBe(
      `/api/v1/internal/sessions/${SESSION_ID}/end`,
    );
    expect(api.ends[0]?.body).toMatchObject({
      reason: 'client_disconnect',
      bytesIn: 7,
    });
    expect(
      (api.ends[0]?.body as { bytesOut: number }).bytesOut,
    ).toBeGreaterThanOrEqual(13); // READY\n + the echoed line
    // Cleanup: the private directory (with the key) is gone.
    expect(runtimeEntries()).toEqual([]);
  });

  it('target exits by itself: its exit code and reason target_exit', async () => {
    const h = harness('exit7');
    const code = await runGatewaySession(REQUEST, h.deps);
    expect(code).toBe(7);
    expect(h.stdout.text).toContain('bye');
    expect(api.ends[0]?.body).toMatchObject({ reason: 'target_exit' });
    expect(runtimeEntries()).toEqual([]);
  });

  it('ssh cannot connect (exit 255, no output): target_connect_failed, message passed through, ended', async () => {
    const h = harness('fail255');
    const code = await runGatewaySession(REQUEST, h.deps);
    expect(code).toBe(255); // ssh's own status
    expect(h.stderr.text).toContain('Host key verification failed.');
    expect(api.ends[0]?.body).toMatchObject({
      reason: 'target_connect_failed',
    });
    expect(runtimeEntries()).toEqual([]);
  });

  it('ssh cannot even start: target_connect_failed, ended, cleaned up', async () => {
    const h = harness('echo', { sshPath: '/nonexistent/ssh' });
    const code = await runGatewaySession(REQUEST, h.deps);
    expect(code).toBe(1);
    expect(api.ends[0]?.body).toMatchObject({
      reason: 'target_connect_failed',
    });
    expect(runtimeEntries()).toEqual([]);
  });

  // ------------------------------------------------------------------
  describe('denials fail closed before any connection', () => {
    it('API says not allowed: "Access denied.", no ssh, no end report, no leftovers', async () => {
      api.checkBehavior = () => ({
        status: 200,
        json: { allowed: false, reason: 'revoked' },
      });
      const h = harness('echo');
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(1);
      expect(h.stderr.text).toBe(DENIED_MESSAGE);
      // The reason code is not shown to the user.
      expect(h.stderr.text).not.toContain('revoked');
      expect(existsSync(join(work, 'fake-ssh.args'))).toBe(false);
      expect(api.ends).toHaveLength(0);
      expect(runtimeEntries()).toEqual([]);
    });

    it.each([
      ['service error (503)', { status: 503, json: { statusCode: 503 } }],
      ['wrong credential (401)', { status: 401, json: { statusCode: 401 } }],
      ['bad request (400)', { status: 400, json: { statusCode: 400 } }],
      ['non-JSON object answer', { status: 200, json: [] }],
      ['allowed without a grant', { status: 200, json: { allowed: true } }],
      ['allowed: "yes"', { status: 200, json: { allowed: 'yes' } }],
    ])('%s: "Service unavailable", no ssh', async (_name, answer) => {
      api.checkBehavior = () => answer;
      const h = harness('echo');
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(1);
      expect(h.stderr.text).toBe(UNAVAILABLE_MESSAGE);
      expect(existsSync(join(work, 'fake-ssh.args'))).toBe(false);
      expect(api.ends).toHaveLength(0);
      expect(runtimeEntries()).toEqual([]);
    });

    it('API not reachable at all: "Service unavailable", no ssh', async () => {
      const h = harness('echo', { apiPort: 1 });
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(1);
      expect(h.stderr.text).toBe(UNAVAILABLE_MESSAGE);
      expect(existsSync(join(work, 'fake-ssh.args'))).toBe(false);
      expect(runtimeEntries()).toEqual([]);
    });

    it.each([
      [
        'a different target than asked (substitution)',
        { target: { hostname: 'db01', ip: '10.10.10.102', port: 22 } },
      ],
      ['a different login user', { loginUser: 'bob' }],
      [
        'an ip that is not an address',
        { target: { hostname: 'web01', ip: '-oProxyCommand=id', port: 22 } },
      ],
      [
        'loopback as the target',
        { target: { hostname: 'web01', ip: '127.0.0.1', port: 22 } },
      ],
      [
        'a hostile port',
        { target: { hostname: 'web01', ip: '10.10.10.101', port: 70000 } },
      ],
      ['no time left', { remainingSeconds: 0 }],
      ['an absurd duration', { remainingSeconds: 99999 }],
      [
        'a certificate that is not a certificate',
        { certificate: 'ssh-rsa AAAA' },
      ],
      ['a source address that is not an address', { sourceAddress: 'evil' }],
    ])('an answer with %s is refused, no ssh', async (_name, over) => {
      api.checkBehavior = () => ({ status: 200, json: grantJson(over) });
      const h = harness('echo');
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(1);
      expect(existsSync(join(work, 'fake-ssh.args'))).toBe(false);
      expect(runtimeEntries()).toEqual([]);
    });
  });

  // ------------------------------------------------------------------
  describe('lifecycle', () => {
    it('enforces the authorized deadline: message, ssh stopped, reason deadline, ended, cleaned up', async () => {
      api.checkBehavior = () => ({
        status: 200,
        json: grantJson({ remainingSeconds: 1 }),
      });
      const h = harness('sleep');
      const started = Date.now();
      const code = await runGatewaySession(REQUEST, h.deps);
      const elapsed = Date.now() - started;
      expect(code).toBe(1);
      expect(h.stdout.text).toContain(DEADLINE_MESSAGE.trim());
      expect(elapsed).toBeGreaterThanOrEqual(900);
      expect(elapsed).toBeLessThan(4_000);
      expect(api.ends[0]?.body).toMatchObject({ reason: 'deadline' });
      expect(runtimeEntries()).toEqual([]);
    });

    it('starts ssh under `timeout` limited to the deadline plus a backstop', async () => {
      api.checkBehavior = () => ({
        status: 200,
        json: grantJson({ remainingSeconds: 30 }),
      });
      const wrapper = join(work, 'timeout-wrapper');
      writeFileSync(
        wrapper,
        `#!/bin/sh\nprintf '%s\\n' "$1" "$2" "$3" "$4" > '${work}/timeout.args'\nshift 3\nexec "$@"\n`,
      );
      chmodSync(wrapper, 0o700);
      const h = harness('greet', { timeoutPath: wrapper });
      await runGatewaySession(REQUEST, h.deps);
      expect(
        readFileSync(join(work, 'timeout.args'), 'utf8').split('\n'),
      ).toEqual([
        '--signal=TERM',
        '--kill-after=1',
        '35',
        join(work, 'fake-ssh'),
        '',
      ]);
      expect(api.ends[0]?.body).toMatchObject({ reason: 'target_exit' });
    });

    it('SIGKILLs an ssh that ignores SIGTERM after the grace period', async () => {
      api.checkBehavior = () => ({
        status: 200,
        json: grantJson({ remainingSeconds: 1 }),
      });
      const h = harness('ignore-term');
      const started = Date.now();
      await runGatewaySession(REQUEST, h.deps);
      // 1 s deadline + 0.3 s grace, with the loop's 0.1 s sleeps still unwinding.
      expect(Date.now() - started).toBeLessThan(5_000);
      expect(api.ends[0]?.body).toMatchObject({ reason: 'deadline' });
    });

    it('SIGTERM (operator kill): reason terminated, which the API stores as KILLED', async () => {
      const h = harness('sleep');
      const done = runGatewaySession(REQUEST, h.deps);
      await waitFor(() => h.stdout.text.includes('READY'));
      h.signals.emit('SIGTERM');
      expect(await done).toBe(1);
      expect(api.ends[0]?.body).toMatchObject({ reason: 'terminated' });
      expect(runtimeEntries()).toEqual([]);
    });

    it('SIGHUP and a closed input are a client disconnect', async () => {
      for (const how of ['signal', 'stdin'] as const) {
        api.ends.length = 0;
        // Same fake session id twice: a recording is never overwritten.
        rmSync(join(recordings, `${SESSION_ID}.cast`), { force: true });
        const h = harness('sleep');
        const done = runGatewaySession(REQUEST, h.deps);
        await waitFor(() => h.stdout.text.includes('READY'));
        if (how === 'signal') h.signals.emit('SIGHUP');
        else h.stdin.destroy();
        expect(await done).toBe(1);
        expect(api.ends[0]?.body).toMatchObject({
          reason: 'client_disconnect',
        });
        expect(runtimeEntries()).toEqual([]);
      }
    });

    it('removes its signal handlers when the session is over', async () => {
      const h = harness('greet');
      await runGatewaySession(REQUEST, h.deps);
      for (const signal of ['SIGHUP', 'SIGTERM', 'SIGQUIT']) {
        expect(h.signals.listenerCount(signal)).toBe(0);
      }
      expect(h.stdin.listenerCount('data')).toBe(0);
    });

    it('retries the end report, then succeeds', async () => {
      api.endStatuses = [503, 503];
      const h = harness('greet');
      await runGatewaySession(REQUEST, h.deps);
      expect(api.ends).toHaveLength(3);
      expect(h.stderr.text).not.toContain(END_NOT_RECORDED_MESSAGE.trim());
    });

    it('warns when the end cannot be recorded, and still cleans up', async () => {
      api.endStatuses = [503, 503, 503, 503];
      const h = harness('greet');
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(0);
      expect(api.ends).toHaveLength(3);
      expect(h.stderr.text).toContain(END_NOT_RECORDED_MESSAGE.trim());
      expect(runtimeEntries()).toEqual([]);
    });

    it('an internal failure before the claim: generic message, no API call', async () => {
      const h = harness('echo', { runtimeDir: join(work, 'missing-dir') });
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(1);
      expect(h.stderr.text).toBe(FAILED_MESSAGE);
      expect(api.checks).toHaveLength(0);
    });

    it('an internal failure AFTER the claim still ends the session (internal_error) and cleans up', async () => {
      // An unusable known_hosts path makes the ssh command line fail to build.
      const h = harness('echo', { knownHostsFile: 'relative/known_hosts' });
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(1);
      expect(h.stderr.text).toBe(FAILED_MESSAGE);
      expect(existsSync(join(work, 'fake-ssh.args'))).toBe(false);
      expect(api.checks).toHaveLength(1);
      expect(api.ends[0]?.body).toMatchObject({ reason: 'internal_error' });
      expect(runtimeEntries()).toEqual([]);
    });
  });
  // ------------------------------------------------------------------
  describe('Phase 3: recording and termination', () => {
    const castFile = (): string => join(recordings, `${SESSION_ID}.cast`);

    it('records the target output (0640) and reports its SHA-256, size and event count', async () => {
      const h = harness('echo');
      const done = runGatewaySession(REQUEST, h.deps);
      await waitFor(() => h.stdout.text.includes('READY'));
      h.stdin.write('ls -la\n');
      await waitFor(() => h.stdout.text.includes('ls -la'));
      h.stdin.end();
      await done; // closing stdin = client_disconnect

      const data = readFileSync(castFile());
      expect(statSync(castFile()).mode & 0o777).toBe(0o640);
      const lines = data.toString('utf8').trim().split('\n');
      const header = JSON.parse(lines[0] ?? '') as Record<string, unknown>;
      expect(header).toMatchObject({ version: 2, width: 80, height: 24 });
      const events = lines.slice(1).map((l) => JSON.parse(l) as unknown[]);
      expect(events.every((e) => e[1] === 'o')).toBe(true);
      expect(events.map((e) => e[2]).join('')).toContain('READY');
      expect(events.map((e) => e[2]).join('')).toContain('ls -la');

      const report = api.ends[0]?.body as Record<string, unknown>;
      expect(report['recording']).toEqual({
        sha256: createHash('sha256').update(data).digest('hex'),
        bytes: data.length,
        events: events.length,
        truncated: false,
      });
      expect(report).not.toHaveProperty('commandsDropped');
      expect(api.commands).toEqual([]);
    });

    it('never records or sends input typed while the target does not echo it (password prompt)', async () => {
      const h = harness('noecho');
      const done = runGatewaySession(REQUEST, h.deps);
      await waitFor(() => h.stdout.text.includes('Password:'));
      h.stdin.write('s3cr3t-Passw0rd\n');
      await waitFor(() => h.stdout.text.includes('AUTH-OK'));
      h.stdin.write('whoami\n');
      await waitFor(() => h.stdout.text.includes('whoami'));
      h.stdin.end();
      await done;

      const recording = readFileSync(castFile(), 'utf8');
      expect(recording).not.toContain('s3cr3t');
      expect(JSON.stringify(api.commands)).not.toContain('s3cr3t');
      expect(JSON.stringify(api.ends)).not.toContain('s3cr3t');
      expect(api.commands).toEqual([]);
    });

    it('acknowledges a heartbeat termination after SSH closes', async () => {
      const h = harness('sleep');
      const done = runGatewaySession(REQUEST, h.deps);
      await waitFor(() => h.stdout.text.includes('READY'));
      expect(api.ends).toHaveLength(0);
      api.terminate = true;
      expect(await done).toBe(1);
      expect(api.heartbeats).toBeGreaterThan(0);
      // The end is reported only after ssh exited: the API's confirmation.
      expect(api.ends).toHaveLength(1);
      expect(api.ends[0]?.body).toMatchObject({
        reason: 'termination_acknowledged',
      });
      expect(runtimeEntries()).toEqual([]);
    });

    it('fails closed when the session cannot be recorded: ssh never starts, the claim is ended', async () => {
      const h = harness('echo', { recordingDir: join(work, 'missing') });
      const code = await runGatewaySession(REQUEST, h.deps);
      expect(code).toBe(1);
      expect(h.stderr.text).toContain(FAILED_MESSAGE.trim());
      expect(existsSync(join(work, 'fake-ssh.args'))).toBe(false);
      expect(api.ends[0]?.body).toMatchObject({ reason: 'internal_error' });
      expect(api.ends[0]?.body).not.toHaveProperty('recording');
      expect(runtimeEntries()).toEqual([]);
    });

    it('aborts an in-flight heartbeat and reports the end promptly', async () => {
      api.holdHeartbeat = true;
      const h = harness('sleep', {}, { heartbeatMs: 5_000 });
      const done = runGatewaySession(REQUEST, h.deps);
      await waitFor(
        () => h.stdout.text.includes('READY') && api.heartbeats === 1,
      );
      h.stdin.end();
      await waitFor(() => api.ends.length === 1, 2_000);
      await done;
      expect(api.ends[0]?.body).toMatchObject({ reason: 'client_disconnect' });
    });

    it('closes SSH without relaying a frame that could not be recorded', async () => {
      const h = harness('echo');
      const done = runGatewaySession(REQUEST, h.deps);
      await waitFor(() => h.stdout.text.includes('READY'));
      const fs = jest.requireActual<typeof import('node:fs')>('node:fs');
      const write = jest.spyOn(fs, 'writeSync').mockImplementationOnce(() => {
        throw new Error('recording write failed');
      });
      try {
        h.stdin.write('unrecorded-frame\n');
        expect(await done).toBe(1);
        expect(h.stdout.text).not.toContain('unrecorded-frame');
        expect(readFileSync(castFile(), 'utf8')).toContain('READY');
        expect(api.ends[0]?.body).toMatchObject({
          reason: 'internal_error',
          recording: { truncated: true },
        });
      } finally {
        write.mockRestore();
      }
    });

    it('keeps heartbeat and termination independent of command-shaped terminal traffic', async () => {
      api.commandStatus = 503;
      const h = harness('echo');
      const done = runGatewaySession(REQUEST, h.deps);
      await waitFor(() => h.stdout.text.includes('READY'));
      h.stdin.write(('界'.repeat(1000) + '\n').repeat(60));
      await waitFor(() => api.heartbeats > 0);
      api.terminate = true;
      expect(await done).toBe(1);
      expect(api.commandRequests).toBe(0);
      expect(api.ends[0]?.body).toMatchObject({
        reason: 'termination_acknowledged',
      });
    });
  });
});
