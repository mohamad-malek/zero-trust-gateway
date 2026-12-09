/**
 * One gateway session: the second SSH connection and the relay.
 *
 * Flow (everything fails closed; the user only ever sees a short fixed
 * message, never an internal detail):
 *   1. A private directory (0700, service account) holds the session's
 *      throw-away Ed25519 key.
 *   2. POST /internal/grants/check with the first-hop certificate, the Unix
 *      account, the requested target and the PUBLIC throw-away key. The API
 *      verifies everything, claims the session once and signs the second-hop
 *      certificate. Not allowed, or no answer: "Access denied" / "Service
 *      unavailable", nothing else happens.
 *   3. ssh (second hop) starts with the certificate, strict host-key
 *      checking and no agent or forwarding (ssh-args.ts). Its stdin, stdout
 *      and stderr are pipes; this process relays the terminal in both
 *      directions and counts the bytes. A terminal on the user's side is put
 *      into raw mode, so keystrokes reach the target unchanged.
 *   4. The session ends when ssh exits, the client disconnects (stdin
 *      closes, SIGHUP), an operator signals (SIGTERM = killed), or the
 *      authorized deadline passes (a message, SIGTERM, SIGKILL after a
 *      grace period). The deadline is a duration measured here, from the
 *      API's answer, so no clock comparison is involved.
 *   5. Always, in a finally block: report the end to the API (a few
 *      bounded attempts) and delete the private directory with the key.
 *
 * Orphan bound: ssh is started under coreutils `timeout`, whose limit is the
 * authorized duration plus a short backstop. If this process dies without a
 * chance to stop ssh (SIGKILL, crash), `timeout` still ends the connection
 * at the deadline; certificate expiry alone never ends an established
 * connection. Stop requests go to `timeout`, which forwards them to ssh, and
 * the final SIGKILL goes to their whole process group.
 *
 * Recording (Phase 3): record target output before relaying it. A recording
 * startup or write failure prevents further target access.
 *
 * A separate heartbeat carries operator termination requests. A successful
 * acknowledgement is reported after the SSH process has closed.
 *
 * Not done here: terminal resize forwarding (needs a pty library; ssh -tt
 * uses a default size). If this process is killed with SIGKILL nothing can
 * clean up the key directory or report the end: the API's reconciler ends
 * the row after the deadline (when `timeout` has ended ssh), the
 * second-hop certificate expires within two minutes and works only from
 * the Gateway address, and the open connection ends at the deadline.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Readable, Writable } from 'node:stream';
import type { SessionEndReason } from '../sessions/dto/internal-requests';
import {
  checkGrant,
  endSession,
  heartbeat,
  type ApiEndpoint,
  type EndReport,
  type Grant,
} from './api-client';
import { createEphemeralKey } from './ephemeral-key';
import { SessionRecorder, type RecordingSummary } from './recorder';
import type { ShellConfig } from './shell-config';
import { buildSshArgs } from './ssh-args';

export const DENIED_MESSAGE = 'Access denied.\r\n';
export const UNAVAILABLE_MESSAGE = 'Service unavailable. Try again later.\r\n';
export const FAILED_MESSAGE = 'Session could not be started.\r\n';
export const DEADLINE_MESSAGE =
  '\r\n[gateway] Session time limit reached. Closing the connection.\r\n';
export const RECORDING_UNAVAILABLE_MESSAGE =
  '[gateway] Warning: the session recording could not be saved.\r\n';
export const END_NOT_RECORDED_MESSAGE =
  '[gateway] Warning: the end of this session could not be recorded.\r\n';

export const STOP_GRACE_MS = 3_000;
/** How long after the deadline the surviving `timeout` ends ssh by itself. */
export const BACKSTOP_SECONDS = 5;
const END_ATTEMPTS = 3;
const END_RETRY_MS = 500;
const END_TIMEOUT_MS = 3_000;
export const HEARTBEAT_MS = 2_000;

export interface SessionRequest {
  readonly target: string;
  /** The Unix account of the SSH session (reported by sudo). */
  readonly username: string;
  /** The first-hop certificate line sshd authenticated. */
  readonly certificate: string;
}

export interface TerminalInput extends Readable {
  readonly isTTY?: boolean;
  setRawMode?(mode: boolean): unknown;
}

export interface SignalSource {
  on(signal: NodeJS.Signals, handler: () => void): unknown;
  off(signal: NodeJS.Signals, handler: () => void): unknown;
}

export interface RunnerDeps {
  readonly config: ShellConfig;
  readonly token: string;
  readonly stdin: TerminalInput;
  readonly stdout: Writable;
  readonly stderr: Writable;
  readonly signals: SignalSource;
  /** TERM for the target's terminal (already validated by the caller). */
  readonly term?: string;
  /** Test hooks. */
  readonly stopGraceMs?: number;
  readonly endRetryMs?: number;
  readonly backstopSeconds?: number;
  readonly heartbeatMs?: number;
}

interface RelayOutcome {
  readonly reason: SessionEndReason;
  readonly exitCode: number;
  readonly bytesIn: number;
  readonly bytesOut: number;
}

/** What the relay feeds to the recorder and the command capture. */
interface RelayHooks {
  output(chunk: Buffer): void;
  /** Gives the session control a way to stop the relay. */
  setStopper(stop: (reason: SessionEndReason) => void): void;
}

/** One in-flight heartbeat, with a separate lifetime from end reporting. */
class SessionControl {
  private readonly abort = new AbortController();
  private timer: NodeJS.Timeout | undefined;
  private busy = false;
  private stopper: ((reason: SessionEndReason) => void) | null = null;

  constructor(
    private readonly endpoint: ApiEndpoint,
    private readonly sessionId: string,
    private readonly periodMs: number,
  ) {}

  setStopper(stop: (reason: SessionEndReason) => void): void {
    this.stopper = stop;
  }

  start(): void {
    void this.tick();
    this.timer = setInterval(() => void this.tick(), this.periodMs);
  }

  finish(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.abort.abort();
  }

  private async tick(): Promise<void> {
    if (this.busy || this.abort.signal.aborted) return;
    this.busy = true;
    try {
      const answer = await heartbeat(
        { ...this.endpoint, timeoutMs: this.periodMs * 2 },
        this.sessionId,
        this.abort.signal,
      );
      if (answer.terminate && !this.abort.signal.aborted) {
        this.stopper?.('termination_acknowledged');
      }
    } catch {
      // Retry while the session is open. The SSH deadline still applies.
    } finally {
      this.busy = false;
    }
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Runs one session end to end. Returns the process exit code. */
export async function runGatewaySession(
  request: SessionRequest,
  deps: RunnerDeps,
): Promise<number> {
  const { config } = deps;
  const endpoint: ApiEndpoint = {
    apiPort: config.apiPort,
    token: deps.token,
  };
  let directory: string | null = null;
  let claimed: string | null = null;
  let recorder: SessionRecorder | null = null;
  let control: SessionControl | null = null;
  let outcome: RelayOutcome = {
    reason: 'internal_error',
    exitCode: 1,
    bytesIn: 0,
    bytesOut: 0,
  };
  try {
    directory = await mkdtemp(join(config.runtimeDir, 'gw-session-'));
    const key = await createEphemeralKey(directory, config.sshKeygenPath);
    let answer;
    try {
      answer = await checkGrant(endpoint, {
        certificate: request.certificate,
        username: request.username,
        target: request.target,
        publicKey: key.publicKey.line,
      });
    } catch {
      deps.stderr.write(UNAVAILABLE_MESSAGE);
      return 1;
    }
    if (!answer.allowed) {
      deps.stderr.write(DENIED_MESSAGE);
      return 1;
    }
    const grant = answer.grant;
    // From here on the API holds a LIVE session that must be ended.
    claimed = grant.sessionId;
    // No recording, no session (fail closed, before ssh starts).
    recorder = new SessionRecorder({
      directory: config.recordingDir,
      sessionId: grant.sessionId,
      ...(deps.term !== undefined ? { term: deps.term } : {}),
    });
    control = new SessionControl(
      endpoint,
      grant.sessionId,
      deps.heartbeatMs ?? HEARTBEAT_MS,
    );
    const sessionControl = control;
    const sessionRecorder = recorder;
    const hooks: RelayHooks = {
      output: (chunk) => sessionRecorder.output(chunk),
      setStopper: (stop) => sessionControl.setStopper(stop),
    };
    const certificateFile = join(directory, 'id-cert.pub');
    await writeFile(certificateFile, `${grant.certificate}\n`, {
      flag: 'wx',
      mode: 0o600,
    });
    const args = buildSshArgs({
      hostname: grant.hostname,
      ip: grant.ip,
      port: grant.port,
      loginUser: grant.loginUser,
      sourceAddress: grant.sourceAddress,
      keyFile: key.privateFile,
      certificateFile,
      knownHostsFile: config.knownHostsFile,
    });
    control.start();
    outcome = await relay(config, args, grant, deps, hooks);
    return outcome.exitCode;
  } catch {
    deps.stderr.write(FAILED_MESSAGE);
    return 1;
  } finally {
    control?.finish();
    let summary: RecordingSummary | undefined;
    try {
      summary = recorder?.close();
    } catch {
      deps.stderr.write(RECORDING_UNAVAILABLE_MESSAGE);
    }
    if (claimed !== null) {
      await reportEnd(
        endpoint,
        claimed,
        {
          reason: outcome.reason,
          bytesIn: outcome.bytesIn,
          bytesOut: outcome.bytesOut,
          ...(summary !== undefined ? { recording: summary } : {}),
        },
        deps,
      );
    }
    if (directory !== null) {
      await rm(directory, { recursive: true, force: true }).catch(
        () => undefined,
      );
    }
  }
}

async function reportEnd(
  endpoint: ApiEndpoint,
  sessionId: string,
  report: EndReport,
  deps: RunnerDeps,
): Promise<void> {
  for (let attempt = 1; attempt <= END_ATTEMPTS; attempt += 1) {
    try {
      await endSession(
        { ...endpoint, timeoutMs: END_TIMEOUT_MS },
        sessionId,
        report,
      );
      return;
    } catch {
      if (attempt < END_ATTEMPTS) {
        await sleep(deps.endRetryMs ?? END_RETRY_MS);
      }
    }
  }
  deps.stderr.write(END_NOT_RECORDED_MESSAGE);
}

/** Starts ssh and relays until it ends, for whatever reason. */
function relay(
  config: ShellConfig,
  args: readonly string[],
  grant: Grant,
  deps: RunnerDeps,
  hooks: RelayHooks,
): Promise<RelayOutcome> {
  const { stdin, stdout, stderr, signals } = deps;
  const graceMs = deps.stopGraceMs ?? STOP_GRACE_MS;
  return new Promise((resolve) => {
    let child: ChildProcess;
    const limit =
      grant.remainingSeconds + (deps.backstopSeconds ?? BACKSTOP_SECONDS);
    const killAfter = Math.max(1, Math.ceil(graceMs / 1_000));
    try {
      child = spawn(
        config.timeoutPath,
        [
          '--signal=TERM',
          `--kill-after=${killAfter}`,
          String(limit),
          config.sshPath,
          ...args,
        ],
        {
          shell: false,
          env: {
            PATH: '/usr/bin:/bin',
            LC_ALL: 'C',
            TERM: deps.term ?? 'xterm',
          },
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        },
      );
    } catch {
      resolve({
        reason: 'target_connect_failed',
        exitCode: 1,
        bytesIn: 0,
        bytesOut: 0,
      });
      return;
    }
    let bytesIn = 0;
    let bytesOut = 0;
    let initiated: SessionEndReason | null = null;
    let finished = false;
    let recordingFailed = false;
    let killTimer: NodeJS.Timeout | undefined;
    const rawBefore = stdin.isTTY === true;

    const stop = (reason: SessionEndReason): void => {
      if (finished || initiated !== null) return;
      initiated = reason;
      child.kill('SIGTERM');
      killTimer = setTimeout(killAll, graceMs);
    };
    hooks.setStopper(stop);
    // `timeout` leads its own process group with ssh in it: kill both, so
    // the wrapper's death cannot leave ssh running.
    const killAll = (): void => {
      try {
        if (child.pid === undefined) throw new Error('no pid');
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    };
    const onData = (chunk: Buffer): void => {
      if (initiated !== null || recordingFailed) return;
      bytesIn += chunk.length;
      if (child.stdin?.writable === true && !child.stdin.write(chunk)) {
        stdin.pause();
        child.stdin.once('drain', () => {
          if (!recordingFailed && initiated === null && !finished)
            stdin.resume();
        });
      }
    };
    const onClientGone = (): void => stop('client_disconnect');
    const onHangup = (): void => stop('client_disconnect');
    const onTerminate = (): void => stop('terminated');

    const deadline = setTimeout(() => {
      stdout.write(DEADLINE_MESSAGE);
      stop('deadline');
    }, grant.remainingSeconds * 1_000);

    if (rawBefore) {
      stdin.setRawMode?.(true);
    }
    stdin.on('data', onData);
    stdin.on('end', onClientGone);
    stdin.on('close', onClientGone);
    stdin.on('error', onClientGone);
    stdin.resume();
    signals.on('SIGHUP', onHangup);
    signals.on('SIGTERM', onTerminate);
    signals.on('SIGQUIT', onTerminate);

    child.stdin?.on('error', () => undefined);
    child.stdout?.on('data', (chunk: Buffer) => {
      bytesOut += chunk.length;
      if (recordingFailed) return;
      try {
        hooks.output(chunk);
      } catch {
        recordingFailed = true;
        stdin.pause();
        stderr.write(RECORDING_UNAVAILABLE_MESSAGE);
        stop('internal_error');
        return;
      }
      if (!stdout.write(chunk)) {
        // A slow terminal slows the target down instead of filling memory.
        child.stdout?.pause();
        stdout.once('drain', () => child.stdout?.resume());
      }
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr.write(chunk);
    });

    const finish = (code: number | null, launchFailed: boolean): void => {
      if (finished) return;
      // `timeout` itself could not run ssh (126, 127): same as a failed start.
      const spawnFailed =
        launchFailed || (bytesOut === 0 && (code === 126 || code === 127));
      finished = true;
      clearTimeout(deadline);
      if (killTimer !== undefined) clearTimeout(killTimer);
      stdin.off('data', onData);
      stdin.off('end', onClientGone);
      stdin.off('close', onClientGone);
      stdin.off('error', onClientGone);
      signals.off('SIGHUP', onHangup);
      signals.off('SIGTERM', onTerminate);
      signals.off('SIGQUIT', onTerminate);
      if (rawBefore) {
        stdin.setRawMode?.(false);
      }
      stdin.pause();
      // ssh exits 255 when it cannot connect or authenticate.
      const reason: SessionEndReason =
        initiated ??
        (spawnFailed || (code === 255 && bytesOut === 0)
          ? 'target_connect_failed'
          : 'target_exit');
      resolve({
        reason,
        exitCode: initiated === null && !spawnFailed ? (code ?? 1) : 1,
        bytesIn,
        bytesOut,
      });
    };
    child.on('error', () => finish(null, true));
    child.on('close', (code) => finish(code, false));
  });
}
