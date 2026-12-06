/**
 * The two OpenSSH operations the API performs, both with the system
 * ssh-keygen executable:
 *
 *   signCertificate   ssh-keygen -s <CA public key> -U ...   (CA in ssh-agent)
 *   publishKrl        ssh-keygen -k -u -f <copy of KRL> ...  (then rename)
 *                     under a Gateway-local file lock (flock)
 *
 * Subprocess rules:
 *   - spawn() with an argument array and shell: false; the executable is an
 *     absolute configured path (no PATH lookup). Every argument is a fixed
 *     flag or a server-generated, pattern-checked value; client input never
 *     becomes an argument. The client's public key reaches ssh-keygen only
 *     as a file that holds the canonical, validated key line.
 *   - A minimal environment: the agent socket, LC_ALL=C, TZ=UTC and a fixed
 *     PATH. The API's own environment (database password, JWT and MFA keys)
 *     is NOT passed on.
 *   - stdin is closed (no prompt can block), output is capped, and a timeout
 *     kills the process (SIGKILL).
 *   - Inputs and outputs live in a private temporary directory (mkdtemp,
 *     mode 0700, files created exclusively with mode 0600), removed on every
 *     path. ssh-keygen's own messages are never logged or returned.
 *
 * The CA public key given to ssh-keygen is written from the validated
 * configuration, so a changed file on disk cannot switch the CA. The CA
 * private key is never read: signing goes through the agent (-U).
 */
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import {
  mkdtemp,
  open,
  readFile,
  rename,
  rm,
  writeFile,
  type FileHandle,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import type { CertificateConfig } from './certificate-config';
import {
  FIRST_HOP_PROFILE,
  epochSeconds,
  type SigningProfile,
  type Validity,
} from './certificate-profile';
import {
  MAX_CERTIFICATE_LINE_LENGTH,
  verifyIssuedCertificate,
} from './ssh-certificate';
import type { SshPublicKey } from './ssh-public-key';

export const SSH_KEYGEN_TIMEOUT_MS = 5_000;
const MAX_OUTPUT_BYTES = 64 * 1024;
const MAX_KRL_BYTES = 16 * 1024 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A signing or KRL step failed. The stage is fixed text, never output. */
export class SshKeygenError extends Error {
  constructor(readonly stage: string) {
    super(`ssh-keygen ${stage} failed`);
    this.name = 'SshKeygenError';
  }
}

interface RunResult {
  readonly code: number | null;
  readonly stdout: string;
}

/** Runs ssh-keygen once: no shell, closed stdin, capped output, timeout. */
export function runSshKeygen(
  executable: string,
  args: readonly string[],
  env: Readonly<Record<string, string>>,
  timeoutMs = SSH_KEYGEN_TIMEOUT_MS,
): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let size = 0;
    const chunks: Buffer[] = [];
    const child = spawn(executable, [...args], {
      shell: false,
      env: { ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const finish = (error: Error | null, result?: RunResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error !== null || result === undefined) {
        child.kill('SIGKILL');
        reject(error ?? new SshKeygenError('run'));
      } else {
        resolve(result);
      }
    };
    const timer = setTimeout(
      () => finish(new SshKeygenError('timeout')),
      timeoutMs,
    );
    const count = (chunk: Buffer): void => {
      size += chunk.length;
      if (size > MAX_OUTPUT_BYTES) {
        finish(new SshKeygenError('output limit'));
      }
    };
    child.stdout.on('data', (chunk: Buffer) => {
      count(chunk);
      if (!settled) chunks.push(chunk);
    });
    // stderr is drained and counted, never kept: it may name local paths.
    child.stderr.on('data', count);
    child.on('error', () => finish(new SshKeygenError('start')));
    child.on('close', (code) =>
      finish(null, { code, stdout: Buffer.concat(chunks).toString('utf8') }),
    );
  });
}

function childEnv(config: CertificateConfig): Record<string, string> {
  return {
    SSH_AUTH_SOCK: config.agentSocket,
    LC_ALL: 'C',
    TZ: 'UTC',
    PATH: '/usr/bin:/bin',
  };
}

async function withPrivateDir<T>(
  prefix: string,
  work: (dir: string) => Promise<T>,
): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  try {
    return await work(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function writePrivate(file: string, content: string): Promise<void> {
  await writeFile(file, content, { flag: 'wx', mode: 0o600 });
}

export interface SignRequest {
  readonly subject: SshPublicKey;
  readonly serial: bigint;
  readonly keyId: string;
  readonly principal: string;
  readonly validity: Validity;
  /** Defaults to the first-hop profile (client to Gateway). */
  readonly profile?: SigningProfile;
}

/**
 * Signs the subject key through the CA agent and verifies the result
 * completely (fields and CA signature) before returning it.
 * @returns the canonical certificate line ("ssh-ed25519-cert-v01@... <b64>")
 */
export async function signCertificate(
  config: CertificateConfig,
  request: SignRequest,
): Promise<string> {
  const profile = request.profile ?? FIRST_HOP_PROFILE;
  // Defence in depth: these are server-generated, but never let anything
  // that could look like a flag reach the argument list.
  if (
    !UUID.test(request.keyId) ||
    !profile.principalAllowed(request.principal) ||
    request.serial <= 0n ||
    request.serial >= 1n << 63n
  ) {
    throw new SshKeygenError('arguments');
  }
  const validAfter = epochSeconds(request.validity.validFrom);
  const validBefore = epochSeconds(request.validity.validUntil);
  if (validBefore <= validAfter) {
    throw new SshKeygenError('arguments');
  }
  return withPrivateDir('zt-sign-', async (dir) => {
    const caFile = join(dir, 'ca.pub');
    const keyFile = join(dir, 'subject.pub');
    await writePrivate(caFile, `${config.ca.line}\n`);
    await writePrivate(keyFile, `${request.subject.line}\n`);
    const args = [
      '-q',
      '-s',
      caFile,
      '-U',
      '-I',
      request.keyId,
      '-n',
      request.principal,
      '-V',
      `0x${validAfter.toString(16)}:0x${validBefore.toString(16)}`,
      '-z',
      request.serial.toString(10),
      ...profile.optionArgs.flatMap((option) => ['-O', option]),
      keyFile,
    ];
    const result = await runSshKeygen(
      config.sshKeygenPath,
      args,
      childEnv(config),
    );
    if (result.code !== 0) {
      throw new SshKeygenError('sign');
    }
    let line: string;
    try {
      const bytes = await readFile(join(dir, 'subject-cert.pub'));
      if (bytes.length > MAX_CERTIFICATE_LINE_LENGTH) {
        throw new SshKeygenError('certificate size');
      }
      line = bytes.toString('utf8');
    } catch (error: unknown) {
      if (error instanceof SshKeygenError) throw error;
      throw new SshKeygenError('read certificate');
    }
    return verifyIssuedCertificate(line, {
      ca: config.ca,
      subject: request.subject,
      serial: request.serial,
      keyId: request.keyId,
      principals: [request.principal],
      validAfter,
      validBefore,
      criticalOptions: profile.criticalOptions,
      extensions: profile.extensions,
    });
  });
}

/**
 * Parses `ssh-keygen -Q -l` output: the serials (and serial ranges) listed
 * under the given CA fingerprint.
 */
export function krlSerialsForCa(
  listing: string,
  caFingerprint: string,
): { has(serial: bigint): boolean } {
  const ranges = krlSerialRanges(listing, caFingerprint);
  return {
    has: (s: bigint) => ranges.some(([low, high]) => s >= low && s <= high),
  };
}

/** The serial ranges (inclusive) listed under the given CA fingerprint. */
export function krlSerialRanges(
  listing: string,
  caFingerprint: string,
): (readonly [bigint, bigint])[] {
  const ranges: (readonly [bigint, bigint])[] = [];
  let inCa = false;
  for (const raw of listing.split('\n')) {
    const line = raw.trim();
    const ca = /^# CA key \S+ (SHA256:[A-Za-z0-9+/]{43})$/.exec(line);
    if (ca !== null) {
      inCa = ca[1] === caFingerprint;
      continue;
    }
    if (line.startsWith('# CA key') || line.startsWith('# Wildcard CA key')) {
      inCa = false;
      continue;
    }
    const serial = /^serial: ([0-9]{1,20})(?:-([0-9]{1,20}))?$/.exec(line);
    if (inCa && serial?.[1] !== undefined) {
      const low = BigInt(serial[1]);
      ranges.push([low, serial[2] === undefined ? low : BigInt(serial[2])]);
    }
  }
  return ranges;
}

/** Fixed path of util-linux flock(1), used only to take the KRL lock. */
export const FLOCK_PATH = '/usr/bin/flock';

/** Longest wait for the KRL lock before failing closed. */
export const KRL_LOCK_WAIT_SECONDS = 5;

/** What publishKrl did: the KRL already listed every serial, or was updated. */
export type KrlOutcome = 'verified' | 'updated';

export interface KrlOptions {
  /** Lock wait in whole seconds (tests use a short wait). */
  readonly lockWaitSeconds?: number;
}

/** The lock file next to the KRL. It is never renamed or removed. */
export function krlLockFile(krlFile: string): string {
  return `${krlFile}.lock`;
}

/**
 * Runs `work` while this process holds an exclusive kernel lock (flock(2))
 * on the KRL lock file.
 *
 * The API opens the lock file itself, and flock(1) only takes the lock on
 * that inherited descriptor (`flock --exclusive --wait N 3`) and exits. A
 * flock lock belongs to the open file description, so it stays held by the
 * API process until the API closes its descriptor. It does not depend on
 * any database connection, and it cannot be lost while the process is
 * alive. If the process dies, the kernel releases it, and the unfinished
 * publication dies with the process. Every API process and every request
 * opens its own description, so all KRL writers on the Gateway are
 * serialized. ssh-keygen children do not inherit the descriptor (Node opens
 * files close-on-exec and passes only stdio).
 */
async function withKrlLock<T>(
  config: CertificateConfig,
  waitSeconds: number,
  work: () => Promise<T>,
): Promise<T> {
  if (!Number.isInteger(waitSeconds) || waitSeconds < 0 || waitSeconds > 60) {
    throw new SshKeygenError('krl lock');
  }
  let handle: FileHandle;
  try {
    handle = await open(
      krlLockFile(config.krlFile),
      constants.O_WRONLY | constants.O_CREAT | constants.O_NOFOLLOW,
      0o600,
    );
  } catch {
    throw new SshKeygenError('krl lock');
  }
  try {
    const code = await runLockHelper(handle.fd, waitSeconds);
    if (code !== 0) {
      throw new SshKeygenError('krl lock');
    }
    return await work();
  } finally {
    // Closing the only descriptor of the description releases the lock.
    await handle.close();
  }
}

/** flock(1) on descriptor 3 (the lock file); no shell, minimal env. */
function runLockHelper(fd: number, waitSeconds: number): Promise<number> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const child = spawn(
      FLOCK_PATH,
      ['--exclusive', '--wait', String(waitSeconds), '3'],
      {
        shell: false,
        env: { LC_ALL: 'C', PATH: '/usr/bin:/bin' },
        stdio: ['ignore', 'ignore', 'ignore', fd],
        windowsHide: true,
      },
    );
    const timer = setTimeout(
      () => {
        if (settled) return;
        settled = true;
        child.kill('SIGKILL');
        reject(new SshKeygenError('krl lock'));
      },
      (waitSeconds + 2) * 1000,
    );
    child.on('error', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new SshKeygenError('krl lock'));
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(code ?? -1);
    });
  });
}

/** fsync of a file or directory; a failure is reported, never ignored. */
async function syncPath(path: string, stage: string): Promise<void> {
  try {
    const handle = await open(path, 'r');
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    throw new SshKeygenError(stage);
  }
}

/**
 * Makes sure the published KRL lists every given serial of the configured
 * CA. Adding is the only change it can make: entries are never removed.
 *
 * Everything below runs while the Gateway-local KRL lock is held
 * (withKrlLock), so two writers can never interleave: each one reads the
 * KRL that the previous one published.
 *   1. Read the CURRENT KRL. It must exist and be a valid KRL: a missing or
 *      corrupt file fails closed and is never replaced by a new one.
 *   2. Copy it to a temporary file in the same directory and list it
 *      (`ssh-keygen -Q -l`). If every serial is already listed, nothing is
 *      written ('verified'); the KRL and its directory are still fsynced.
 *   3. Otherwise `ssh-keygen -k -u` merges the missing serials into the
 *      copy (every existing entry is kept, other CAs included), and the copy
 *      is listed again: every serial must be present, or nothing is
 *      published.
 *   4. fsync the copy, rename it over the KRL (atomic on one file system),
 *      then fsync the directory ('updated'). sshd sees the old or the new
 *      file, never a partial one.
 * Any failure throws SshKeygenError. A failure before the rename leaves the
 * published KRL unchanged. A directory fsync failure after the rename is
 * also reported (stage 'krl sync'), because the update may not survive a
 * power loss; the caller treats it as "not published" and a later call
 * verifies the KRL again.
 */
export async function publishKrl(
  config: CertificateConfig,
  serials: readonly bigint[],
  options: KrlOptions = {},
): Promise<KrlOutcome> {
  if (
    serials.length === 0 ||
    serials.some((serial) => serial <= 0n || serial >= 1n << 63n)
  ) {
    throw new SshKeygenError('krl arguments');
  }
  const unique = [...new Set(serials)];
  return withKrlLock(
    config,
    options.lockWaitSeconds ?? KRL_LOCK_WAIT_SECONDS,
    () => mergeIntoKrl(config, unique),
  );
}

/** `ssh-keygen -Q -l`: the KRL's listing; fails for a missing or bad KRL. */
async function listKrlText(
  config: CertificateConfig,
  file: string,
  env: Record<string, string>,
): Promise<string> {
  const listing = await runSshKeygen(
    config.sshKeygenPath,
    ['-Q', '-l', '-f', file],
    env,
  );
  if (listing.code !== 0) {
    throw new SshKeygenError('krl list');
  }
  return listing.stdout;
}

async function listKrl(
  config: CertificateConfig,
  file: string,
  env: Record<string, string>,
): Promise<{ has(serial: bigint): boolean }> {
  return krlSerialsForCa(
    await listKrlText(config, file, env),
    config.ca.fingerprint,
  );
}

/** Steps 1 to 4 of publishKrl. Call only while holding the KRL lock. */
async function mergeIntoKrl(
  config: CertificateConfig,
  serials: readonly bigint[],
): Promise<KrlOutcome> {
  let current: Buffer;
  try {
    current = await readFile(config.krlFile);
  } catch {
    throw new SshKeygenError('krl read');
  }
  if (current.length > MAX_KRL_BYTES) {
    throw new SshKeygenError('krl size');
  }
  const directory = dirname(config.krlFile);
  const staged = join(
    directory,
    `.${basename(config.krlFile)}.${randomBytes(8).toString('hex')}.tmp`,
  );
  let outcome: KrlOutcome;
  try {
    // The KRL is public data; sshd (root) reads it. 0644 like the original.
    await writeFile(staged, current, { flag: 'wx', mode: 0o644 });
    outcome = await withPrivateDir('zt-krl-', async (dir) => {
      const env = childEnv(config);
      const before = await listKrl(config, staged, env);
      const missing = serials.filter((serial) => !before.has(serial));
      if (missing.length === 0) {
        return 'verified';
      }
      const caFile = join(dir, 'ca.pub');
      const specFile = join(dir, 'revoke.spec');
      await writePrivate(caFile, `${config.ca.line}\n`);
      await writePrivate(
        specFile,
        missing.map((serial) => `serial: ${serial.toString(10)}\n`).join(''),
      );
      const update = await runSshKeygen(
        config.sshKeygenPath,
        ['-q', '-k', '-u', '-f', staged, '-s', caFile, specFile],
        env,
      );
      if (update.code !== 0) {
        throw new SshKeygenError('krl update');
      }
      const after = await listKrl(config, staged, env);
      if (!serials.every((serial) => after.has(serial))) {
        throw new SshKeygenError('krl verify');
      }
      return 'updated';
    });
    if (outcome === 'updated') {
      await syncPath(staged, 'krl sync');
      await rename(staged, config.krlFile);
    } else {
      await syncPath(config.krlFile, 'krl sync');
    }
  } catch (error: unknown) {
    if (error instanceof SshKeygenError) throw error;
    throw new SshKeygenError('krl publish');
  } finally {
    await rm(staged, { force: true });
  }
  await syncPath(directory, 'krl sync');
  return outcome;
}

// ---------------------------------------------------------------------
// Manual KRL recovery (operator procedure, see README "KRL recovery").
//
// A stale KRL (for example an older copy restored from a backup) can be
// missing revocations that were already acknowledged. It must NEVER be put
// at SSH_KRL_FILE as it is. Recovery has two steps, both under the same
// KRL lock as the API:
//
//   lockdownKrl   base KRL + the user CA public key itself as a revoked key.
//                 sshd then refuses EVERY certificate of this CA (KRLs revoke
//                 a CA key for all its certificates), while plain keys and
//                 other CAs are unaffected, so maintenance access stays.
//   reconcileKrl  only from the locked-down state: base KRL + every serial
//                 of this CA from the current (locked-down) KRL, extra
//                 trusted KRLs and the database's committed revocations,
//                 plus certificates named by unknown-COMMIT events. It is
//                 installed only after it is verified complete, without the
//                 CA key entry, and fsynced. Until then the lockdown stays.
// ---------------------------------------------------------------------

/** A recovery step was refused; the KRL was not changed. */
export class KrlRecoveryError extends Error {
  constructor(readonly reason: string) {
    super(`KRL recovery refused: ${reason}`);
    this.name = 'KrlRecoveryError';
  }
}

export type SerialRange = readonly [bigint, bigint];

/** Whether the CA key itself is revoked in the KRL (= lockdown active). */
async function caKeyRevoked(
  config: CertificateConfig,
  krlFile: string,
  caFile: string,
  env: Record<string, string>,
): Promise<boolean> {
  const result = await runSshKeygen(
    config.sshKeygenPath,
    ['-Q', '-f', krlFile, caFile],
    env,
  );
  if (result.code === 1 && result.stdout.includes('REVOKED')) return true;
  if (result.code === 0 && result.stdout.includes(': ok')) return false;
  throw new SshKeygenError('krl query');
}

function rangesCovered(
  wanted: readonly SerialRange[],
  have: readonly SerialRange[],
): boolean {
  return wanted.every(([low, high]) =>
    have.some(([a, b]) => a <= low && high <= b),
  );
}

function rangeSpec(ranges: readonly SerialRange[]): string {
  return ranges
    .map(([low, high]) =>
      low === high ? `serial: ${low}\n` : `serial: ${low}-${high}\n`,
    )
    .join('');
}

async function readTrustedKrl(file: string): Promise<Buffer> {
  let bytes: Buffer;
  try {
    bytes = await readFile(file);
  } catch {
    throw new KrlRecoveryError('a trusted KRL file cannot be read');
  }
  if (bytes.length > MAX_KRL_BYTES) {
    throw new KrlRecoveryError('a trusted KRL file is too large');
  }
  return bytes;
}

/**
 * Builds a new KRL from `base` plus `spec` in a staged file next to the
 * KRL and lets `verify` check it. Returns the staged path (the caller
 * installs it with commitStaged and removes it). Call only under the lock.
 */
async function buildStaged(
  config: CertificateConfig,
  base: Buffer,
  spec: string,
  verify: (
    staged: string,
    caFile: string,
    env: Record<string, string>,
  ) => Promise<void>,
): Promise<string> {
  const staged = join(
    dirname(config.krlFile),
    `.${basename(config.krlFile)}.${randomBytes(8).toString('hex')}.tmp`,
  );
  try {
    await writeFile(staged, base, { flag: 'wx', mode: 0o644 });
    await withPrivateDir('zt-krl-', async (dir) => {
      const env = childEnv(config);
      const caFile = join(dir, 'ca.pub');
      await writePrivate(caFile, `${config.ca.line}\n`);
      await listKrlText(config, staged, env);
      if (spec !== '') {
        const specFile = join(dir, 'recovery.spec');
        await writePrivate(specFile, spec);
        const update = await runSshKeygen(
          config.sshKeygenPath,
          ['-q', '-k', '-u', '-f', staged, '-s', caFile, specFile],
          env,
        );
        if (update.code !== 0) {
          throw new SshKeygenError('krl update');
        }
      }
      await verify(staged, caFile, env);
    });
    return staged;
  } catch (error: unknown) {
    await rm(staged, { force: true });
    if (error instanceof SshKeygenError || error instanceof KrlRecoveryError) {
      throw error;
    }
    throw new SshKeygenError('krl publish');
  }
}

/**
 * fsync the staged file, rename it over the KRL, fsync the directory.
 * Stage 'krl sync': failed BEFORE the rename (the KRL is unchanged).
 * Stage 'krl dir sync': the rename is done (sshd already reads the new
 * file) but the directory fsync failed, so it may not survive a power loss.
 */
async function commitStaged(
  config: CertificateConfig,
  staged: string,
): Promise<void> {
  await syncPath(staged, 'krl sync');
  try {
    await rename(staged, config.krlFile);
  } catch {
    throw new SshKeygenError('krl sync');
  }
  await syncPath(dirname(config.krlFile), 'krl dir sync');
}

function isDirSyncFailure(error: unknown): boolean {
  return error instanceof SshKeygenError && error.stage === 'krl dir sync';
}

/** This CA's serial ranges in a KRL file, or null if it is not a KRL. */
async function serialRangesOf(
  config: CertificateConfig,
  file: string,
): Promise<SerialRange[] | null> {
  try {
    const text = await listKrlText(config, file, childEnv(config));
    return krlSerialRanges(text, config.ca.fingerprint);
  } catch {
    return null;
  }
}

/**
 * Step 1: disables certificate authentication for this CA by installing
 * `base` (default: the current KRL) with the CA key revoked. Every serial
 * entry of this CA that the current KRL still holds (if it is a valid KRL)
 * is merged in, so nothing already published is lost.
 */
export async function lockdownKrl(
  config: CertificateConfig,
  baseFile: string = config.krlFile,
  options: KrlOptions = {},
): Promise<void> {
  await withKrlLock(
    config,
    options.lockWaitSeconds ?? KRL_LOCK_WAIT_SECONDS,
    async () => {
      const base = await readTrustedKrl(baseFile);
      const live = await serialRangesOf(config, config.krlFile);
      const keep = live ?? [];
      const spec = `${rangeSpec(keep)}key: ${config.ca.line}\n`;
      const staged = await buildStaged(
        config,
        base,
        spec,
        async (file, caFile, env) => {
          const text = await listKrlText(config, file, env);
          if (
            !rangesCovered(
              keep,
              krlSerialRanges(text, config.ca.fingerprint),
            ) ||
            !(await caKeyRevoked(config, file, caFile, env))
          ) {
            throw new SshKeygenError('krl verify');
          }
        },
      );
      try {
        // A 'krl dir sync' failure means the lockdown IS in place (sshd
        // reads it) but may not be durable: the operator runs it again.
        await commitStaged(config, staged);
      } finally {
        await rm(staged, { force: true });
      }
    },
  );
}

export interface ReconcileInput {
  /** The trusted KRL to rebuild from (it must not be in lockdown). */
  readonly baseFile: string;
  /** Further trusted KRLs whose serial entries of this CA are merged. */
  readonly includeFiles?: readonly string[];
  /**
   * Runs while the KRL lock is held: the serials that must be revoked
   * (committed revocations and unknown-COMMIT certificates). It may also
   * refuse (throw) after seeing the KRL serial ranges already collected.
   */
  readonly collect: (
    krlRanges: readonly SerialRange[],
  ) => Promise<readonly bigint[]>;
}

export interface ReconcileSummary {
  readonly serials: number;
  readonly krlRanges: number;
}

/**
 * Step 2: re-enables certificate authentication with a complete KRL. Runs
 * only while the current KRL is in lockdown; a refusal or failure leaves the
 * lockdown in place.
 */
export async function reconcileKrl(
  config: CertificateConfig,
  input: ReconcileInput,
  options: KrlOptions = {},
): Promise<ReconcileSummary> {
  return withKrlLock(
    config,
    options.lockWaitSeconds ?? KRL_LOCK_WAIT_SECONDS,
    async () => {
      const env = childEnv(config);
      const locked = await withPrivateDir('zt-krl-', async (dir) => {
        const caFile = join(dir, 'ca.pub');
        await writePrivate(caFile, `${config.ca.line}\n`);
        await listKrlText(config, config.krlFile, env).catch(() => {
          throw new KrlRecoveryError('the current KRL is missing or invalid');
        });
        return caKeyRevoked(config, config.krlFile, caFile, env);
      });
      if (!locked) {
        throw new KrlRecoveryError(
          'certificate authentication is not locked down; run lockdown first',
        );
      }
      const ranges: SerialRange[] = [
        ...((await serialRangesOf(config, config.krlFile)) ?? []),
      ];
      for (const file of input.includeFiles ?? []) {
        const extra = await serialRangesOf(config, file);
        if (extra === null) {
          throw new KrlRecoveryError('an included KRL is missing or invalid');
        }
        ranges.push(...extra);
      }
      const serials = [...new Set(await input.collect(ranges))];
      if (serials.some((s) => s <= 0n || s >= 1n << 63n)) {
        throw new SshKeygenError('krl arguments');
      }
      const base = await readTrustedKrl(input.baseFile);
      const wanted: SerialRange[] = [
        ...ranges,
        ...serials.map((s): SerialRange => [s, s]),
      ];
      const complete = (text: string): void => {
        if (
          !rangesCovered(wanted, krlSerialRanges(text, config.ca.fingerprint))
        ) {
          throw new SshKeygenError('krl verify');
        }
      };
      // U: the reconciled KRL (certificates accepted again).
      const unlocked = await buildStaged(
        config,
        base,
        rangeSpec(wanted),
        async (file, caFile, env) => {
          if (await caKeyRevoked(config, file, caFile, env)) {
            throw new KrlRecoveryError(
              'the base KRL is itself locked down; use the trusted KRL from before the lockdown',
            );
          }
          complete(await listKrlText(config, file, env));
        },
      );
      const verifyLocked = async (
        file: string,
        caFile: string,
        env: Record<string, string>,
      ): Promise<void> => {
        if (!(await caKeyRevoked(config, file, caFile, env))) {
          throw new SshKeygenError('krl verify');
        }
        complete(await listKrlText(config, file, env));
      };
      const lockSpec = `key: ${config.ca.line}\n`;
      const staged: string[] = [unlocked];
      try {
        // L: the same complete content, still locked down.
        const unlockedBytes = await readFile(unlocked);
        const locked = await buildStaged(
          config,
          unlockedBytes,
          lockSpec,
          verifyLocked,
        );
        staged.push(locked);
        const lockedBytes = await readFile(locked);
        // 1. Install L durably. Any failure: still locked down.
        await commitStaged(config, locked);
        // 2. Install U: the only step that allows certificates again.
        try {
          await commitStaged(config, unlocked);
        } catch (error: unknown) {
          if (!isDirSyncFailure(error)) {
            throw error; // U was not renamed: L (locked) is in place.
          }
          // U is visible to sshd but not known to be durable: put the
          // complete locked-down KRL back at once.
          try {
            const relock = await buildStaged(
              config,
              lockedBytes,
              '',
              verifyLocked,
            );
            staged.push(relock);
            await commitStaged(config, relock);
          } catch {
            throw new KrlRecoveryError(
              'directory fsync failed after the reconciled KRL was installed, and the lockdown could not be restored durably; keep users away from Gateway SSH and run lockdown, then reconcile again',
            );
          }
          throw new KrlRecoveryError(
            'directory fsync failed after the reconciled KRL was installed; the complete lockdown KRL was put back, certificate authentication stays disabled; run reconcile again',
          );
        }
      } finally {
        for (const file of staged) {
          await rm(file, { force: true });
        }
      }
      return { serials: serials.length, krlRanges: ranges.length };
    },
  );
}
