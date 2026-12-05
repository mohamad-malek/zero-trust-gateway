/**
 * Harness for authentication tests against the REAL local test database
 * (zt_test, runtime role sna12_app, verified TLS) with a MOCKED directory.
 *
 * - The application is the real AppModule with the shared configureApp();
 *   only four providers are replaced: the LDAP client factory (an
 *   in-memory fake directory), the clock (controllable TOTP time), the
 *   source-throttle limits (raised, except where a test needs them) and the
 *   401 response pacing (off, except where a test needs it).
 * - Database state, locking, transactions, constraints, triggers and the
 *   audit hash chain are all real.
 * - Directory behaviour is simulated. These tests are NOT evidence of live
 *   FreeIPA integration.
 */
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import type { LoggerService } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  InvalidCredentialsError,
  type SearchOptions,
  type SearchResult,
} from 'ldapts';
import request from 'supertest';
import { AppModule } from '../../../src/app.module';
import { configureApp } from '../../../src/bootstrap';
import type { LdapConfig } from '../../../src/auth/auth-config';
import {
  ATTEMPT_LOCK_NAMESPACE,
  ATTEMPT_LOCK_OPTIONS,
  attemptLockKey,
  DEFAULT_ATTEMPT_LOCK_OPTIONS,
  type AttemptLockOptions,
} from '../../../src/auth/attempt-lock';
import { AUTH_CLOCK, type Clock } from '../../../src/auth/clock';
import {
  FAILURE_PACING,
  type FailurePacingOptions,
} from '../../../src/auth/failure-pacing';
import {
  LDAP_CLIENT_FACTORY,
  type LdapClientFactory,
  type LdapClientLike,
} from '../../../src/auth/ldap/ldap-directory';
import { MfaSecretCipher } from '../../../src/auth/mfa/mfa-secret-cipher';
import { generateTotpSecret, totpAt } from '../../../src/auth/mfa/totp';
import {
  SOURCE_THROTTLE_OPTIONS,
  type SourceThrottleOptions,
} from '../../../src/auth/throttle/source-throttle';
import { createPrismaClient } from '../../../src/database/database-client';
import { runSeed } from '../../../src/database/seed';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  authTestEnv,
  TEST_LDAP_USER_BASE_DN,
} from '../../support/auth-test-env';
import { API_DIR, appConfig, loadTestEnv } from '../db-test-env';

loadTestEnv();

/** Keys fixed for the whole test file, so a "restarted" app can read state. */
export const KEYS = {
  jwt: randomBytes(32),
  mfa: randomBytes(32),
};
const SERVICE_PASSWORD = randomBytes(18).toString('base64url');

export const cipher = new MfaSecretCipher(KEYS.mfa, 1);

// ----------------------------------------------------------------------
// Fake directory
// ----------------------------------------------------------------------

export interface DirectoryUser {
  uid: string;
  password: string;
  ipaUniqueId: string;
  disabled?: boolean;
}

export class FakeDirectory {
  users: DirectoryUser[] = [];
  available = true;
  /** DNs used in bind operations (service and user binds). */
  binds: string[] = [];
  openSessions = 0;
  /** Delay before a USER bind answers (makes requests overlap). */
  userBindDelayMs = 0;
  /** Per-bind delay by submitted password (overrides userBindDelayMs). */
  userBindDelayFor: ((password: string) => number) | undefined;
  /** USER binds fail with a transport error (directory lost mid-session). */
  failUserBinds = false;
  /** Called when a user bind starts (before its delay). */
  onUserBind: ((dn: string) => void) | undefined;
  /**
   * User binds whose answer the client stopped waiting for because the
   * connection was closed (unbind) while they were pending. Like ldapts, a
   * pending operation is rejected when its connection closes. The fake
   * "server" still finishes the bind, as a real directory might.
   */
  cancelledUserBinds = 0;
  /** User binds in progress, and the most ever in progress, per DN. */
  private readonly inFlight = new Map<string, number>();
  private readonly peak = new Map<string, number>();

  /** Most password checks ever running AT THE SAME TIME for one user. */
  peakConcurrentUserBinds(uid: string): number {
    return this.peak.get(`uid=${uid},${TEST_LDAP_USER_BASE_DN}`) ?? 0;
  }

  add(user: DirectoryUser): DirectoryUser {
    this.users.push(user);
    return user;
  }

  userBinds(uid: string): number {
    return this.binds.filter(
      (dn) => dn === `uid=${uid},${TEST_LDAP_USER_BASE_DN}`,
    ).length;
  }

  /** All binds other than the service account's. */
  allUserBinds(serviceDn: string): string[] {
    return this.binds.filter((dn) => dn !== serviceDn);
  }

  readonly factory: LdapClientFactory = (
    config: LdapConfig,
  ): LdapClientLike => {
    let open = false;
    const pending = new Set<(error: Error) => void>();
    const unavailable = (): Promise<never> =>
      Promise.reject(new Error('ECONNREFUSED'));
    return {
      bind: (dn: string, password: string): Promise<void> => {
        if (!this.available) return unavailable();
        if (!open) {
          open = true;
          this.openSessions += 1;
        }
        this.binds.push(dn);
        if (dn === config.bindDn) {
          return password === config.bindPassword
            ? Promise.resolve()
            : Promise.reject(new InvalidCredentialsError());
        }
        // Like a real server (RFC 4513 unauthenticated bind): a DN with an
        // EMPTY password "succeeds" without checking anything. The
        // application must never send one.
        if (password === '') {
          return Promise.resolve();
        }
        this.onUserBind?.(dn);
        const running = (this.inFlight.get(dn) ?? 0) + 1;
        this.inFlight.set(dn, running);
        this.peak.set(dn, Math.max(this.peak.get(dn) ?? 0, running));
        const answer = async (): Promise<void> => {
          try {
            const delay =
              this.userBindDelayFor?.(password) ?? this.userBindDelayMs;
            if (delay > 0) {
              await sleep(delay);
            }
            if (this.failUserBinds) {
              throw new Error('ECONNRESET');
            }
            const user = this.users.find(
              (u) => `uid=${u.uid},${config.userBaseDn}` === dn && !u.disabled,
            );
            if (user === undefined || user.password !== password) {
              throw new InvalidCredentialsError();
            }
          } finally {
            this.inFlight.set(dn, (this.inFlight.get(dn) ?? 1) - 1);
          }
        };
        let cancel: (error: Error) => void = () => undefined;
        const cancelled = new Promise<never>((_resolve, reject) => {
          cancel = reject;
        });
        pending.add(cancel);
        return Promise.race([answer(), cancelled]).finally(() =>
          pending.delete(cancel),
        );
      },
      searchPaginated: (
        base: string,
        options: SearchOptions,
      ): AsyncGenerator<SearchResult> => {
        if (!this.available) {
          // eslint-disable-next-line require-yield
          return (async function* (): AsyncGenerator<SearchResult> {
            await unavailable();
          })();
        }
        const filter = String(options.filter);
        const match = /\(uid=([^)]*)\)/.exec(filter);
        const uid = (match?.[1] ?? '').replace(
          /\\([0-9a-f]{2})/gi,
          (_m, hex: string) => String.fromCharCode(parseInt(hex, 16)),
        );
        const found = this.users.filter(
          (u) => u.uid === uid && base === config.userBaseDn,
        );
        const entries = found.map((u) => ({
          dn: `uid=${u.uid},${config.userBaseDn}`,
          ipaUniqueID: u.ipaUniqueId,
          ...(u.disabled ? { nsAccountLock: 'TRUE' } : {}),
        }));
        const paged = options.paged;
        const size =
          typeof paged === 'object' && paged.pageSize ? paged.pageSize : 100;
        // Like a server honouring the paged results control.
        return (async function* (): AsyncGenerator<SearchResult> {
          let offset = 0;
          do {
            yield await Promise.resolve({
              searchEntries: entries.slice(offset, offset + size),
              searchReferences: [],
            });
            offset += size;
          } while (offset < entries.length);
        })();
      },
      unbind: (): Promise<void> => {
        for (const cancel of pending) {
          this.cancelledUserBinds += 1;
          cancel(new Error('Connection closed'));
        }
        pending.clear();
        if (open) {
          open = false;
          this.openSessions -= 1;
        }
        return Promise.resolve();
      },
    };
  };
}

// ----------------------------------------------------------------------
// Clock, app and database access
// ----------------------------------------------------------------------

export class TestClock implements Clock {
  constructor(public current: number) {}
  nowMs(): number {
    return this.current;
  }
  advance(ms: number): void {
    this.current += ms;
  }
}

/** Start in the middle of a 30 s step so ±1-step tests are unambiguous. */
export function newClock(): TestClock {
  return new TestClock(Math.floor(Date.now() / 30_000) * 30_000 + 15_000);
}

export interface AuthApp {
  readonly app: NestExpressApplication;
  readonly http: ReturnType<typeof request>;
  close(): Promise<void>;
}

export interface StartOptions {
  readonly pacing?: FailurePacingOptions;
  /** Captures application log output (default: logging off). */
  readonly logger?: LoggerService;
  /** Attempt-lock settings (default: the production defaults). */
  readonly attemptLock?: Partial<AttemptLockOptions>;
}

export async function startAuthApp(
  directory: FakeDirectory,
  clock: Clock,
  throttle: Partial<SourceThrottleOptions> = {},
  options: StartOptions = {},
): Promise<AuthApp> {
  Object.assign(
    process.env,
    authTestEnv({
      LDAP_BIND_PASSWORD: SERVICE_PASSWORD,
      AUTH_JWT_SIGNING_KEY: KEYS.jwt.toString('base64'),
      AUTH_MFA_ENCRYPTION_KEY: KEYS.mfa.toString('base64'),
    }),
  );
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(LDAP_CLIENT_FACTORY)
    .useValue(directory.factory)
    .overrideProvider(AUTH_CLOCK)
    .useValue(clock)
    .overrideProvider(SOURCE_THROTTLE_OPTIONS)
    .useValue({
      maxAttempts: 1_000_000,
      windowMs: 60_000,
      maxSources: 10_000,
      ...throttle,
    })
    .overrideProvider(FAILURE_PACING)
    .useValue(options.pacing ?? { minFailureMs: 0 })
    .overrideProvider(ATTEMPT_LOCK_OPTIONS)
    .useValue({ ...DEFAULT_ATTEMPT_LOCK_OPTIONS, ...options.attemptLock })
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>({
    bodyParser: false,
    logger: options.logger ?? false,
    abortOnError: false,
  });
  configureApp(app);
  await app.listen(0, '127.0.0.1');
  const { port } = app.getHttpServer().address() as AddressInfo;
  return {
    app,
    http: request(`http://127.0.0.1:${port}`),
    close: () => app.close(),
  };
}

export function newPrisma(): PrismaClient {
  return createPrismaClient(appConfig());
}

export async function ensureRoles(prisma: PrismaClient): Promise<void> {
  await runSeed(prisma);
}

// ----------------------------------------------------------------------
// Accounts
// ----------------------------------------------------------------------

export interface TestUser {
  readonly id: string;
  readonly uid: string;
  readonly password: string;
  readonly ldapId: string;
  readonly totpSecret: string | null;
}

let counter = 0;
export function uniqueUid(prefix = 't'): string {
  counter += 1;
  return `${prefix}${counter}-${randomBytes(4).toString('hex')}`;
}

export interface ProvisionOptions {
  readonly roles?: readonly string[];
  readonly status?: 'ACTIVE' | 'LOCKED';
  readonly mfa?: boolean;
  /** Also create the directory entry (default true). */
  readonly inDirectory?: boolean;
  /** Fixed TOTP secret (base32), for example a log-hygiene sentinel. */
  readonly totpSecret?: string;
}

/** Directory entry + explicitly provisioned local account. */
export async function provision(
  prisma: PrismaClient,
  directory: FakeDirectory,
  options: ProvisionOptions = {},
): Promise<TestUser> {
  const uid = uniqueUid();
  const password = `pw-${randomBytes(9).toString('base64url')}`;
  const ldapId = randomUUID();
  if (options.inDirectory !== false) {
    directory.add({ uid, password, ipaUniqueId: ldapId });
  }
  const user = await prisma.user.create({
    data: { ldapId, username: uid, status: options.status ?? 'ACTIVE' },
  });
  let totpSecret: string | null = null;
  if (options.mfa !== false) {
    totpSecret = options.totpSecret ?? generateTotpSecret();
    await prisma.user.update({
      where: { id: user.id },
      data: {
        mfaEnabled: true,
        mfaSecretEnc: new Uint8Array(
          cipher.encrypt(Buffer.from(totpSecret, 'ascii'), user.id),
        ),
      },
    });
  }
  for (const name of options.roles ?? []) {
    const role = await prisma.role.findUniqueOrThrow({ where: { name } });
    await prisma.userRole.create({
      data: { userId: user.id, roleId: role.id },
    });
  }
  return { id: user.id, uid, password, ldapId, totpSecret };
}

export function code(user: TestUser, clock: Clock, offsetSteps = 0): string {
  if (user.totpSecret === null) throw new Error('user has no TOTP secret');
  return totpAt(user.totpSecret, clock.nowMs() + offsetSteps * 30_000);
}

export async function login(
  t: AuthApp,
  user: { uid: string; password: string },
  totp: string,
): Promise<request.Response> {
  return t.http
    .post('/api/v1/auth/login')
    .send({ username: user.uid, password: user.password, totp });
}

export async function accessToken(
  t: AuthApp,
  user: TestUser,
  clock: Clock,
): Promise<string> {
  const response = await login(t, user, code(user, clock));
  if (response.status !== 200) {
    throw new Error(`login failed with ${response.status}`);
  }
  return (response.body as { accessToken: string }).accessToken;
}

export interface UserRow {
  status: string;
  mfa_enabled: boolean;
  failed_login_count: number;
  failed_login_window_start: Date | null;
  locked_until: Date | null;
  temp_locked: boolean;
  mfa_last_used_step: bigint | null;
  mfa_secret_enc: Uint8Array | null;
  mfa_activation_hash: Uint8Array | null;
  mfa_activation_issued_at: Date | null;
  mfa_activation_expires_at: Date | null;
  mfa_activation_issued_by: string | null;
}

export async function userRow(
  prisma: PrismaClient,
  id: string,
): Promise<UserRow> {
  const rows = await prisma.$queryRaw<UserRow[]>`
    SELECT status::text AS status, mfa_enabled, failed_login_count, failed_login_window_start,
           locked_until, (locked_until IS NOT NULL AND locked_until > now()) AS temp_locked,
           mfa_last_used_step, mfa_secret_enc, mfa_activation_hash, mfa_activation_issued_at,
           mfa_activation_expires_at, mfa_activation_issued_by::text AS mfa_activation_issued_by
      FROM gateway.users WHERE id = ${id}::uuid`;
  const row = rows[0];
  if (row === undefined) throw new Error('user not found');
  return row;
}

export interface AuditRow {
  id: bigint;
  action: string;
  actorId: string | null;
  target: string | null;
  details: Record<string, unknown>;
}

export async function auditFor(
  prisma: PrismaClient,
  userId: string,
): Promise<AuditRow[]> {
  const rows = await prisma.auditLog.findMany({
    where: { OR: [{ actorId: userId }, { target: `user:${userId}` }] },
    orderBy: { id: 'asc' },
  });
  return rows.map((r) => ({
    id: r.id,
    action: r.action,
    actorId: r.actorId,
    target: r.target,
    details: r.details as Record<string, unknown>,
  }));
}

export async function auditAfter(
  prisma: PrismaClient,
  afterId: bigint,
): Promise<AuditRow[]> {
  const rows = await prisma.auditLog.findMany({
    where: { id: { gt: afterId } },
    orderBy: { id: 'asc' },
  });
  return rows.map((r) => ({
    id: r.id,
    action: r.action,
    actorId: r.actorId,
    target: r.target,
    details: r.details as Record<string, unknown>,
  }));
}

export async function lastAuditId(prisma: PrismaClient): Promise<bigint> {
  const last = await prisma.auditLog.findFirst({ orderBy: { id: 'desc' } });
  return last?.id ?? 0n;
}

export async function chainValid(prisma: PrismaClient): Promise<boolean> {
  const rows = await prisma.$queryRaw<
    { valid: boolean }[]
  >`SELECT valid FROM gateway.audit_log_verify()`;
  return rows[0]?.valid === true;
}

// ----------------------------------------------------------------------
// Concurrency helpers (real PostgreSQL locks, nothing weakened)
// ----------------------------------------------------------------------

/** Key of the audit-chain lock taken by the audit_log BEFORE INSERT trigger. */
export const AUDIT_CHAIN_LOCK_KEY = 7458291036542118401n;

export interface HeldTransaction {
  /** Commits the held transaction (releasing its locks). */
  commit(): Promise<void>;
}

/**
 * Runs `work` in its own transaction on a separate connection and keeps
 * that transaction (and every lock it took) open until commit().
 */
export async function holdTransaction(
  prisma: PrismaClient,
  work: (
    tx: Parameters<Parameters<PrismaClient['$transaction']>[0]>[0],
  ) => Promise<unknown>,
): Promise<HeldTransaction> {
  let release: () => void = () => undefined;
  const released = new Promise<void>((resolve) => (release = resolve));
  let ready: () => void = () => undefined;
  let failed: (error: unknown) => void = () => undefined;
  const isReady = new Promise<void>((resolve, reject) => {
    ready = resolve;
    failed = reject;
  });
  const done = prisma
    .$transaction(
      async (tx) => {
        await work(tx);
        ready();
        await released;
      },
      { maxWait: 5_000, timeout: 60_000 },
    )
    .catch((error: unknown) => {
      failed(error);
      throw error;
    });
  await isReady;
  return {
    commit: async (): Promise<void> => {
      release();
      await done;
    },
  };
}

/** Holds the audit-chain lock, so any audit append waits (then times out). */
export function blockAuditChain(
  prisma: PrismaClient,
): Promise<HeldTransaction> {
  return holdTransaction(
    prisma,
    (tx) =>
      tx.$executeRaw`SELECT pg_advisory_xact_lock(${AUDIT_CHAIN_LOCK_KEY})`,
  );
}

/** Waits until some backend is waiting for a lock (pg_locks). */
export async function waitForLockWaiter(
  prisma: PrismaClient,
  timeoutMs = 5_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const rows = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*) AS n FROM pg_locks WHERE NOT granted`;
    if ((rows[0]?.n ?? 0n) > 0n) {
      return;
    }
    if (Date.now() > deadline) {
      throw new Error('no backend started waiting for a lock');
    }
    await sleep(10);
  }
}

/** Database time (the clock the lockout and expiry decisions use). */
export async function dbNow(prisma: PrismaClient): Promise<Date> {
  const rows = await prisma.$queryRaw<{ now: Date }[]>`
    SELECT clock_timestamp() AS now`;
  const row = rows[0];
  if (row === undefined) throw new Error('no time');
  return row.now;
}

/** SHA-256 of an activation code (what the database stores). */
export function activationHash(code: string): Buffer {
  return createHash('sha256').update(code).digest();
}

/**
 * Writes an activation credential directly (runtime role, issuer named, as
 * the issuance endpoint would). Returns the code.
 */
export async function writeActivation(
  prisma: PrismaClient,
  targetId: string,
  issuerId: string,
): Promise<string> {
  const value = randomBytes(32).toString('base64url');
  await prisma.$executeRaw`
    UPDATE gateway.users SET
      mfa_activation_hash = ${activationHash(value)},
      mfa_activation_issued_at = clock_timestamp(),
      mfa_activation_expires_at = clock_timestamp() + interval '10 minutes',
      mfa_activation_issued_by = ${issuerId}::uuid
     WHERE id = ${targetId}::uuid`;
  return value;
}

// ----------------------------------------------------------------------
// Attempt-lock helpers (real advisory locks)
// ----------------------------------------------------------------------

/** Backend pid holding the account's attempt lock, or null. */
export async function attemptLockHolder(
  prisma: PrismaClient,
  userId: string,
): Promise<number | null> {
  const rows = await prisma.$queryRaw<{ pid: number }[]>`
    SELECT pid FROM pg_locks
     WHERE locktype = 'advisory' AND granted AND objsubid = 2
       AND classid = ${ATTEMPT_LOCK_NAMESPACE}::oid
       AND objid = ${attemptLockKey(userId) >>> 0}::bigint::oid`;
  return rows[0]?.pid ?? null;
}

/** Waits until the account's attempt lock is held (or released). */
export async function waitForAttemptLock(
  prisma: PrismaClient,
  userId: string,
  held: boolean,
  timeoutMs = 5_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (((await attemptLockHolder(prisma, userId)) !== null) !== held) {
    if (Date.now() > deadline) {
      throw new Error(`attempt lock never became ${held ? 'held' : 'free'}`);
    }
    await sleep(20);
  }
}

/** Ends a database session (the runtime role may end its own sessions). */
export async function terminateBackend(
  prisma: PrismaClient,
  pid: number,
): Promise<void> {
  await prisma.$queryRaw`SELECT pg_terminate_backend(${pid}::int) AS ok`;
}

export interface LockHolderProcess {
  /** Kills the process without any cleanup (SIGKILL). */
  kill(): void;
}

/**
 * Another OS process (same runtime role, verified TLS) that takes the
 * account's attempt lock and then hangs, like an application process in the
 * middle of an attempt. Settings come from this process's environment;
 * nothing is printed except the lock result.
 */
export async function spawnLockHolder(
  userId: string,
): Promise<LockHolderProcess> {
  const script = `
    const { Client } = require('pg');
    const { readFileSync } = require('node:fs');
    const e = process.env;
    const c = new Client({
      host: e.DB_HOST, port: Number(e.DB_PORT), database: e.DB_NAME,
      user: e.DB_USER, password: e.DB_PASSWORD,
      ssl: { ca: readFileSync(e.DB_SSL_CA_FILE, 'utf8'),
             rejectUnauthorized: true, minVersion: 'TLSv1.3' },
    });
    c.connect()
      .then(() => c.query('SELECT pg_try_advisory_lock($1::int4, $2::int4) AS ok',
                          [${ATTEMPT_LOCK_NAMESPACE}, ${attemptLockKey(userId)}]))
      .then((r) => { process.stdout.write(r.rows[0].ok ? 'locked\\n' : 'busy\\n');
                     setInterval(() => undefined, 60_000); })
      .catch(() => { process.stdout.write('error\\n'); process.exit(1); });`;
  const child = spawn(process.execPath, ['-e', script], {
    cwd: API_DIR,
    env: process.env,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  const first = await new Promise<string>((resolve) => {
    child.stdout.once('data', (chunk: Buffer) =>
      resolve(chunk.toString().trim()),
    );
    child.once('exit', () => resolve('exited'));
  });
  if (first !== 'locked') {
    child.kill('SIGKILL');
    throw new Error(`lock holder process: ${first}`);
  }
  return { kill: () => void child.kill('SIGKILL') };
}
