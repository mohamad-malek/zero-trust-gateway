/**
 * Per-account attempt lock: at most ONE credential check (directory
 * password bind or TOTP verification) per account at a time, across every
 * application process, and the FENCE for writing that check's result.
 *
 * Mechanism: a PostgreSQL session-level advisory lock, taken with
 * pg_try_advisory_lock on a connection from a small dedicated pool. That
 * connection (the lock session) is kept for the whole attempt.
 *   - Try, never wait: a second concurrent attempt for the same account is
 *     refused at once, before any credential check.
 *   - Between transactions the lock session is idle and holds no row lock,
 *     so the audit-chain lock is never held during a directory call.
 *   - Fencing: every database read and write that decides or records the
 *     attempt (admission check, failure count, login success, enrollment
 *     start and confirmation) runs as a transaction ON THE LOCK SESSION
 *     (transaction()). A session-level advisory lock lasts exactly as long
 *     as its session, so a statement can only execute while this attempt
 *     still owns the account. Once the session has ended (lost or
 *     destroyed), PostgreSQL has released the lock, a replacement attempt
 *     may hold it, and nothing more can be written for this attempt: the
 *     session no longer exists. This does not depend on the in-memory flag;
 *     the flag only makes the failure faster.
 *   - Lock loss is detected (connection error or end, hold limit) and
 *     propagated through `signal`, so callers stop: no further credential
 *     check is started and an in-flight directory bind is cancelled by
 *     closing its connection.
 *
 * Transaction outcome (transaction()):
 *   - success: COMMIT acknowledged by the server;
 *   - SettlementRolledBackError: definitely NOT committed: an error before
 *     COMMIT was sent, or an answer to COMMIT that POSITIVELY establishes a
 *     rollback (a ROLLBACK command tag, or one of the SQLSTATEs in
 *     ROLLBACK_PROVEN_AT_COMMIT);
 *   - SettlementOutcomeUnknownError: COMMIT was sent and no answer proves
 *     the result: connection lost, client timeout, a fatal error, 08007
 *     (transaction_resolution_unknown), 40003 (statement_completion_unknown)
 *     or any other error. The transaction may or may not have committed; if
 *     it did, it committed while this attempt owned the lock. The session
 *     is destroyed. Never retried. The caller issues no credential and
 *     reports the attempt id and the lock session's backend pid, so the
 *     operator can reconcile it from committed evidence.
 *
 * Release is bounded in every case: unlock (or, if that fails, the session
 * is ended, which releases its locks); process exit; the hold limit
 * (maxHoldMs) destroys the session; an unreachable application host is cut
 * off by the server after idleSessionTimeoutMs (idle_session_timeout).
 *
 * Lock key: two 32-bit keys, a fixed namespace and the first 32 bits of
 * SHA-256(account id). Two-key advisory locks are a separate key space from
 * single 64-bit keys such as the audit-chain lock. A hash collision between
 * two accounts only makes their attempts mutually exclusive (fail closed).
 */
import { createHash } from 'node:crypto';
import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
} from '@nestjs/common';
import { DatabaseError, Pool, type PoolClient } from 'pg';
import type { DatabaseConfig } from '../database/database-config';
import { createPoolConfig } from '../database/pg-connection';
import { DATABASE_CONFIG } from '../database/prisma.service';
import { AUTH_LOCK_TIMEOUT_MS } from './auth.constants';

export interface AttemptLockOptions {
  /** Most attempts in progress at once in one process (pool size). */
  readonly poolMax: number;
  /** Longest wait for a pool connection before failing closed. */
  readonly connectTimeoutMs: number;
  /** Longest time one attempt may hold its account's lock. */
  readonly maxHoldMs: number;
  /** Server-side end of an idle lock session (unreachable application). */
  readonly idleSessionTimeoutMs: number;
}

export const ATTEMPT_LOCK_OPTIONS = Symbol('ATTEMPT_LOCK_OPTIONS');

export const DEFAULT_ATTEMPT_LOCK_OPTIONS: AttemptLockOptions = Object.freeze({
  poolMax: 4,
  connectTimeoutMs: 3_000,
  // Above the worst case of one attempt: one directory bind (at most 30 s)
  // plus its database transactions.
  maxHoldMs: 60_000,
  idleSessionTimeoutMs: 90_000,
});

/** Client-side limit for one statement on the lock session. */
const STATEMENT_TIMEOUT_MS = 5_000;

/**
 * Answers to COMMIT that prove the transaction rolled back: serialization
 * failure, transaction integrity violation, deadlock, and integrity
 * constraint violations (class 23, deferred constraints). Anything else is
 * treated as an unknown outcome.
 */
const ROLLBACK_PROVEN_AT_COMMIT = new Set(['40001', '40002', '40P01']);

/** Answers to COMMIT that explicitly say the outcome is unknown. */
const AMBIGUOUS_AT_COMMIT = new Set(['08007', '40003']);

function commitErrorProvesRollback(error: unknown): boolean {
  if (!(error instanceof DatabaseError) || error.severity !== 'ERROR') {
    return false;
  }
  const code = typeof error.code === 'string' ? error.code : '';
  if (AMBIGUOUS_AT_COMMIT.has(code)) {
    return false;
  }
  return ROLLBACK_PROVEN_AT_COMMIT.has(code) || /^23[0-9A-Z]{3}$/.test(code);
}

/** First advisory-lock key: "ZTGA". */
export const ATTEMPT_LOCK_NAMESPACE = 0x5a544741;

/** Second advisory-lock key for an account. */
export function attemptLockKey(userId: string): number {
  return createHash('sha256').update(userId).digest().readInt32BE(0);
}

/** The attempt no longer owns its account's lock. */
export class AttemptLockLostError extends Error {
  constructor() {
    super('attempt lock lost');
    this.name = 'AttemptLockLostError';
  }
}

/** The transaction definitely did not commit. */
export class SettlementRolledBackError extends Error {
  constructor(readonly sqlState: string | null) {
    super('settlement transaction rolled back');
    this.name = 'SettlementRolledBackError';
  }
}

/** COMMIT was sent; whether it took effect is unknown. */
export class SettlementOutcomeUnknownError extends Error {
  constructor() {
    super('settlement transaction outcome unknown');
    this.name = 'SettlementOutcomeUnknownError';
  }
}

/** A parameterised statement ($1, $2, ... placeholders), e.g. Prisma.Sql. */
export interface SqlQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** Runs one statement and returns its rows. */
export type SqlExec = <T>(query: SqlQuery) => Promise<T[]>;

/** What an Attempt needs from its lock (replaced by fakes in unit tests). */
export interface AttemptLockHandle {
  /** True while this attempt still owns the account's lock (best effort). */
  readonly held: boolean;
  /** Aborted when the lock is lost. */
  readonly signal: AbortSignal;
  /** Server process id of the lock session (for operator reconciliation). */
  readonly backendPid: number | null;
  transaction<T>(work: (exec: SqlExec) => Promise<T>): Promise<T>;
  /** Idempotent; never throws. */
  release(): Promise<void>;
}

function sqlStateOf(error: unknown): string | null {
  return error instanceof DatabaseError && typeof error.code === 'string'
    ? error.code
    : null;
}

/** A held lock. Not reusable: release it exactly when the attempt ends. */
export class AttemptLock implements AttemptLockHandle {
  private static readonly logger = new Logger('AttemptLock');
  private done = false;
  private lost = false;
  private busy = false;
  private readonly controller = new AbortController();
  private readonly timer: NodeJS.Timeout;
  private readonly onConnectionLoss = (): void => this.markLost('connection');

  constructor(
    private readonly client: PoolClient,
    private readonly key: number,
    maxHoldMs: number,
  ) {
    client.on('error', this.onConnectionLoss);
    client.on('end', this.onConnectionLoss);
    this.timer = setTimeout(() => {
      this.markLost('hold limit');
      this.destroy();
    }, maxHoldMs);
    this.timer.unref();
  }

  get held(): boolean {
    return !this.done && !this.lost;
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  get backendPid(): number | null {
    const pid = (this.client as unknown as { processID?: unknown }).processID;
    return typeof pid === 'number' ? pid : null;
  }

  async transaction<T>(work: (exec: SqlExec) => Promise<T>): Promise<T> {
    if (!this.held) {
      throw new AttemptLockLostError();
    }
    if (this.busy) {
      throw new Error('one transaction at a time on an attempt lock');
    }
    this.busy = true;
    try {
      return await this.runTransaction(work);
    } finally {
      this.busy = false;
    }
  }

  private async runTransaction<T>(
    work: (exec: SqlExec) => Promise<T>,
  ): Promise<T> {
    const exec: SqlExec = async <R>(query: SqlQuery): Promise<R[]> => {
      if (!this.held) {
        throw new AttemptLockLostError();
      }
      const result = await this.client.query(query.text, [...query.values]);
      return result.rows as R[];
    };
    let result: T;
    try {
      await this.client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await this.client.query("SELECT set_config('lock_timeout', $1, true)", [
        `${AUTH_LOCK_TIMEOUT_MS}ms`,
      ]);
      result = await work(exec);
      if (!this.held) {
        throw new AttemptLockLostError();
      }
    } catch (error: unknown) {
      // COMMIT was never sent, so the transaction cannot have committed.
      if (this.held) {
        try {
          await this.client.query('ROLLBACK');
        } catch {
          this.markLost('rollback failed');
          this.destroy();
        }
      }
      throw error instanceof AttemptLockLostError
        ? error
        : new SettlementRolledBackError(sqlStateOf(error));
    }
    let commit;
    try {
      commit = await this.client.query('COMMIT');
    } catch (error: unknown) {
      if (this.held && commitErrorProvesRollback(error)) {
        throw new SettlementRolledBackError(sqlStateOf(error));
      }
      this.markLost('commit outcome unknown');
      this.destroy();
      throw new SettlementOutcomeUnknownError();
    }
    if (commit.command !== 'COMMIT') {
      // PostgreSQL answers COMMIT of a failed transaction with ROLLBACK.
      throw new SettlementRolledBackError(null);
    }
    return result;
  }

  async release(): Promise<void> {
    if (this.done) {
      return;
    }
    this.done = true;
    clearTimeout(this.timer);
    let unlocked: boolean;
    try {
      const result = await this.client.query<{ ok: boolean }>(
        'SELECT pg_advisory_unlock($1::int4, $2::int4) AS ok',
        [ATTEMPT_LOCK_NAMESPACE, this.key],
      );
      unlocked = result.rows[0]?.ok === true && !this.lost;
    } catch {
      unlocked = false;
    }
    if (unlocked) {
      this.detach();
      this.client.release();
    } else {
      // Ending the session releases its locks. Listeners stay attached so
      // a late connection error cannot crash the process.
      this.client.release(true);
    }
  }

  private markLost(cause: string): void {
    if (this.lost || this.done) {
      return;
    }
    this.lost = true;
    AttemptLock.logger.warn(
      `Attempt lock lost (${cause}); the attempt is abandoned and writes nothing`,
    );
    this.controller.abort(new AttemptLockLostError());
  }

  private destroy(): void {
    if (this.done) {
      return;
    }
    this.done = true;
    clearTimeout(this.timer);
    this.client.release(true);
  }

  private detach(): void {
    this.client.off('error', this.onConnectionLoss);
    this.client.off('end', this.onConnectionLoss);
  }
}

@Injectable()
export class AccountAttemptLocks implements OnModuleDestroy {
  private readonly pool: Pool;

  constructor(
    @Inject(DATABASE_CONFIG) config: DatabaseConfig,
    @Inject(ATTEMPT_LOCK_OPTIONS) private readonly options: AttemptLockOptions,
  ) {
    this.pool = new Pool({
      ...createPoolConfig(config),
      application_name: 'zero-trust-gateway-api-attempts',
      max: options.poolMax,
      connectionTimeoutMillis: options.connectTimeoutMs,
      // Shorter than idle_session_timeout: the pool closes idle sessions
      // before the server does.
      idleTimeoutMillis: Math.min(10_000, options.idleSessionTimeoutMs / 2),
      query_timeout: STATEMENT_TIMEOUT_MS,
      options: `-c idle_session_timeout=${options.idleSessionTimeoutMs}`,
    });
    // An idle pooled connection that fails is dropped by the pool.
    this.pool.on('error', () => undefined);
  }

  /**
   * Takes the account's attempt lock without waiting.
   * @returns the held lock, or null if another attempt holds it.
   * @throws on database errors (the caller fails closed).
   */
  async tryAcquire(userId: string): Promise<AttemptLock | null> {
    const client = await this.pool.connect();
    // A connection can fail while checked out; that must not crash the
    // process. (The held lock adds its own listeners.)
    const ignoreError = (): void => undefined;
    client.on('error', ignoreError);
    const key = attemptLockKey(userId);
    let acquired: boolean;
    try {
      const result = await client.query<{ ok: boolean }>(
        'SELECT pg_try_advisory_lock($1::int4, $2::int4) AS ok',
        [ATTEMPT_LOCK_NAMESPACE, key],
      );
      acquired = result.rows[0]?.ok === true;
    } catch (error: unknown) {
      client.release(true);
      throw error;
    }
    client.off('error', ignoreError);
    if (!acquired) {
      client.release();
      return null;
    }
    return new AttemptLock(client, key, this.options.maxHoldMs);
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool.end();
  }
}
