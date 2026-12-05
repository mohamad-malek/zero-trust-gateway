/**
 * Database operations for authentication state.
 *
 * Transactions (all READ COMMITTED, short, never open during a directory
 * call):
 *   - Each one first sets a bounded lock wait (lock_timeout), so a request
 *     never holds a pooled connection indefinitely; a timed-out wait rolls
 *     back and the request fails closed (503).
 *   - Lock order, identical everywhere, so concurrent operations cannot
 *     deadlock: (1) gateway.users rows in ascending id order, FOR NO KEY
 *     UPDATE; (2) the issuer role row in gateway.roles, FOR SHARE; (3) the
 *     audit-chain lock, taken by the audit_log trigger in the LAST statement.
 *   - The decision is made by a statement that runs AFTER all locks are held,
 *     so it sees every change committed before the locks were granted, and
 *     it reads time with clock_timestamp() (now() would be the transaction
 *     start, before any lock wait). That statement is the linearization
 *     point of the operation.
 *
 * Failure accounting (login, enrollment password check, MFA confirmation):
 *   every credential check runs inside an Attempt (see AttemptAdmission):
 *   the account's attempt lock is held, so at most one check per account
 *   runs at a time, and readAdmission() refused it if the account was
 *   LOCKED, temporarily locked or at the limit. Admission writes nothing.
 *   failed_login_count holds CONFIRMED failures only:
 *     - recordFailure(): one wrong password or code. Counted in the window
 *       that is current when the result is written (a window older than
 *       FAILURE_WINDOW_MINUTES is replaced by a new one starting at 1). The
 *       write that makes the count reach MAX_FAILED_ATTEMPTS starts the
 *       temporary lockout, exactly once per window;
 *     - completeLogin(): full login success; resets the failure state, but
 *       only if it is still the state the attempt was admitted with;
 *     - anything else (replay, lost race, enrollment success, directory or
 *       database error) writes no failure state at all.
 *   Each attempt writes its result at most once (Attempt.settle).
 *
 * Fencing: the admission check and every write that decides or records an
 * attempt (recordFailure, completeLogin, consumeActivation,
 * confirmEnrollment) run as transactions ON THE SESSION THAT OWNS THE
 * ACCOUNT'S ATTEMPT LOCK (Attempt.transaction, see attempt-lock.ts). Such a
 * statement can only execute while the attempt owns the lock; after the
 * lock is lost nothing more is written for that attempt, so it cannot issue
 * a token, start or confirm enrollment, reset newer state or change the
 * failure count. A confirmed failure whose attempt lost its lock before the
 * result was written is therefore NOT counted (documented limitation; the
 * response is 503).
 *
 * Confirmed failures: one durable path (recordFailure).
 *   1. Enqueue, on the lock session, in ONE transaction: the counter
 *      increment (and lockout, at the 5th failure) and a PLAIN INSERT of
 *      the audit event into gateway.audit_outbox, keyed by the attempt id.
 *      This transaction does not take the audit-chain lock. A duplicate
 *      event id fails the INSERT and rolls back the increment too.
 *   2. Deliver, after the enqueue is acknowledged: one bounded call of
 *      gateway.audit_outbox_deliver(), which appends exactly one chained
 *      audit entry and marks the event delivered, atomically.
 *   Outcomes of the enqueue:
 *     - committed and delivered: normal result (401 to the caller);
 *     - committed, delivery failed or timed out: the event stays pending
 *       (durable, recovered by the operator); "AUDIT EVENT PENDING" is
 *       logged; AuditDeliveryPendingError (503);
 *     - definitely rolled back or lock lost before COMMIT: nothing was
 *       recorded; "FAILURE NOT RECORDED" is logged; 503;
 *     - outcome unknown (COMMIT not acknowledged): never retried; may or
 *       may not have committed; "FAILURE OUTCOME UNKNOWN" is logged with
 *       the event id and lock-session backend pid for reconciliation; 503.
 *   Log lines carry only fixed text, the action, ids, counters, SQLSTATE
 *   codes and error class names.
 *
 * A success is audited in the same transaction as its state change, so a
 * success is never recorded unless the change committed (and no token is
 * issued before the commit). Its hashed audit details carry the attempt id
 * (attemptId), so an unknown COMMIT outcome can be reconciled.
 *
 * Only parameterised queries are used (Prisma tagged templates).
 */
import { Injectable, Logger } from '@nestjs/common';
import { Prisma } from '../generated/prisma/client';
import { PrismaService } from '../database/prisma.service';
import type { Attempt } from './attempt-admission';
import {
  SettlementOutcomeUnknownError,
  SettlementRolledBackError,
  type SqlExec,
} from './attempt-lock';
import {
  ACTIVATION_LIFETIME_MINUTES,
  AUTH_LOCK_TIMEOUT_MS,
  FAILURE_WINDOW_MINUTES,
  LOCKOUT_MINUTES,
  MAX_FAILED_ATTEMPTS,
  MFA_ISSUER_ROLE,
} from './auth.constants';

/** What the SQL below needs: raw queries in one transaction. */
interface Tx {
  $queryRaw<T = unknown>(
    query: TemplateStringsArray | Prisma.Sql,
    ...values: unknown[]
  ): Promise<T>;
}

/** A Tx on an attempt's lock session (fenced, see header). */
function fencedTx(exec: SqlExec): Tx {
  return {
    $queryRaw: <T>(
      query: TemplateStringsArray | Prisma.Sql,
      ...values: unknown[]
    ): Promise<T> =>
      exec(
        query instanceof Prisma.Sql ? query : Prisma.sql(query, ...values),
      ) as Promise<T>,
  };
}

/** Error class name only: never messages (they may contain values). */
function outcomeOf(error: unknown): string {
  return error instanceof Error ? error.name : 'unknown';
}

/** A SQLSTATE-shaped code carried by the error, or 'none'. */
function sqlStateOrNone(error: unknown): string {
  const code =
    error instanceof SettlementRolledBackError
      ? error.sqlState
      : (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code) ? code : 'none';
}

const TX_OPTIONS = {
  isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted,
  maxWait: 5_000,
  timeout: 10_000,
} as const;

/** Account state as needed for authentication decisions. */
export interface AccountState {
  readonly id: string;
  readonly username: string;
  readonly status: 'ACTIVE' | 'LOCKED';
  readonly mfaEnabled: boolean;
  readonly mfaSecretEnc: Uint8Array | null;
  readonly mfaLastUsedStep: bigint | null;
  /** locked_until is in the future (database clock). */
  readonly temporarilyLocked: boolean;
  /** An unexpired activation credential is pending. */
  readonly activationPending: boolean;
}

export interface CurrentUser {
  readonly id: string;
  readonly username: string;
  readonly fullName: string | null;
  readonly email: string | null;
  readonly status: 'ACTIVE' | 'LOCKED';
  readonly mfaEnabled: boolean;
  readonly temporarilyLocked: boolean;
  readonly roles: readonly string[];
}

/** The confirmed failure was committed, but its audit event is pending. */
export class AuditDeliveryPendingError extends Error {
  constructor() {
    super('audit event pending delivery');
    this.name = 'AuditDeliveryPendingError';
  }
}

/** Fixed, non-secret values only. Never passwords, codes, tokens or keys. */
export type AuditDetails = Readonly<
  Record<string, string | number | boolean | null>
>;

/** Audit details of a confirmed failure (see the audit_outbox checks). */
export interface FailureDetails {
  readonly reason: 'invalid_password' | 'invalid_totp';
  readonly source: string;
}

export interface FailureResult {
  readonly failedCount: number;
  readonly lockedNow: boolean;
}

/** Persistent failure state: confirmed failures in the current window. */
export interface FailureState {
  readonly count: number;
  /** failed_login_window_start as text (exact round trip), or null. */
  readonly windowStart: string | null;
}

export type AdmissionRefusal =
  | 'not_found'
  | 'account_locked'
  | 'temporarily_locked'
  | 'attempt_limit'
  | 'attempt_in_progress';

export type AdmissionState =
  | { readonly kind: 'admissible'; readonly failureState: FailureState }
  | {
      readonly kind: 'refused';
      readonly reason: Exclude<AdmissionRefusal, 'attempt_in_progress'>;
    };

export type IssueResult =
  | { readonly kind: 'issued'; readonly expiresAt: Date }
  | { readonly kind: 'not_authorized' }
  | { readonly kind: 'not_eligible' };

interface AccountRow {
  id: string;
  username: string;
  status: 'ACTIVE' | 'LOCKED';
  mfa_enabled: boolean;
  mfa_secret_enc: Uint8Array | null;
  mfa_last_used_step: bigint | null;
  temporarily_locked: boolean;
  activation_pending: boolean;
}

function toAccount(row: AccountRow): AccountState {
  return {
    id: row.id,
    username: row.username,
    status: row.status,
    mfaEnabled: row.mfa_enabled,
    mfaSecretEnc: row.mfa_secret_enc,
    mfaLastUsedStep: row.mfa_last_used_step,
    temporarilyLocked: row.temporarily_locked,
    activationPending: row.activation_pending,
  };
}

const ACCOUNT_COLUMNS = Prisma.sql`
  u.id::text AS id, u.username, u.status::text AS status, u.mfa_enabled,
  u.mfa_secret_enc, u.mfa_last_used_step,
  (u.locked_until IS NOT NULL AND u.locked_until > now()) AS temporarily_locked,
  (u.mfa_activation_hash IS NOT NULL AND u.mfa_activation_expires_at > now())
    AS activation_pending`;

/** One fresh database time for a whole statement (see header). */
const CLOCK = Prisma.sql`t AS MATERIALIZED (SELECT clock_timestamp() AS now)`;

/**
 * `issuer` is an ACTIVE, MFA-enabled, not temporarily locked holder of the
 * issuer role at time `t.now` (requires the CLOCK CTE).
 */
function issuerAuthorized(issuer: Prisma.Sql): Prisma.Sql {
  return Prisma.sql`EXISTS (
    SELECT 1 FROM gateway.users i
      JOIN gateway.user_roles ur ON ur.user_id = i.id
      JOIN gateway.roles r ON r.id = ur.role_id
     WHERE i.id = ${issuer}
       AND i.status = 'ACTIVE' AND i.mfa_enabled
       AND (i.locked_until IS NULL OR i.locked_until <= t.now)
       AND r.name = ${MFA_ISSUER_ROLE})`;
}

/** `AND` condition: the row's failure state still equals `state`. */
function unchangedFailureState(state: FailureState): Prisma.Sql {
  return Prisma.sql`AND u.failed_login_count = ${state.count}
           AND u.failed_login_window_start
               IS NOT DISTINCT FROM ${state.windowStart}::timestamptz`;
}

@Injectable()
export class AccountStateRepository {
  private readonly logger = new Logger('AccountStateRepository');

  constructor(private readonly prisma: PrismaService) {}

  async findByLdapId(ldapId: string): Promise<AccountState | null> {
    const rows = await this.prisma.$queryRaw<AccountRow[]>`
      SELECT ${ACCOUNT_COLUMNS} FROM gateway.users u WHERE u.ldap_id = ${ldapId}`;
    return rows.length === 1 && rows[0] ? toAccount(rows[0]) : null;
  }

  async findById(userId: string): Promise<AccountState | null> {
    const rows = await this.prisma.$queryRaw<AccountRow[]>`
      SELECT ${ACCOUNT_COLUMNS} FROM gateway.users u WHERE u.id = ${userId}::uuid`;
    return rows.length === 1 && rows[0] ? toAccount(rows[0]) : null;
  }

  /** Current account with its role names (database is authoritative). */
  async findCurrentUser(userId: string): Promise<CurrentUser | null> {
    const rows = await this.prisma.$queryRaw<
      {
        id: string;
        username: string;
        full_name: string | null;
        email: string | null;
        status: 'ACTIVE' | 'LOCKED';
        mfa_enabled: boolean;
        temporarily_locked: boolean;
        roles: string[];
      }[]
    >`
      SELECT u.id::text AS id, u.username, u.full_name, u.email,
             u.status::text AS status, u.mfa_enabled,
             (u.locked_until IS NOT NULL AND u.locked_until > now()) AS temporarily_locked,
             coalesce(array_agg(r.name ORDER BY r.name)
                        FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
        FROM gateway.users u
        LEFT JOIN gateway.user_roles ur ON ur.user_id = u.id
        LEFT JOIN gateway.roles r ON r.id = ur.role_id
       WHERE u.id = ${userId}::uuid
       GROUP BY u.id`;
    const row = rows[0];
    if (rows.length !== 1 || row === undefined) {
      return null;
    }
    return {
      id: row.id,
      username: row.username,
      fullName: row.full_name,
      email: row.email,
      status: row.status,
      mfaEnabled: row.mfa_enabled,
      temporarilyLocked: row.temporarily_locked,
      roles: Object.freeze([...row.roles]),
    };
  }

  /**
   * Admission check for an attempt whose account lock is already held
   * (AttemptAdmission). Locks the row, then decides at the current database
   * time: refused if the account does not exist, is administratively
   * LOCKED, is temporarily locked, or already has MAX_FAILED_ATTEMPTS
   * confirmed failures in the current window. Writes nothing. Runs on the
   * lock session (`exec`, from AttemptAdmission).
   */
  async readAdmission(exec: SqlExec, userId: string): Promise<AdmissionState> {
    const tx = fencedTx(exec);
    await this.lockUsers(tx, [userId]);
    const rows = await tx.$queryRaw<
      {
        status: string;
        locked: boolean;
        at_limit: boolean;
        count: number;
        window_start: string | null;
      }[]
    >`
      WITH ${CLOCK}
      SELECT u.status::text AS status,
             (u.locked_until IS NOT NULL AND u.locked_until > t.now) AS locked,
             coalesce(u.failed_login_window_start
                        > t.now - make_interval(mins => ${FAILURE_WINDOW_MINUTES})
                      AND u.failed_login_count >= ${MAX_FAILED_ATTEMPTS}, false)
               AS at_limit,
             u.failed_login_count AS count,
             u.failed_login_window_start::text AS window_start
        FROM gateway.users u CROSS JOIN t
       WHERE u.id = ${userId}::uuid`;
    const row = rows[0];
    if (row === undefined) {
      return { kind: 'refused', reason: 'not_found' } as const;
    }
    if (row.status !== 'ACTIVE') {
      return { kind: 'refused', reason: 'account_locked' } as const;
    }
    if (row.locked) {
      return { kind: 'refused', reason: 'temporarily_locked' } as const;
    }
    if (row.at_limit) {
      return { kind: 'refused', reason: 'attempt_limit' } as const;
    }
    return {
      kind: 'admissible',
      failureState: { count: row.count, windowStart: row.window_start },
    } as const;
  }

  /**
   * Records the attempt's result as ONE confirmed failure (wrong password
   * or code): see the header, "Confirmed failures". `details.reason` must
   * be an allowlisted failure reason.
   * @throws AttemptAlreadySettledError if the attempt already has a result;
   *   AuditDeliveryPendingError if the failure committed but its audit event
   *   is pending; otherwise the settlement error (nothing is retried).
   */
  async recordFailure(
    attempt: Attempt,
    action: string,
    details: FailureDetails,
  ): Promise<FailureResult> {
    attempt.settle();
    const ref = `action=${action} event=${attempt.id} user=${attempt.userId}`;
    let result: FailureResult;
    try {
      result = await attempt.transaction(async (exec) => {
        const tx = fencedTx(exec);
        const counted = await this.countFailure(tx, attempt.userId);
        await tx.$queryRaw`
          INSERT INTO gateway.audit_outbox
            (event_id, action, reason, actor_id, target, details)
          VALUES (${attempt.id}::uuid, ${action}, ${details.reason},
                  ${attempt.userId}::uuid, ${`user:${attempt.userId}`},
                  ${JSON.stringify({
                    source: details.source,
                    failedCount: counted.failedCount,
                    lockoutStarted: counted.lockedNow,
                  })}::jsonb)`;
        return counted;
      });
    } catch (error: unknown) {
      if (error instanceof SettlementOutcomeUnknownError) {
        this.logger.error(
          `FAILURE OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by event id (${ref} backend=${attempt.backendPid ?? 'unknown'})`,
        );
      } else {
        this.logger.error(
          `FAILURE NOT RECORDED: nothing was committed (${ref} cause=${outcomeOf(error)} sqlstate=${sqlStateOrNone(error)})`,
        );
      }
      throw error;
    }
    const delivery = await this.deliverEvent(attempt.id);
    if (delivery !== 'delivered' && delivery !== 'already_delivered') {
      this.logger.error(
        `AUDIT EVENT PENDING: failure committed with its outbox event; audit delivery deferred (${ref} failedCount=${result.failedCount} lockoutStarted=${result.lockedNow} delivery=${delivery})`,
      );
      throw new AuditDeliveryPendingError();
    }
    return result;
  }

  /**
   * One bounded delivery attempt of an outbox event (its own transaction
   * on the pool, lock_timeout applies). Never throws.
   * @returns the function's answer, or the error class name on failure.
   */
  private async deliverEvent(eventId: string): Promise<string> {
    try {
      const rows = await this.run(
        (tx) => tx.$queryRaw<{ outcome: string }[]>`
          SELECT gateway.audit_outbox_deliver(${eventId}::uuid) AS outcome`,
      );
      return rows[0]?.outcome ?? 'no_answer';
    } catch (error: unknown) {
      return outcomeOf(error);
    }
  }

  /**
   * Final login step. Succeeds only if, on the locked row and at the current
   * database time: the account is ACTIVE, not temporarily locked, its
   * failure state is still the one the attempt was admitted with, MFA is
   * enabled with the same envelope that was used to check the code, and the
   * accepted step is newer than the last accepted step. Resets the failure
   * state and records the step.
   * @throws AttemptAlreadySettledError if the attempt already has a result.
   */
  async completeLogin(
    attempt: Attempt,
    envelope: Uint8Array,
    step: number,
    details: AuditDetails,
  ): Promise<boolean> {
    attempt.settle();
    const { userId, admittedState } = attempt;
    return this.fenced(attempt, 'login success', async (tx) => {
      await this.lockUsers(tx, [userId]);
      const rows = await tx.$queryRaw<{ id: string }[]>`
        WITH ${CLOCK}
        UPDATE gateway.users u SET
          mfa_last_used_step = ${BigInt(step)},
          failed_login_count = 0,
          failed_login_window_start = NULL,
          locked_until = NULL
          FROM t
         WHERE u.id = ${userId}::uuid
           AND u.status = 'ACTIVE'
           AND u.mfa_enabled
           AND u.mfa_secret_enc = ${envelope}
           AND (u.mfa_last_used_step IS NULL OR u.mfa_last_used_step < ${BigInt(step)})
           AND (u.locked_until IS NULL OR u.locked_until <= t.now)
           ${unchangedFailureState(admittedState)}
        RETURNING u.id::text AS id`;
      if (rows.length !== 1) {
        return false;
      }
      await this.writeAudit(tx, 'auth.login.succeeded', userId, {
        ...details,
        attemptId: attempt.id,
      });
      return true;
    });
  }

  /**
   * Issues (or replaces) an activation credential for `targetId`.
   * Locks issuer and target rows (ascending id) and the issuer role row,
   * then decides: the issuer authorization check below is the
   * linearization point. Issuer status and lockout changes and issuer-role
   * renames wait for (or are seen by) it. A role-membership DELETE cannot
   * be locked by the runtime role (no UPDATE privilege on user_roles): one
   * committed before this check is seen; one committing after it is
   * ordered after the issuance.
   */
  async issueActivation(
    issuerId: string,
    targetId: string,
    codeHash: Buffer,
    details: AuditDetails,
  ): Promise<IssueResult> {
    return this.run(async (tx) => {
      await this.lockUsers(tx, [issuerId, targetId]);
      await this.lockIssuerRole(tx);
      const authorized = await tx.$queryRaw<{ ok: boolean }[]>`
        WITH ${CLOCK}
        SELECT ${issuerAuthorized(Prisma.sql`${issuerId}::uuid`)} AS ok FROM t`;
      if (authorized[0]?.ok !== true) {
        await this.writeAudit(tx, 'mfa.activation.denied', issuerId, {
          ...details,
          reason: 'issuer_not_authorized',
        });
        return { kind: 'not_authorized' } as const;
      }
      const rows = await tx.$queryRaw<{ expires_at: Date }[]>`
        WITH ${CLOCK}
        UPDATE gateway.users u SET
          mfa_activation_hash = ${codeHash},
          mfa_activation_issued_at = t.now,
          mfa_activation_expires_at = t.now
            + make_interval(mins => ${ACTIVATION_LIFETIME_MINUTES}),
          mfa_activation_issued_by = ${issuerId}::uuid
          FROM t
         WHERE u.id = ${targetId}::uuid
           AND u.id <> ${issuerId}::uuid
           AND u.status = 'ACTIVE'
           AND NOT u.mfa_enabled
        RETURNING u.mfa_activation_expires_at AS expires_at`;
      const row = rows[0];
      if (rows.length !== 1 || row === undefined) {
        await this.writeAudit(tx, 'mfa.activation.denied', issuerId, {
          ...details,
          reason: 'target_not_eligible',
        });
        return { kind: 'not_eligible' } as const;
      }
      await this.writeAudit(
        tx,
        'mfa.activation.issued',
        issuerId,
        { ...details, expiresAt: row.expires_at.toISOString() },
        `user:${targetId}`,
      );
      return { kind: 'issued', expiresAt: row.expires_at } as const;
    });
  }

  /**
   * Enrollment start: consumes the activation credential and stores the new
   * pending (not yet enabled) encrypted secret. Locks the account and the
   * credential's issuer (ascending id) and the issuer role row; the UPDATE
   * that follows is the linearization point. It requires, at the current
   * database time: the credential hash to match and be unexpired, the
   * issuer to be unchanged since it was read and still authorized, the
   * account to be ACTIVE, not temporarily locked and without enabled MFA.
   * An issuer-less credential can only have been written by the table
   * owner (audited bootstrap).
   */
  async consumeActivation(
    attempt: Attempt,
    codeHash: Buffer,
    envelope: Uint8Array,
    details: AuditDetails,
  ): Promise<boolean> {
    const { userId } = attempt;
    return this.fenced(attempt, 'enrollment start', async (tx) => {
      const current = await tx.$queryRaw<{ issued_by: string | null }[]>`
        SELECT mfa_activation_issued_by::text AS issued_by
          FROM gateway.users WHERE id = ${userId}::uuid`;
      const issuer = current[0]?.issued_by ?? null;
      if (current.length !== 1) {
        return false;
      }
      await this.lockUsers(tx, issuer === null ? [userId] : [userId, issuer]);
      if (issuer !== null) {
        await this.lockIssuerRole(tx);
      }
      const rows = await tx.$queryRaw<{ id: string }[]>`
        WITH ${CLOCK}
        UPDATE gateway.users u SET
          mfa_secret_enc = ${envelope},
          mfa_last_used_step = NULL,
          mfa_activation_hash = NULL,
          mfa_activation_issued_at = NULL,
          mfa_activation_expires_at = NULL,
          mfa_activation_issued_by = NULL
          FROM t
         WHERE u.id = ${userId}::uuid
           AND u.status = 'ACTIVE'
           AND NOT u.mfa_enabled
           AND u.mfa_activation_hash = ${codeHash}
           AND u.mfa_activation_expires_at > t.now
           AND (u.locked_until IS NULL OR u.locked_until <= t.now)
           AND u.mfa_activation_issued_by IS NOT DISTINCT FROM ${issuer}::uuid
           AND (u.mfa_activation_issued_by IS NULL
                OR ${issuerAuthorized(Prisma.sql`u.mfa_activation_issued_by`)})
        RETURNING u.id::text AS id`;
      if (rows.length !== 1) {
        return false;
      }
      await this.writeAudit(tx, 'mfa.enrollment.started', userId, {
        ...details,
        issuedBy: issuer,
        attemptId: attempt.id,
      });
      return true;
    });
  }

  /**
   * Enrollment confirmation: enables MFA for exactly the pending envelope
   * the enrollment token is bound to. A newer activation credential issued
   * since enrollment started cancels this pending enrollment.
   */
  async confirmEnrollment(
    attempt: Attempt,
    envelope: Uint8Array,
    step: number,
    details: AuditDetails,
  ): Promise<boolean> {
    const { userId } = attempt;
    return this.fenced(attempt, 'enrollment confirmation', async (tx) => {
      await this.lockUsers(tx, [userId]);
      const rows = await tx.$queryRaw<{ id: string }[]>`
        WITH ${CLOCK}
        UPDATE gateway.users u SET
          mfa_enabled = true,
          mfa_last_used_step = ${BigInt(step)}
          FROM t
         WHERE u.id = ${userId}::uuid
           AND u.status = 'ACTIVE'
           AND NOT u.mfa_enabled
           AND u.mfa_secret_enc = ${envelope}
           AND u.mfa_activation_hash IS NULL
           AND (u.locked_until IS NULL OR u.locked_until <= t.now)
        RETURNING u.id::text AS id`;
      if (rows.length !== 1) {
        return false;
      }
      await this.writeAudit(tx, 'mfa.enrollment.completed', userId, {
        ...details,
        attemptId: attempt.id,
      });
      return true;
    });
  }

  /** Standalone audit event (its own committed transaction). */
  async audit(
    action: string,
    actorId: string | null,
    target: string | null,
    details: AuditDetails,
  ): Promise<void> {
    await this.run((tx) =>
      this.writeAudit(tx, action, actorId, details, target),
    );
  }

  /**
   * A transaction on the attempt's lock session. An unknown commit outcome
   * is logged (no credential is returned for it) and rethrown.
   */
  private async fenced<T>(
    attempt: Attempt,
    operation: string,
    work: (tx: Tx) => Promise<T>,
  ): Promise<T> {
    try {
      return await attempt.transaction((exec) => work(fencedTx(exec)));
    } catch (error: unknown) {
      if (error instanceof SettlementOutcomeUnknownError) {
        this.logger.error(
          `OUTCOME UNKNOWN: ${operation} may have committed; no credential was returned; reconcile by attempt id (attempt=${attempt.id} user=${attempt.userId} backend=${attempt.backendPid ?? 'unknown'})`,
        );
      }
      throw error;
    }
  }

  /** A transaction with a bounded lock wait (see header). */
  private run<T>(work: (tx: Tx) => Promise<T>): Promise<T> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
      return work(tx);
    }, TX_OPTIONS);
  }

  /**
   * Counts one confirmed failure on the locked row at the current database
   * time: in the current window, or as 1 in a new window if the old one has
   * expired (so a late result never extends an expired window). The
   * increment that reaches MAX_FAILED_ATTEMPTS starts the lockout, unless a
   * lockout is already active.
   */
  private async countFailure(tx: Tx, userId: string): Promise<FailureResult> {
    await this.lockUsers(tx, [userId]);
    const rows = await tx.$queryRaw<
      { failed_count: number; locked_now: boolean }[]
    >`
      WITH ${CLOCK},
      prev AS (
        SELECT u.id, t.now,
               (u.failed_login_window_start IS NULL OR u.failed_login_window_start
                  <= t.now - make_interval(mins => ${FAILURE_WINDOW_MINUTES})) AS expired,
               (u.locked_until IS NOT NULL AND u.locked_until > t.now) AS locked,
               u.failed_login_count AS n
          FROM gateway.users u CROSS JOIN t
         WHERE u.id = ${userId}::uuid),
      nf AS (
        SELECT prev.*,
               CASE WHEN prev.expired THEN 1 ELSE prev.n + 1 END AS count
          FROM prev)
      UPDATE gateway.users u SET
        failed_login_count = nf.count,
        failed_login_window_start = CASE WHEN nf.expired THEN nf.now
                                         ELSE u.failed_login_window_start END,
        locked_until = CASE WHEN nf.count = ${MAX_FAILED_ATTEMPTS} AND NOT nf.locked
                            THEN nf.now + make_interval(mins => ${LOCKOUT_MINUTES})
                            ELSE u.locked_until END
        FROM nf
       WHERE u.id = nf.id
      RETURNING u.failed_login_count AS failed_count,
                (nf.count = ${MAX_FAILED_ATTEMPTS} AND NOT nf.locked) AS locked_now`;
    const row = rows[0];
    return {
      failedCount: row?.failed_count ?? 0,
      lockedNow: row?.locked_now ?? false,
    };
  }

  /** Lock order step 1: users rows in ascending id order. */
  private async lockUsers(tx: Tx, ids: readonly string[]): Promise<void> {
    await tx.$queryRaw`
      SELECT u.id::text AS id FROM gateway.users u
       WHERE u.id = ANY (${[...new Set(ids)]}::uuid[])
       ORDER BY u.id
         FOR NO KEY UPDATE`;
  }

  /** Lock order step 2: the issuer role row (blocks a concurrent rename). */
  private async lockIssuerRole(tx: Tx): Promise<void> {
    await tx.$queryRaw`
      SELECT r.id::text AS id FROM gateway.roles r
       WHERE r.name = ${MFA_ISSUER_ROLE}
         FOR SHARE`;
  }

  private async writeAudit(
    tx: Tx,
    action: string,
    actorId: string | null,
    details: AuditDetails,
    target?: string | null,
  ): Promise<void> {
    const resolvedTarget =
      target === undefined
        ? actorId === null
          ? null
          : `user:${actorId}`
        : target;
    // Raw INSERT so that the same statement also runs on a lock session.
    // id, ts, prev_hash, hash and hash_version are set by the table's
    // defaults and its hash-chain trigger, exactly as before.
    await tx.$queryRaw`
      INSERT INTO gateway.audit_log (actor_id, action, target, details)
      VALUES (${actorId}::uuid, ${action}, ${resolvedTarget},
              ${JSON.stringify(details)}::jsonb)`;
  }
}
