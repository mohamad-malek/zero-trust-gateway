/**
 * Database operations for RBAC authorization and access requests.
 *
 * Authorization data is ALWAYS read from PostgreSQL at the time of the
 * operation: account state, current role memberships, role_permissions and
 * the server's enabled flag. The role list loaded earlier by the access
 * token guard is never used for a decision.
 *
 * Decision transaction (POST /access/requests), READ COMMITTED, with the
 * same bounded lock wait as authentication (lock_timeout 3 s):
 *   1. ONE statement reads every fact (account, target, grants) with one
 *      snapshot and one database time. This statement is the
 *      LINEARIZATION POINT of the decision: a change committed before it
 *      is seen in full; a change committed after it is ordered after the
 *      decision. Facts from different moments are never mixed.
 *      Decision time = transaction_timestamp(): fixed when the transaction
 *      starts, so it is never LATER than this statement's snapshot. Time-
 *      based state (temporary lockout expiry) is therefore judged at or
 *      before the moment the row data was read. Two later clocks are NOT
 *      safe (independent review findings): clock_timestamp() advances during
 *      execution, and statement_timestamp() is reset by the extended-
 *      protocol Execute message, after Bind has already taken the snapshot
 *      of a SELECT. Either could combine a lockout that expired after the
 *      snapshot with a grant revoked while the account was still locked:
 *      an approval for conditions that never held together. A lockout that
 *      expires between the transaction start and the snapshot (the facts
 *      statement follows only set_config) is conservatively still active.
 *   2. The pure policy (access-policy.ts) decides.
 *   3. The decision row is inserted with that database time as decided_at
 *      (equal to requested_at, which defaults to the transaction start).
 *   4. The audit event is appended to the hash chain (last statement; it
 *      takes the audit-chain lock, the only lock this transaction waits
 *      for, bounded by lock_timeout).
 *   The row and its audit event commit together or not at all. Nothing is
 *   reported as recorded before COMMIT is acknowledged.
 *
 * Locks: no row locks are taken. The foreign-key checks of the INSERT take
 * KEY SHARE on the user and server rows, which conflicts only with key
 * changes and deletes (the runtime role cannot delete those rows), not
 * with the FOR NO KEY UPDATE locks of authentication. The audit-chain lock
 * is taken last, as in the established lock order.
 *
 * An approval is a historical record, not a reusable credential: a role or
 * grant revoked after the linearization point does not change it, and any
 * later certificate issuance must decide again on current data.
 *
 * COMMIT outcome: if an error is raised after all statements succeeded,
 * the COMMIT may or may not have taken effect. It is never retried; the
 * error is DecisionOutcomeUnknownError and "ACCESS DECISION OUTCOME
 * UNKNOWN" is logged with the server-generated request id, so an operator
 * can reconcile it (a committed decision has a row with that id and an
 * audit entry whose details carry the same requestId).
 *
 * Pool protection: at most a bounded number of decision transactions run at
 * once per process (access-write-admission.ts); more are refused with a
 * generic 503 before a connection is taken, so transactions waiting for the
 * audit-chain lock cannot take every pooled connection.
 *
 * Only parameterised queries are used (Prisma tagged templates).
 */
import { Injectable, Logger } from '@nestjs/common';
import { Prisma } from '../generated/prisma/client';
import { PrismaService } from '../database/prisma.service';
import { AUTH_LOCK_TIMEOUT_MS } from '../auth/auth.constants';
import {
  accessOutcomeUnknownEvent,
  safeCause,
} from '../common/safe-log-events';
import {
  decideAccess,
  effectiveSshMinutes,
  PolicyDataError,
  type PolicyFacts,
} from './access-policy';
import { AccessWriteAdmission } from './access-write-admission';

/** What the SQL below needs: raw queries in one transaction. */
interface Tx {
  $queryRaw<T = unknown>(
    query: TemplateStringsArray | Prisma.Sql,
    ...values: unknown[]
  ): Promise<T>;
  $executeRaw(
    query: TemplateStringsArray | Prisma.Sql,
    ...values: unknown[]
  ): Promise<number>;
}

const TX_OPTIONS = {
  isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted,
  maxWait: 5_000,
  timeout: 10_000,
} as const;

export const ACCESS_DECIDED_ACTION = 'access.request.decided';

/** A server the caller may currently open an SSH session to. */
export interface AuthorizedServer {
  readonly id: string;
  readonly hostname: string;
  readonly description: string | null;
  readonly environment: string;
  readonly maxSessionMinutes: number;
}

export type ServerListing =
  | { readonly kind: 'account_ineligible' }
  | { readonly kind: 'listed'; readonly servers: readonly AuthorizedServer[] };

/** Stored access request, safe fields only. */
export interface AccessRequestRecord {
  readonly id: string;
  readonly serverId: string;
  readonly hostname: string;
  readonly reason: string;
  readonly decision: 'PENDING' | 'APPROVED' | 'DENIED';
  readonly decisionMethod: 'RBAC' | 'RISK_ENGINE' | 'MANUAL_APPROVAL' | null;
  readonly decisionReason: string | null;
  readonly maxSessionMinutes: number | null;
  readonly riskScore: number | null;
  readonly factorScores: Readonly<Record<string, unknown>> | null;
  readonly requestedAt: Date;
  readonly decidedAt: Date | null;
}

export interface NewAccessRequest {
  /** Server-generated (crypto.randomUUID), known before the transaction. */
  readonly requestId: string;
  readonly userId: string;
  readonly serverId: string;
  readonly reason: string;
  /** Validated TCP peer address. */
  readonly sourceAddress: string;
}

export type DecisionResult =
  | { readonly kind: 'account_ineligible' }
  | { readonly kind: 'unknown_server' }
  | { readonly kind: 'recorded'; readonly record: AccessRequestRecord };

/** All statements succeeded but COMMIT was not confirmed. Never retried. */
export class DecisionOutcomeUnknownError extends Error {
  constructor(readonly requestId: string) {
    super('access decision commit outcome unknown');
    this.name = 'DecisionOutcomeUnknownError';
  }
}

/** Error class name and a short code only: never messages or values. */
const causeOf = safeCause;

interface FactsRow {
  decided_at: string;
  account_eligible: boolean;
  server_id: string | null;
  hostname: string | null;
  server_enabled: boolean | null;
  granting_roles: number;
  min_minutes: number | null;
}

interface RequestRow {
  id: string;
  server_id: string;
  hostname: string;
  reason: string;
  decision: string;
  decision_method: string | null;
  decision_reason: string | null;
  max_session_minutes: number | null;
  risk_score: number | null;
  factor_scores: unknown;
  requested_at: Date;
  decided_at: Date | null;
}

const DECISIONS = new Set(['PENDING', 'APPROVED', 'DENIED']);
const METHODS = new Set(['RBAC', 'RISK_ENGINE', 'MANUAL_APPROVAL']);

/** Maps a stored row; anything unexpected fails closed. */
function toRecord(row: RequestRow): AccessRequestRecord {
  if (
    !DECISIONS.has(row.decision) ||
    (row.decision_method !== null && !METHODS.has(row.decision_method)) ||
    !(row.requested_at instanceof Date) ||
    (row.decided_at !== null && !(row.decided_at instanceof Date)) ||
    (row.factor_scores !== null &&
      (typeof row.factor_scores !== 'object' ||
        Array.isArray(row.factor_scores)))
  ) {
    throw new PolicyDataError('stored access request');
  }
  return {
    id: row.id,
    serverId: row.server_id,
    hostname: row.hostname,
    reason: row.reason,
    decision: row.decision as AccessRequestRecord['decision'],
    decisionMethod:
      row.decision_method as AccessRequestRecord['decisionMethod'],
    decisionReason: row.decision_reason,
    maxSessionMinutes: row.max_session_minutes,
    riskScore: row.risk_score,
    factorScores: row.factor_scores as AccessRequestRecord['factorScores'],
    requestedAt: row.requested_at,
    decidedAt: row.decided_at,
  };
}

/** Account usable at time t.now (requires the DECISION_TIME CTE named t). */
export const ACCOUNT_ELIGIBLE = Prisma.sql`
  u.status = 'ACTIVE' AND u.mfa_enabled
  AND (u.locked_until IS NULL OR u.locked_until <= t.now)`;

/**
 * The database time a decision or listing is made at: the start of the
 * current transaction, which precedes the snapshot of every statement in it
 * (see the header). For GET /servers the single statement runs in its own
 * implicit transaction. No lock is waited for before the facts statement,
 * so this time is at most a few statements old.
 */
export const DECISION_TIME = Prisma.sql`t AS MATERIALIZED (SELECT transaction_timestamp() AS now)`;

@Injectable()
export class AccessRepository {
  private readonly logger = new Logger('AccessRepository');

  constructor(
    private readonly prisma: PrismaService,
    private readonly admission: AccessWriteAdmission,
  ) {}

  /**
   * Enabled servers that at least one currently assigned role grants SSH
   * to, with the minimum duration among the granting roles. One statement
   * (one snapshot): the account check and the listing cannot disagree.
   */
  async listAuthorizedServers(userId: string): Promise<ServerListing> {
    const rows = await this.prisma.$queryRaw<
      {
        eligible: boolean;
        server_id: string | null;
        hostname: string | null;
        description: string | null;
        environment: string | null;
        granting_roles: number | null;
        min_minutes: number | null;
      }[]
    >`
      WITH ${DECISION_TIME},
      a AS (
        SELECT u.id, (${ACCOUNT_ELIGIBLE}) AS eligible
          FROM gateway.users u CROSS JOIN t
         WHERE u.id = ${userId}::uuid),
      g AS (
        SELECT s.id, s.hostname, s.description, s.environment,
               count(*)::int AS granting_roles,
               min(rp.max_session_minutes)::int AS min_minutes
          FROM a
          JOIN gateway.user_roles ur ON ur.user_id = a.id
          JOIN gateway.role_permissions rp
            ON rp.role_id = ur.role_id AND rp.can_ssh
          JOIN gateway.servers s ON s.id = rp.server_id AND s.enabled
         WHERE a.eligible
         GROUP BY s.id, s.hostname, s.description, s.environment)
      SELECT a.eligible, g.id::text AS server_id, g.hostname, g.description,
             g.environment::text AS environment, g.granting_roles, g.min_minutes
        FROM a LEFT JOIN g ON true
       ORDER BY g.hostname`;
    const first = rows[0];
    if (first === undefined || first.eligible !== true) {
      return { kind: 'account_ineligible' };
    }
    const servers: AuthorizedServer[] = [];
    for (const row of rows) {
      if (row.eligible !== true) {
        throw new PolicyDataError('listing');
      }
      if (row.server_id === null) {
        if (rows.length !== 1) {
          throw new PolicyDataError('listing');
        }
        continue;
      }
      const minutes = effectiveSshMinutes(
        row.granting_roles ?? -1,
        row.min_minutes,
      );
      if (
        minutes === null ||
        row.hostname === null ||
        row.environment === null
      ) {
        throw new PolicyDataError('listing');
      }
      servers.push({
        id: row.server_id,
        hostname: row.hostname,
        description: row.description,
        environment: row.environment,
        maxSessionMinutes: minutes,
      });
    }
    return { kind: 'listed', servers };
  }

  /**
   * Decides one access request and records it with its audit event, in one
   * transaction (see the header for the linearization point). Nothing is
   * written for an ineligible account or an unknown server.
   *
   * Admission (access-write-admission.ts) is taken before the transaction
   * opens: over the limit, AccessOverloadedError is thrown at once and no
   * connection is used. The slot is released on every path below.
   */
  async decideAndRecord(input: NewAccessRequest): Promise<DecisionResult> {
    const release = this.admission.acquire();
    try {
      return await this.decideInTransaction(input);
    } finally {
      release();
    }
  }

  /** One transaction attempt, never retried. */
  private async decideInTransaction(
    input: NewAccessRequest,
  ): Promise<DecisionResult> {
    let statementsDone = false;
    try {
      return await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
        const facts = await this.readFacts(tx, input.userId, input.serverId);
        const outcome = decideAccess(facts.policy);
        if (outcome.kind !== 'decided') {
          return outcome;
        }
        const rows = await tx.$queryRaw<RequestRow[]>`
          INSERT INTO gateway.access_requests
            (id, user_id, server_id, reason, source_ip, decided_at, decision,
             decision_reason, decided_by, decision_method, risk_score,
             factor_scores, max_session_minutes)
          VALUES (${input.requestId}::uuid, ${input.userId}::uuid,
                  ${input.serverId}::uuid, ${input.reason},
                  ${input.sourceAddress}::inet,
                  ${facts.decidedAt}::timestamptz,
                  ${outcome.decision}::gateway.access_decision,
                  ${outcome.reason},
                  NULL, 'RBAC'::gateway.decision_method, NULL, NULL,
                  ${outcome.maxSessionMinutes}::int)
          RETURNING id::text AS id, server_id::text AS server_id,
                    ${facts.hostname}::text AS hostname, reason,
                    decision::text AS decision,
                    decision_method::text AS decision_method,
                    decision_reason, max_session_minutes, risk_score,
                    factor_scores, requested_at, decided_at`;
        const row = rows[0];
        if (rows.length !== 1 || row === undefined) {
          throw new PolicyDataError('insert result');
        }
        // Fixed, non-secret values only. The free-text reason is NOT
        // copied into the audit chain (it stays in the access request).
        await tx.$queryRaw`
          INSERT INTO gateway.audit_log (actor_id, action, target, details)
          VALUES (${input.userId}::uuid, ${ACCESS_DECIDED_ACTION},
                  ${`access_request:${input.requestId}`},
                  ${JSON.stringify({
                    requestId: input.requestId,
                    serverId: input.serverId,
                    hostname: facts.hostname,
                    decision: outcome.decision,
                    decisionMethod: 'RBAC',
                    decisionReason: outcome.reason,
                    maxSessionMinutes: outcome.maxSessionMinutes,
                    source: input.sourceAddress,
                  })}::jsonb)`;
        const record = toRecord(row);
        statementsDone = true;
        return { kind: 'recorded', record } as const;
      }, TX_OPTIONS);
    } catch (error: unknown) {
      const ref = `request=${input.requestId} user=${input.userId}`;
      if (statementsDone) {
        // Allowlisted event (safe-log-events.ts): SafeConsoleLogger prints
        // it in production, so the operator gets the request id.
        this.logger.error(
          accessOutcomeUnknownEvent(input.requestId, input.userId, error),
        );
        throw new DecisionOutcomeUnknownError(input.requestId);
      }
      this.logger.error(
        `ACCESS DECISION NOT RECORDED: transaction rolled back (${ref} cause=${causeOf(error)})`,
      );
      throw error;
    }
  }

  /** The caller's own request; null if absent OR owned by someone else. */
  async findOwnRequest(
    userId: string,
    requestId: string,
  ): Promise<AccessRequestRecord | null> {
    const rows = await this.prisma.$queryRaw<RequestRow[]>`
      SELECT ar.id::text AS id, ar.server_id::text AS server_id, s.hostname,
             ar.reason, ar.decision::text AS decision,
             ar.decision_method::text AS decision_method, ar.decision_reason,
             ar.max_session_minutes, ar.risk_score, ar.factor_scores,
             ar.requested_at, ar.decided_at
        FROM gateway.access_requests ar
        JOIN gateway.servers s ON s.id = ar.server_id
       WHERE ar.id = ${requestId}::uuid
         AND ar.user_id = ${userId}::uuid`;
    const row = rows[0];
    if (row === undefined) {
      return null;
    }
    if (rows.length !== 1) {
      throw new PolicyDataError('request lookup');
    }
    return toRecord(row);
  }

  /** Statement 1 of the decision: every fact, one snapshot, one time. */
  private async readFacts(
    tx: Tx,
    userId: string,
    serverId: string,
  ): Promise<{
    readonly policy: PolicyFacts;
    readonly decidedAt: string;
    readonly hostname: string | null;
  }> {
    const rows = await tx.$queryRaw<FactsRow[]>`
      WITH ${DECISION_TIME}
      SELECT t.now::text AS decided_at,
             EXISTS (SELECT 1 FROM gateway.users u
                      WHERE u.id = ${userId}::uuid AND ${ACCOUNT_ELIGIBLE})
               AS account_eligible,
             s.id::text AS server_id, s.hostname, s.enabled AS server_enabled,
             g.granting_roles, g.min_minutes
        FROM t
        LEFT JOIN gateway.servers s ON s.id = ${serverId}::uuid
        CROSS JOIN LATERAL (
          SELECT count(*)::int AS granting_roles,
                 min(rp.max_session_minutes)::int AS min_minutes
            FROM gateway.user_roles ur
            JOIN gateway.role_permissions rp ON rp.role_id = ur.role_id
           WHERE ur.user_id = ${userId}::uuid
             AND rp.server_id = ${serverId}::uuid
             AND rp.can_ssh) g`;
    const row = rows[0];
    if (rows.length !== 1 || row === undefined) {
      throw new PolicyDataError('facts');
    }
    if (typeof row.decided_at !== 'string' || row.decided_at.length === 0) {
      throw new PolicyDataError('decision time');
    }
    const server =
      row.server_id === null
        ? null
        : {
            id: row.server_id,
            hostname: row.hostname ?? '',
            enabled: row.server_enabled as boolean,
          };
    if (server !== null && server.hostname === '') {
      throw new PolicyDataError('server hostname');
    }
    return {
      policy: {
        accountEligible: row.account_eligible,
        server,
        sshGrantingRoles: row.granting_roles,
        minGrantMinutes: row.min_minutes,
      },
      decidedAt: row.decided_at,
      hostname: row.hostname,
    };
  }
}
