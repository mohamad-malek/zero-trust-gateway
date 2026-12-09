/**
 * Database side of the administrative session endpoints (dashboard API):
 * session listing and detail, termination requests, the
 * audit log view, and reconciliation of stale LIVE rows.
 *
 * Every query is parameterised (Prisma tagged templates). Reads are single
 * statements. Writes are one READ COMMITTED transaction each, bounded by
 * the shared write admission, with the audit INSERT last (same lock order
 * as the rest of the API: the row lock, then the audit-chain lock).
 *
 * Authorisation is decided twice: by the service from the request's
 * current roles (loaded from the database by the access token guard), and
 * for the termination write again INSIDE the transaction from current data,
 * so a role withdrawn a moment ago cannot terminate.
 */
import { Injectable } from '@nestjs/common';
import { Prisma } from '../generated/prisma/client';
import { PrismaService } from '../database/prisma.service';
import { AUTH_LOCK_TIMEOUT_MS } from '../auth/auth.constants';
import { AccessWriteAdmission } from '../access/access-write-admission';

export const SESSION_TERMINATE_REQUESTED_ACTION = 'session.terminate_requested';
export const SESSION_RECONCILED_ACTION = 'session.reconciled';
export const RECORDING_VIEWED_ACTION = 'session.recording_viewed';
export const RECORDING_INTEGRITY_FAILED_ACTION =
  'session.recording_integrity_failed';
/** The only role that may terminate sessions. */
export const SESSION_TERMINATOR_ROLE = 'senior';
/** Roles that may view sessions, recordings, commands and the audit log. */
export const SESSION_VIEWER_ROLES: readonly string[] = ['senior', 'auditor'];

/** No heartbeat for this long: the dashboard flags the session as stale. */
export const HEARTBEAT_STALE_SECONDS = 30;
/**
 * A LIVE row is ended by the reconciler only this long after its deadline.
 * By then coreutils `timeout` (deadline + 5 s backstop + 3 s kill-after)
 * has ended the ssh process even if the shell process died, so the row no
 * longer describes a running connection. Never earlier: a missing
 * heartbeat alone does not prove the connection is gone.
 */
export const RECONCILE_AFTER_DEADLINE_SECONDS = 120;
export const RECONCILED_END_REASON = 'reconciled_after_deadline';

const TX_OPTIONS = {
  isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted,
  maxWait: 5_000,
  timeout: 10_000,
} as const;

export type SessionStatusFilter = 'LIVE' | 'ENDED' | 'KILLED' | null;

export interface SessionRow {
  id: string;
  status: 'LIVE' | 'ENDED' | 'KILLED';
  user_id: string;
  username: string;
  server_id: string;
  hostname: string;
  request_id: string;
  certificate_id: string;
  started_at: Date;
  started_at_cursor: string;
  expires_at: Date;
  ended_at: Date | null;
  end_reason: string | null;
  last_heartbeat_at: Date | null;
  heartbeat_stale: boolean;
  terminate_requested_at: Date | null;
  terminate_requested_by: string | null;
  terminator_username: string | null;
  terminate_reason: string | null;
  recording_path: string | null;
  recording_sha256: string | null;
  recording_bytes: string | null;
  recording_truncated: boolean;
  bytes_in: string;
  bytes_out: string;
  certificate_revoked: boolean;
}

export interface AuditRow {
  id: string;
  ts: Date;
  actor_id: string | null;
  actor_username: string | null;
  action: string;
  target: string | null;
  session_id: string | null;
}

export type TerminationRequest =
  | { readonly kind: 'forbidden' }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'ended'; readonly session: SessionRow }
  | { readonly kind: 'killed'; readonly session: SessionRow }
  | { readonly kind: 'requested'; readonly session: SessionRow };

// The full row of one session, with names and the stale flag (one SQL).
const SESSION_SELECT = Prisma.sql`
  SELECT s.id::text AS id, s.status::text AS status,
         ar.user_id::text AS user_id, u.username,
         ar.server_id::text AS server_id, sv.hostname,
         s.request_id::text AS request_id, s.certificate_id::text AS certificate_id,
         s.started_at,
         to_char(s.started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
           AS started_at_cursor,
         s.expires_at, s.ended_at, s.end_reason,
         s.last_heartbeat_at,
         (s.status = 'LIVE' AND
          coalesce(s.last_heartbeat_at, s.started_at)
            < clock_timestamp() - make_interval(secs => ${HEARTBEAT_STALE_SECONDS}))
           AS heartbeat_stale,
         s.terminate_requested_at,
         s.terminate_requested_by::text AS terminate_requested_by,
         tu.username AS terminator_username, s.terminate_reason,
         s.recording_path, s.recording_sha256,
         s.recording_bytes::text AS recording_bytes, s.recording_truncated,
         s.bytes_in::text AS bytes_in, s.bytes_out::text AS bytes_out,
         c.revoked AS certificate_revoked
    FROM gateway.sessions s
    JOIN gateway.access_requests ar ON ar.id = s.request_id
    JOIN gateway.users u ON u.id = ar.user_id
    JOIN gateway.servers sv ON sv.id = ar.server_id
    JOIN gateway.certificates c ON c.id = s.certificate_id
    LEFT JOIN gateway.users tu ON tu.id = s.terminate_requested_by`;

@Injectable()
export class SessionAdminRepository {
  constructor(
    private readonly prisma: PrismaService,
    private readonly admission: AccessWriteAdmission,
  ) {}

  /** Newest first; keyset pagination on (started_at, id). */
  async listSessions(
    status: SessionStatusFilter,
    limit: number,
    after: { readonly startedAt: string; readonly id: string } | null,
  ): Promise<SessionRow[]> {
    const statusFilter =
      status === null
        ? Prisma.empty
        : Prisma.sql`AND s.status = ${status}::gateway.session_status`;
    const cursorFilter =
      after === null
        ? Prisma.empty
        : Prisma.sql`AND (s.started_at, s.id) < (${after.startedAt}::timestamptz, ${after.id}::uuid)`;
    return this.prisma.$queryRaw<SessionRow[]>`
      ${SESSION_SELECT}
       WHERE true ${statusFilter} ${cursorFilter}
       ORDER BY s.started_at DESC, s.id DESC
       LIMIT ${limit}`;
  }

  async findSession(id: string): Promise<SessionRow | null> {
    const rows = await this.prisma.$queryRaw<SessionRow[]>`
      ${SESSION_SELECT}
       WHERE s.id = ${id}::uuid`;
    return rows[0] ?? null;
  }

  /** Newest first; keyset pagination on id. Fixed columns only. */
  async listAudit(limit: number, beforeId: bigint | null): Promise<AuditRow[]> {
    const cursorFilter =
      beforeId === null
        ? Prisma.empty
        : Prisma.sql`WHERE a.id < ${beforeId}::bigint`;
    return this.prisma.$queryRaw<AuditRow[]>`
      SELECT a.id::text AS id, a.ts, a.actor_id::text AS actor_id,
             u.username AS actor_username, a.action, a.target,
             CASE WHEN a.details->>'sessionId' ~
                    '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                  THEN a.details->>'sessionId' END AS session_id
        FROM gateway.audit_log a
        LEFT JOIN gateway.users u ON u.id = a.actor_id
        ${cursorFilter}
       ORDER BY a.id DESC
       LIMIT ${limit}`;
  }

  async verifyAudit(): Promise<{
    valid: boolean;
    checkedEntries: number;
    firstInvalidId: string | null;
  }> {
    const rows = await this.prisma.$queryRaw<
      {
        valid: boolean;
        checked_entries: string | number;
        first_invalid_id: string | null;
      }[]
    >`
      SELECT valid, checked_entries::text AS checked_entries,
             first_invalid_id::text AS first_invalid_id
        FROM gateway.audit_log_verify()`;
    const row = rows[0];
    if (row === undefined) {
      throw new Error('audit verification returned no row');
    }
    return {
      valid: row.valid === true,
      checkedEntries: Number(row.checked_entries),
      firstInvalidId: row.first_invalid_id,
    };
  }

  /**
   * Records a termination request once (who, when, why) and audits it.
   * Repeating it changes nothing: the first request stays.
   */
  async requestTermination(input: {
    readonly actorId: string;
    readonly sessionId: string;
    readonly reason: string;
  }): Promise<TerminationRequest> {
    const release = this.admission.acquire();
    try {
      return await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
        const locked = await tx.$queryRaw<
          { status: string; terminate_requested_at: Date | null }[]
        >`
          SELECT status::text AS status, terminate_requested_at
            FROM gateway.sessions
           WHERE id = ${input.sessionId}::uuid
             FOR UPDATE`;
        // Check authorization after waiting for the session lock. Keep the
        // account, membership and role locked until the request commits.
        const actor = await tx.$queryRaw<{ allowed: boolean }[]>`
          SELECT gateway.lock_session_terminator(${input.actorId}::uuid) AS allowed`;
        if (actor[0]?.allowed !== true) {
          return { kind: 'forbidden' } as const;
        }
        const current = locked[0];
        if (current === undefined) {
          return { kind: 'not_found' } as const;
        }
        if (
          current.status === 'LIVE' &&
          current.terminate_requested_at === null
        ) {
          await tx.$executeRaw`
            UPDATE gateway.sessions
               SET terminate_requested_at = clock_timestamp(),
                   terminate_requested_by = ${input.actorId}::uuid,
                   terminate_reason = ${input.reason}
             WHERE id = ${input.sessionId}::uuid`;
        }
        const rows = await tx.$queryRaw<SessionRow[]>`
          ${SESSION_SELECT}
           WHERE s.id = ${input.sessionId}::uuid`;
        const session = rows[0];
        if (session === undefined) {
          throw new Error('session vanished inside its own transaction');
        }
        if (
          current.status === 'LIVE' &&
          current.terminate_requested_at === null
        ) {
          // The reason is operator text: stored, length-checked, not logged.
          await tx.$queryRaw`
            INSERT INTO gateway.audit_log (actor_id, action, target, details)
            VALUES (${input.actorId}::uuid, ${SESSION_TERMINATE_REQUESTED_ACTION},
                    ${`session:${input.sessionId}`},
                    ${JSON.stringify({
                      sessionId: input.sessionId,
                      ownerId: session.user_id,
                      certificateId: session.certificate_id,
                      reason: input.reason,
                    })}::jsonb)`;
        }
        if (current.status === 'LIVE') {
          return { kind: 'requested', session } as const;
        }
        return current.status === 'KILLED'
          ? ({ kind: 'killed', session } as const)
          : ({ kind: 'ended', session } as const);
      }, TX_OPTIONS);
    } finally {
      release();
    }
  }

  /** One audited access to sensitive data (recording playback). */
  async auditAccess(
    actorId: string,
    action: string,
    sessionId: string,
    details: Record<string, unknown>,
  ): Promise<void> {
    const release = this.admission.acquire();
    try {
      await this.prisma.$queryRaw`
        INSERT INTO gateway.audit_log (actor_id, action, target, details)
        VALUES (${actorId}::uuid, ${action}, ${`session:${sessionId}`},
                ${JSON.stringify({ sessionId, ...details })}::jsonb)`;
    } finally {
      release();
    }
  }

  /**
   * Ends LIVE rows whose deadline passed more than
   * RECONCILE_AFTER_DEADLINE_SECONDS ago (the shell never reported the
   * end). Reconciliation always records ENDED. Each row is
   * audited (actor = the session owner, as for session.ended). Returns the
   * number of rows ended.
   */
  async reconcileStale(limit = 50): Promise<number> {
    const release = this.admission.acquire();
    try {
      return await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
        const ended = await tx.$queryRaw<
          {
            id: string;
            user_id: string;
            status: string;
            expires_at: Date;
            last_heartbeat_at: Date | null;
          }[]
        >`
          WITH stale AS (
            SELECT s.id FROM gateway.sessions s
             WHERE s.status = 'LIVE'
               AND s.expires_at < clock_timestamp()
                     - make_interval(secs => ${RECONCILE_AFTER_DEADLINE_SECONDS})
             ORDER BY s.expires_at
             LIMIT ${limit}
             FOR UPDATE SKIP LOCKED)
          UPDATE gateway.sessions s
             SET status = 'ENDED',
                 ended_at = clock_timestamp(),
                 end_reason = ${RECONCILED_END_REASON}
            FROM stale, gateway.access_requests ar
           WHERE s.id = stale.id AND ar.id = s.request_id
          RETURNING s.id::text AS id, ar.user_id::text AS user_id,
                    s.status::text AS status, s.expires_at, s.last_heartbeat_at`;
        for (const row of ended) {
          await tx.$queryRaw`
            INSERT INTO gateway.audit_log (actor_id, action, target, details)
            VALUES (${row.user_id}::uuid, ${SESSION_RECONCILED_ACTION},
                    ${`session:${row.id}`},
                    ${JSON.stringify({
                      sessionId: row.id,
                      status: row.status,
                      reason: RECONCILED_END_REASON,
                      expiresAt: row.expires_at.toISOString(),
                      lastHeartbeatAt:
                        row.last_heartbeat_at?.toISOString() ?? null,
                      recording: 'unverified_no_end_report',
                    })}::jsonb)`;
        }
        return ended.length;
      }, TX_OPTIONS);
    } finally {
      release();
    }
  }
}
