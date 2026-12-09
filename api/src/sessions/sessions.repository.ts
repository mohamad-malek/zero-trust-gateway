/**
 * Database side of the gateway shell's session claim and session end.
 *
 * CLAIM (POST /internal/grants/check) is ONE READ COMMITTED transaction,
 * lock_timeout 3 s, never retried. The first-hop certificate was verified
 * cryptographically before this point (sessions.service.ts); here it is
 * bound to the database and everything is decided again on CURRENT data:
 *   1. Find the certificate by (CA fingerprint, serial) and lock its row
 *      (FOR NO KEY UPDATE). The lock is what makes a claim atomic: two
 *      concurrent claims, and a claim racing a revocation, queue here, and
 *      the second one sees the first one's effect.
 *   2. Cross-check the certificate's own fields with the stored row (key id =
 *      request id, public key fingerprint, principals, validity window).
 *   3. ONE facts statement (one snapshot, time = transaction start, as in
 *      issuance): account (ACTIVE, MFA, no lockout), username, the request's
 *      target and its address from the trusted inventory, current SSH grants,
 *      and how many sessions this certificate already has.
 *   4. Decide, in this order: revoked, expired / not yet valid, wrong user,
 *      account, request not approved, WRONG TARGET (before the claim, so a
 *      substituted target does not use up the claim), grants withdrawn or
 *      target disabled, principal, ALREADY CLAIMED. The first failure is a
 *      denial; the denial is audited (session.denied) in the same
 *      transaction and nothing else is written.
 *   5. Claim: insert the session row (one session per certificate, ever;
 *      the row lock above makes the "no session yet" check race-free, no
 *      unique index or migration needed). The deadline is
 *      transaction time + min(approved minutes, current grant minutes).
 *   6. Sign the second-hop certificate (separate profile, throw-away key)
 *      through the CA agent, verified like every issued certificate.
 *   7. Append the session.started audit event (last statement) and COMMIT.
 *      The certificate is released only after COMMIT is acknowledged. A
 *      failure anywhere rolls everything back (the claim is NOT used up). An
 *      unknown COMMIT outcome is logged (allowlisted event), the certificate
 *      is withheld, and the claim may be used up: the user requests again.
 *
 * Lock order: the certificate row, then the audit-chain lock (taken by the
 * audit INSERT, always last), as in issuance and revocation.
 *
 * END (POST /internal/sessions/:id/end) updates one LIVE session to ENDED
 * (or KILLED for "terminated") and appends session.ended, in one
 * transaction. A session that is not LIVE (or unknown) is "not_found".
 * Phase 3: the end also stores the recording path (computed HERE from the
 * configured directory and the session id, never taken from the request),
 * its SHA-256 and size, and the digest is part of the audited details, so
 * the hash chain vouches for it.
 *
 * HEARTBEAT records liveness of a LIVE session and answers whether a
 * termination was requested.
 * Only parameterised queries are used (Prisma tagged templates).
 */
import { Inject, Injectable, Logger } from '@nestjs/common';
import { performance } from 'node:perf_hooks';
import { Prisma } from '../generated/prisma/client';
import { PrismaService } from '../database/prisma.service';
import { AUTH_LOCK_TIMEOUT_MS } from '../auth/auth.constants';
import { ACCOUNT_ELIGIBLE, DECISION_TIME } from '../access/access.repository';
import { decideAccess, PolicyDataError } from '../access/access-policy';
import { AccessWriteAdmission } from '../access/access-write-admission';
import {
  isAllowedPrincipal,
  newSerial,
} from '../certificates/certificate-profile';
import { SshCertificateAuthority } from '../certificates/ssh-certificate-authority';
import type { DecodedCertificate } from '../certificates/ssh-certificate';
import type { SshPublicKey } from '../certificates/ssh-public-key';
import { safeCause, sessionClaimUnknownEvent } from '../common/safe-log-events';
import {
  SESSION_CONFIG,
  isUnicastIpv4,
  type SessionConfig,
} from './session-config';
import type {
  RecordingReport,
  SessionEndReason,
} from './dto/internal-requests';
import {
  secondHopPrincipal,
  secondHopProfile,
  secondHopValidity,
} from './second-hop-profile';

export const SESSION_STARTED_ACTION = 'session.started';
export const SESSION_DENIED_ACTION = 'session.denied';
export const SESSION_ENDED_ACTION = 'session.ended';

const TX_OPTIONS = {
  isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted,
  maxWait: 5_000,
  timeout: 10_000,
} as const;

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

/** Fixed denial codes: audited and returned to the gateway shell. */
export type DenialReason =
  | 'invalid_certificate'
  | 'unknown_certificate'
  | 'certificate_mismatch'
  | 'revoked'
  | 'not_yet_valid'
  | 'expired'
  | 'wrong_user'
  | 'account_ineligible'
  | 'not_approved'
  | 'wrong_target'
  | 'no_longer_authorized'
  | 'principal_not_allowed'
  | 'already_claimed';

export interface ClaimInput {
  /** The signature-verified first-hop certificate. */
  readonly certificate: DecodedCertificate;
  /** The Unix account of the SSH session (set by sudo, not by the client). */
  readonly username: string;
  readonly target: string;
  /** The throw-away key the second-hop certificate is signed for. */
  readonly publicKey: SshPublicKey;
}

export interface SessionGrant {
  readonly sessionId: string;
  readonly hostname: string;
  readonly ip: string;
  readonly port: number;
  readonly loginUser: string;
  readonly expiresAt: Date;
  /** Whole seconds left, measured by this process (no clock comparison). */
  readonly remainingSeconds: number;
  readonly sourceAddress: string;
  /** The second-hop certificate line, verified against the CA signature. */
  readonly certificate: string;
}

export type ClaimResult =
  | { readonly kind: 'denied'; readonly reason: DenialReason }
  | { readonly kind: 'granted'; readonly grant: SessionGrant };

export type EndResult = 'ended' | 'not_found';

/** All claim statements succeeded, COMMIT not confirmed. Never retried. */
export class SessionOutcomeUnknownError extends Error {
  constructor(readonly reference: string) {
    super('session claim commit outcome unknown');
    this.name = 'SessionOutcomeUnknownError';
  }
}

interface CertificateRow {
  id: string;
  request_id: string;
  key_id: string;
  public_key_fingerprint: string;
  principals: string[];
  valid_from: Date;
  valid_until: Date;
  revoked: boolean;
  user_id: string;
  server_id: string;
  decision: string;
  max_session_minutes: number | null;
}

interface FactsRow {
  now: Date;
  account_eligible: boolean;
  username: string | null;
  username_holders: number;
  server_id: string | null;
  hostname: string | null;
  ip: string | null;
  ssh_port: number | null;
  server_enabled: boolean | null;
  granting_roles: number;
  min_minutes: number | null;
  existing_sessions: number;
}

function isDate(value: unknown): value is Date {
  return value instanceof Date && Number.isFinite(value.getTime());
}

const seconds = (date: Date): bigint =>
  BigInt(Math.floor(date.getTime() / 1000));

function sameList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

@Injectable()
export class SessionsRepository {
  private readonly logger = new Logger('SessionsRepository');

  constructor(
    private readonly prisma: PrismaService,
    private readonly admission: AccessWriteAdmission,
    private readonly authority: SshCertificateAuthority,
    @Inject(SESSION_CONFIG) private readonly config: SessionConfig | null,
  ) {}

  private get recordingDir(): string | null {
    return this.config?.recordingDir ?? null;
  }

  /**
   * Liveness of one LIVE session. Returns null if the session is not LIVE
   * (the shell then has nothing to keep alive), else whether termination
   * was requested.
   */
  async heartbeat(
    sessionId: string,
  ): Promise<{ readonly terminate: boolean } | null> {
    const rows = await this.prisma.$queryRaw<{ terminate: boolean }[]>`
      UPDATE gateway.sessions
         SET last_heartbeat_at = clock_timestamp()
       WHERE id = ${sessionId}::uuid AND status = 'LIVE'
      RETURNING terminate_requested_at IS NOT NULL AS terminate`;
    const row = rows[0];
    return row === undefined ? null : { terminate: row.terminate === true };
  }

  /** Verifies, claims and signs, or denies. See the header. */
  async claim(input: ClaimInput): Promise<ClaimResult> {
    const release = this.admission.acquire();
    try {
      return await this.claimInTransaction(input);
    } finally {
      release();
    }
  }

  /** Ends one LIVE session and audits it. */
  async end(input: {
    readonly sessionId: string;
    readonly reason: SessionEndReason;
    readonly bytesIn: number;
    readonly bytesOut: number;
    readonly recording?: RecordingReport | null;
  }): Promise<EndResult> {
    const recording = input.recording ?? null;
    const recordingPath =
      recording === null || this.recordingDir === null
        ? null
        : `${this.recordingDir}/${input.sessionId}.cast`;
    const release = this.admission.acquire();
    try {
      return await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
        // A fixed literal (never client text); it coerces to the enum.
        const acknowledged = input.reason === 'termination_acknowledged';
        const status =
          input.reason === 'terminated' || acknowledged
            ? Prisma.sql`'KILLED'`
            : Prisma.sql`'ENDED'`;
        const rows = await tx.$queryRaw<
          {
            user_id: string;
            request_id: string;
            certificate_id: string;
            status: string;
          }[]
        >`
          UPDATE gateway.sessions s
             SET status = ${status},
                 ended_at = transaction_timestamp(),
                 end_reason = ${input.reason},
                 bytes_in = ${String(input.bytesIn)}::bigint,
                 bytes_out = ${String(input.bytesOut)}::bigint,
                 recording_path = COALESCE(${recordingPath}, s.recording_path),
                 recording_sha256 = COALESCE(${recordingPath === null ? null : (recording?.sha256 ?? null)}, s.recording_sha256),
                 recording_bytes = COALESCE(${recordingPath === null || recording === null ? null : String(recording.bytes)}::bigint, s.recording_bytes),
                 recording_truncated = CASE WHEN ${recordingPath}::text IS NULL
                                            THEN s.recording_truncated
                                            ELSE ${recording?.truncated ?? false} END
            FROM gateway.access_requests ar
           WHERE s.id = ${input.sessionId}::uuid AND s.status = 'LIVE'
             AND (NOT ${acknowledged} OR s.terminate_requested_at IS NOT NULL)
             AND ar.id = s.request_id
          RETURNING ar.user_id::text AS user_id, s.request_id::text AS request_id,
                    s.certificate_id::text AS certificate_id, s.status::text AS status`;
        const row = rows[0];
        if (rows.length === 0 || row === undefined) {
          return 'not_found' as const;
        }
        await this.audit(
          tx,
          row.user_id,
          SESSION_ENDED_ACTION,
          input.sessionId,
          {
            sessionId: input.sessionId,
            requestId: row.request_id,
            certificateId: row.certificate_id,
            status: row.status,
            reason: input.reason,
            bytesIn: input.bytesIn,
            bytesOut: input.bytesOut,
            recordingSha256:
              recordingPath === null ? null : (recording?.sha256 ?? null),
            recordingBytes:
              recordingPath === null ? null : (recording?.bytes ?? null),
            recordingTruncated:
              recordingPath !== null && recording?.truncated === true,
          },
        );
        return 'ended' as const;
      }, TX_OPTIONS);
    } finally {
      release();
    }
  }

  private async claimInTransaction(input: ClaimInput): Promise<ClaimResult> {
    const config = this.config;
    if (config === null) {
      throw new Error('gateway sessions are not configured');
    }
    const ca = this.authority.ca;
    const cert = input.certificate;
    const startedAt = performance.now();
    let statementsDone = false;
    const known: { certificateId: string | null; ownerId: string | null } = {
      certificateId: null,
      ownerId: null,
    };
    try {
      return await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
        const found = await tx.$queryRaw<CertificateRow[]>`
          SELECT c.id::text AS id, c.request_id::text AS request_id, c.key_id,
                 c.public_key_fingerprint, c.principals, c.valid_from,
                 c.valid_until, c.revoked, ar.user_id::text AS user_id,
                 ar.server_id::text AS server_id, ar.decision::text AS decision,
                 ar.max_session_minutes
            FROM gateway.certificates c
            JOIN gateway.access_requests ar ON ar.id = c.request_id
           WHERE c.ca_fingerprint = ${ca.fingerprint} AND c.serial = ${cert.serial}
             FOR NO KEY UPDATE OF c`;
        const row = found[0];
        if (row === undefined) {
          // Unattributable: nothing to audit against.
          return { kind: 'denied', reason: 'unknown_certificate' } as const;
        }
        known.certificateId = row.id;
        known.ownerId = row.user_id;
        const deny = async (reason: DenialReason): Promise<ClaimResult> => {
          await this.audit(
            tx,
            row.user_id,
            SESSION_DENIED_ACTION,
            `certificate:${row.id}`,
            {
              certificateId: row.id,
              requestId: row.request_id,
              reason,
              presentedUsername: input.username,
              requestedTarget: input.target,
            },
          );
          return { kind: 'denied', reason };
        };

        if (
          row.key_id !== cert.keyId ||
          row.request_id !== cert.keyId ||
          row.public_key_fingerprint !== cert.subject.fingerprint ||
          !sameList(row.principals, cert.principals) ||
          !isDate(row.valid_from) ||
          !isDate(row.valid_until) ||
          seconds(row.valid_from) !== cert.validAfter ||
          seconds(row.valid_until) !== cert.validBefore
        ) {
          return deny('certificate_mismatch');
        }
        const facts = await this.readFacts(tx, row);
        if (row.revoked) {
          return deny('revoked');
        }
        const nowSeconds = seconds(facts.now);
        if (nowSeconds < cert.validAfter) {
          return deny('not_yet_valid');
        }
        if (nowSeconds >= cert.validBefore) {
          return deny('expired');
        }
        if (
          facts.username === null ||
          facts.username !== input.username ||
          cert.principals.length !== 1 ||
          cert.principals[0] !== input.username
        ) {
          return deny('wrong_user');
        }
        if (!facts.account_eligible) {
          return deny('account_ineligible');
        }
        if (
          row.decision !== 'APPROVED' ||
          row.max_session_minutes === null ||
          facts.server_id === null ||
          facts.hostname === null
        ) {
          return deny('not_approved');
        }
        if (facts.hostname !== input.target) {
          return deny('wrong_target');
        }
        const outcome = decideAccess({
          accountEligible: facts.account_eligible,
          server: {
            id: facts.server_id,
            hostname: facts.hostname,
            enabled: facts.server_enabled === true,
          },
          sshGrantingRoles: facts.granting_roles,
          minGrantMinutes: facts.min_minutes,
        });
        if (outcome.kind !== 'decided') {
          throw new PolicyDataError('session decision');
        }
        if (outcome.decision !== 'APPROVED') {
          return deny('no_longer_authorized');
        }
        if (
          !isAllowedPrincipal(facts.username) ||
          facts.username_holders !== 1
        ) {
          return deny('principal_not_allowed');
        }
        if (facts.existing_sessions !== 0) {
          return deny('already_claimed');
        }
        const ip = facts.ip;
        const port = facts.ssh_port;
        if (
          ip === null ||
          !isUnicastIpv4(ip) ||
          port === null ||
          !Number.isSafeInteger(port) ||
          port < 1 ||
          port > 65_535
        ) {
          // The trusted inventory holds something this shell cannot dial.
          throw new PolicyDataError('target address');
        }

        // ---- claim -----------------------------------------------------
        const minutes = Math.min(
          row.max_session_minutes,
          outcome.maxSessionMinutes,
        );
        const claimed = await tx.$queryRaw<{ id: string; expires_at: Date }[]>`
          INSERT INTO gateway.sessions (request_id, certificate_id, started_at, expires_at)
          VALUES (${row.request_id}::uuid, ${row.id}::uuid, transaction_timestamp(),
                  transaction_timestamp() + make_interval(mins => ${minutes}::int))
          RETURNING id::text AS id, expires_at`;
        const session = claimed[0];
        if (
          claimed.length !== 1 ||
          session === undefined ||
          !isDate(session.expires_at)
        ) {
          throw new PolicyDataError('session insert');
        }
        const validity = secondHopValidity(facts.now, session.expires_at);
        if (validity === null) {
          throw new PolicyDataError('second-hop validity');
        }
        const hopSerial = newSerial();
        const hopPrincipal = secondHopPrincipal(facts.username);
        const line = await this.authority.sign({
          subject: input.publicKey,
          serial: hopSerial,
          keyId: session.id,
          principal: hopPrincipal,
          validity,
          profile: secondHopProfile(config.sourceAddress),
        });
        // Public metadata only; the certificate text is not audited.
        await this.audit(
          tx,
          row.user_id,
          SESSION_STARTED_ACTION,
          `session:${session.id}`,
          {
            sessionId: session.id,
            requestId: row.request_id,
            certificateId: row.id,
            serverId: facts.server_id,
            hostname: facts.hostname,
            expiresAt: session.expires_at.toISOString(),
            maxSessionMinutes: minutes,
            hop2Serial: hopSerial.toString(10),
            hop2KeyId: session.id,
            hop2Principal: hopPrincipal,
            hop2PublicKeyFingerprint: input.publicKey.fingerprint,
            hop2ValidUntil: validity.validUntil.toISOString(),
            sourceAddress: config.sourceAddress,
          },
        );
        statementsDone = true;
        const elapsed = (performance.now() - startedAt) / 1000;
        return {
          kind: 'granted',
          grant: {
            sessionId: session.id,
            hostname: facts.hostname,
            ip,
            port,
            loginUser: facts.username,
            expiresAt: session.expires_at,
            remainingSeconds: Math.max(1, Math.floor(minutes * 60 - elapsed)),
            sourceAddress: config.sourceAddress,
            certificate: line,
          },
        } as const;
      }, TX_OPTIONS);
    } catch (error: unknown) {
      if (statementsDone) {
        this.logger.error(
          sessionClaimUnknownEvent(
            known.certificateId ?? '',
            known.ownerId ?? '',
            error,
          ),
        );
        throw new SessionOutcomeUnknownError(known.certificateId ?? 'unknown');
      }
      this.logger.error(
        `SESSION NOT CLAIMED: transaction rolled back (cause=${safeCause(error)})`,
      );
      throw error;
    }
  }

  /** The one facts statement of a claim: one snapshot, one time. */
  private async readFacts(tx: Tx, row: CertificateRow): Promise<FactsRow> {
    const rows = await tx.$queryRaw<FactsRow[]>`
      WITH ${DECISION_TIME},
      me AS (SELECT u.username FROM gateway.users u
              WHERE u.id = ${row.user_id}::uuid)
      SELECT t.now,
             EXISTS (SELECT 1 FROM gateway.users u
                      WHERE u.id = ${row.user_id}::uuid AND ${ACCOUNT_ELIGIBLE})
               AS account_eligible,
             (SELECT username FROM me) AS username,
             (SELECT count(*)::int FROM gateway.users u2
               WHERE u2.username = (SELECT username FROM me))
               AS username_holders,
             s.id::text AS server_id, s.hostname, host(s.ip) AS ip,
             s.ssh_port, s.enabled AS server_enabled,
             g.granting_roles, g.min_minutes,
             (SELECT count(*)::int FROM gateway.sessions x
               WHERE x.certificate_id = ${row.id}::uuid) AS existing_sessions
        FROM t
        LEFT JOIN gateway.servers s ON s.id = ${row.server_id}::uuid
        CROSS JOIN LATERAL (
          SELECT count(*)::int AS granting_roles,
                 min(rp.max_session_minutes)::int AS min_minutes
            FROM gateway.user_roles ur
            JOIN gateway.role_permissions rp ON rp.role_id = ur.role_id
           WHERE ur.user_id = ${row.user_id}::uuid
             AND rp.server_id = ${row.server_id}::uuid
             AND rp.can_ssh) g`;
    const facts = rows[0];
    if (rows.length !== 1 || facts === undefined || !isDate(facts.now)) {
      throw new PolicyDataError('session facts');
    }
    return facts;
  }

  private async audit(
    tx: Tx,
    actorId: string,
    action: string,
    target: string,
    details: Record<string, unknown>,
  ): Promise<void> {
    await tx.$queryRaw`
      INSERT INTO gateway.audit_log (actor_id, action, target, details)
      VALUES (${actorId}::uuid, ${action}, ${target},
              ${JSON.stringify(details)}::jsonb)`;
  }
}
