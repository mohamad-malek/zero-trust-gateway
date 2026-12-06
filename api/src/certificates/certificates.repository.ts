/**
 * Database side of SSH certificate issuance and revocation.
 *
 * ISSUANCE (one READ COMMITTED transaction, lock_timeout 3 s, never retried)
 * runs in the same HTTP call right after the RBAC decision for that request
 * has committed. An approved row is a historical record, not a signing
 * authorization, so everything is decided again on current data:
 *   1. Lock the access request row (FOR NO KEY UPDATE), owner-only. A second
 *      issuance for the same request waits here and then sees the first
 *      certificate.
 *   2. ONE facts statement (one snapshot, time = transaction start, as in
 *      the RBAC decision): account eligibility (ACTIVE, MFA, no lockout),
 *      username and whether it is unique, target and current SSH grants,
 *      and the number of certificates already issued for the request.
 *   3. Checks: request APPROVED, decided at most ISSUANCE_FRESHNESS_SECONDS
 *      ago, no certificate yet (single use), the pure RBAC policy still
 *      approves (disabled target, removed role or grant: refused), the
 *      principal is allowed, and some validity time is left.
 *   4. Insert the certificate row (serial collision fails here, before any
 *      signing), sign through the CA agent, verify the result completely,
 *      then append the certificate.issued audit event (last statement).
 *   5. COMMIT. Only after COMMIT is acknowledged is the certificate returned.
 *      A signing, database or audit failure rolls everything back and no
 *      certificate leaves the process. An unknown COMMIT outcome is logged
 *      (allowlisted event) and the certificate is withheld.
 *
 * REVOCATION: commit first, then publish the KRL (never retried).
 *   The committed database row (revoked = true) plus its certificate.revoked
 *   audit event is the durable revocation intent. The KRL is derived from
 *   it: it must list every revoked serial of the CA, and publication only
 *   ever adds entries, so an effective revocation is never undone.
 *   1. One READ COMMITTED transaction (database work only):
 *      a. Lock the certificate row (FOR NO KEY UPDATE).
 *      b. ONE facts statement after the lock: actor eligibility, whether the
 *         actor currently holds the revoker role, the certificate's owner,
 *         CA, serial and state.
 *      c. Authorization: the owner or a current holder of the revoker role;
 *         anyone else gets the same answer as for a missing certificate.
 *      d. Mark revoked (time = transaction start, fixed reason code), read
 *         all revoked serials of this CA, append the certificate.revoked
 *         audit event (last statement), COMMIT. A failure in any statement,
 *         the audit included, rolls everything back BEFORE the KRL is
 *         touched: nothing is revoked anywhere and the client gets 503.
 *   2. After COMMIT: publishKrl under the Gateway-local KRL file lock
 *      (verify first, merge what is missing). If it fails, the revocation
 *      stays committed, an allowlisted operator event is logged and the
 *      client gets 503.
 *   3. A repeated revocation (already revoked) runs step 2 again: it
 *      verifies the KRL and repairs missing entries, then answers 409; 503
 *      if the KRL cannot be verified or repaired.
 *   4. Unknown COMMIT: the serials are published anyway (fail safe), the
 *      outcome (KRL listed or not) is logged for the operator and the client
 *      gets 503.
 *   A missing or corrupt KRL is never replaced: publication fails closed.
 *
 * Lock order: row locks, then the audit-chain lock (taken by the audit
 * INSERT, always last). The KRL file lock is taken only after the
 * transaction has ended, so it never waits inside a transaction.
 * Only parameterised queries are used (Prisma tagged templates).
 */
import { Injectable, Logger } from '@nestjs/common';
import { Prisma } from '../generated/prisma/client';
import { PrismaService } from '../database/prisma.service';
import { AUTH_LOCK_TIMEOUT_MS } from '../auth/auth.constants';
import { ACCOUNT_ELIGIBLE, DECISION_TIME } from '../access/access.repository';
import { decideAccess, PolicyDataError } from '../access/access-policy';
import { AccessWriteAdmission } from '../access/access-write-admission';
import {
  certificateIssuanceUnknownEvent,
  certificateKrlNotPublishedEvent,
  certificateRevocationUnknownEvent,
  safeCause,
} from '../common/safe-log-events';
import {
  certificateValidity,
  isAllowedPrincipal,
  newSerial,
} from './certificate-profile';
import { SshCertificateAuthority } from './ssh-certificate-authority';
import type { SshPublicKey } from './ssh-public-key';

export const CERTIFICATE_ISSUED_ACTION = 'certificate.issued';
export const CERTIFICATE_REVOKED_ACTION = 'certificate.revoked';

/** Role whose current holders may revoke any user's certificate. */
export const CERTIFICATE_REVOKER_ROLE = 'senior';

/** An approval older than this cannot be turned into a certificate. */
export const ISSUANCE_FRESHNESS_SECONDS = 60;

/** Fixed revocation reason codes (stored and audited). */
export const REVOCATION_REASONS = [
  'user_request',
  'key_compromise',
  'access_withdrawn',
] as const;
export type RevocationReason = (typeof REVOCATION_REASONS)[number];

const ISSUE_TX_OPTIONS = {
  isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted,
  maxWait: 5_000,
  timeout: 10_000,
} as const;

/** Database work only: the KRL is published after COMMIT. */
const REVOKE_TX_OPTIONS = {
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

export interface IssueInput {
  readonly requestId: string;
  readonly userId: string;
  readonly subject: SshPublicKey;
}

export interface IssuedCertificate {
  readonly id: string;
  readonly requestId: string;
  readonly serial: bigint;
  readonly keyId: string;
  readonly principals: readonly string[];
  readonly caFingerprint: string;
  readonly publicKeyFingerprint: string;
  readonly validFrom: Date;
  readonly validUntil: Date;
  /** OpenSSH certificate line, verified against the CA signature. */
  readonly certificate: string;
}

export type IssuanceRefusal =
  | 'not_approved'
  | 'already_issued'
  | 'stale_approval'
  | 'no_longer_authorized'
  | 'principal_not_allowed'
  | 'no_time_left';

export type IssueResult =
  | { readonly kind: 'account_ineligible' }
  | { readonly kind: 'refused'; readonly reason: IssuanceRefusal }
  | { readonly kind: 'issued'; readonly certificate: IssuedCertificate };

export interface RevokeInput {
  readonly certificateId: string;
  readonly actorId: string;
  readonly reason: RevocationReason;
}

export interface RevokedCertificate {
  readonly id: string;
  readonly serial: bigint;
  readonly caFingerprint: string;
  readonly revokedAt: Date;
  readonly reason: RevocationReason;
}

export type RevokeResult =
  | { readonly kind: 'account_ineligible' }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'already_revoked' }
  | { readonly kind: 'revoked'; readonly certificate: RevokedCertificate };

/** Transaction result before the KRL step. */
type Recorded =
  | { readonly kind: 'account_ineligible' }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'already_revoked'; readonly serials: readonly bigint[] }
  | {
      readonly kind: 'revoked';
      readonly serials: readonly bigint[];
      readonly certificate: RevokedCertificate;
    };

/**
 * The revocation is committed, but the KRL could not be verified or
 * updated. Never retried automatically; the client gets 503, and repeating
 * the request repairs the KRL.
 */
export class CertificateRevocationNotPublishedError extends Error {
  constructor(readonly reference: string) {
    super('certificate revocation not published');
    this.name = 'CertificateRevocationNotPublishedError';
  }
}

/** All statements succeeded, COMMIT not confirmed. Never retried. */
export class CertificateOutcomeUnknownError extends Error {
  constructor(readonly reference: string) {
    super('certificate commit outcome unknown');
    this.name = 'CertificateOutcomeUnknownError';
  }
}

interface LockedRequestRow {
  decision: string;
  decided_at: Date | null;
  max_session_minutes: number | null;
  server_id: string;
}

interface IssueFactsRow {
  now: Date;
  account_eligible: boolean;
  username: string | null;
  username_holders: number;
  server_id: string | null;
  hostname: string | null;
  server_enabled: boolean | null;
  granting_roles: number;
  min_minutes: number | null;
  existing_certificates: number;
}

interface RevokeFactsRow {
  actor_eligible: boolean;
  actor_revoker: boolean;
  certificate_id: string | null;
  request_id: string | null;
  owner_id: string | null;
  ca_fingerprint: string | null;
  serial: string | null;
  revoked: boolean | null;
}

function isDate(value: unknown): value is Date {
  return value instanceof Date && Number.isFinite(value.getTime());
}

@Injectable()
export class CertificatesRepository {
  private readonly logger = new Logger('CertificatesRepository');

  constructor(
    private readonly prisma: PrismaService,
    private readonly admission: AccessWriteAdmission,
    private readonly authority: SshCertificateAuthority,
  ) {}

  /** Issues at most one certificate for a just-approved request. */
  async issue(input: IssueInput): Promise<IssueResult> {
    const release = this.admission.acquire();
    try {
      return await this.issueInTransaction(input);
    } finally {
      release();
    }
  }

  /**
   * Revokes one certificate (owner or revoker role): commit, then publish
   * the KRL. A repeated revocation verifies and repairs the KRL.
   */
  async revoke(input: RevokeInput): Promise<RevokeResult> {
    const release = this.admission.acquire();
    try {
      const recorded = await this.revokeInTransaction(input);
      switch (recorded.kind) {
        case 'account_ineligible':
        case 'not_found':
          return recorded;
        case 'already_revoked':
          await this.publishCommitted(input, recorded.serials);
          return { kind: 'already_revoked' };
        case 'revoked':
          await this.publishCommitted(input, recorded.serials);
          return { kind: 'revoked', certificate: recorded.certificate };
      }
    } finally {
      release();
    }
  }

  private async issueInTransaction(input: IssueInput): Promise<IssueResult> {
    const ca = this.authority.ca;
    let statementsDone = false;
    try {
      const result = await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
        const locked = await tx.$queryRaw<LockedRequestRow[]>`
          SELECT ar.decision::text AS decision, ar.decided_at,
                 ar.max_session_minutes, ar.server_id::text AS server_id
            FROM gateway.access_requests ar
           WHERE ar.id = ${input.requestId}::uuid
             AND ar.user_id = ${input.userId}::uuid
             FOR NO KEY UPDATE`;
        const request = locked[0];
        if (locked.length !== 1 || request === undefined) {
          // Created by this same HTTP call: absence is inconsistent data.
          throw new PolicyDataError('issuance request');
        }
        const facts = await this.readIssueFacts(tx, input, request.server_id);
        if (!facts.account_eligible) {
          return { kind: 'account_ineligible' } as const;
        }
        const refuse = (reason: IssuanceRefusal): IssueResult => ({
          kind: 'refused',
          reason,
        });
        if (
          request.decision !== 'APPROVED' ||
          !isDate(request.decided_at) ||
          request.max_session_minutes === null
        ) {
          return refuse('not_approved');
        }
        if (facts.existing_certificates !== 0) {
          return refuse('already_issued');
        }
        const ageMs = facts.now.getTime() - request.decided_at.getTime();
        if (ageMs < 0 || ageMs > ISSUANCE_FRESHNESS_SECONDS * 1000) {
          return refuse('stale_approval');
        }
        const outcome = decideAccess({
          accountEligible: facts.account_eligible,
          server:
            facts.server_id === null
              ? null
              : {
                  id: facts.server_id,
                  hostname: facts.hostname ?? '',
                  enabled: facts.server_enabled === true,
                },
          sshGrantingRoles: facts.granting_roles,
          minGrantMinutes: facts.min_minutes,
        });
        if (outcome.kind !== 'decided') {
          // The target of an existing request cannot vanish (no DELETE).
          throw new PolicyDataError('issuance target');
        }
        if (outcome.decision !== 'APPROVED') {
          return refuse('no_longer_authorized');
        }
        const principal = facts.username;
        if (!isAllowedPrincipal(principal) || facts.username_holders !== 1) {
          return refuse('principal_not_allowed');
        }
        const validity = certificateValidity({
          now: facts.now,
          decidedAt: request.decided_at,
          approvedMinutes: request.max_session_minutes,
          currentMinutes: outcome.maxSessionMinutes,
        });
        if (validity === null) {
          return refuse('no_time_left');
        }
        const serial = newSerial();
        const keyId = input.requestId;
        const inserted = await tx.$queryRaw<{ id: string }[]>`
          INSERT INTO gateway.certificates
            (request_id, ca_fingerprint, serial, key_id,
             public_key_fingerprint, principals, valid_from, valid_until)
          VALUES (${input.requestId}::uuid, ${ca.fingerprint}, ${serial},
                  ${keyId}, ${input.subject.fingerprint},
                  ARRAY[${principal}]::text[],
                  ${validity.validFrom}::timestamptz,
                  ${validity.validUntil}::timestamptz)
          RETURNING id::text AS id`;
        const certificateId = inserted[0]?.id;
        if (inserted.length !== 1 || certificateId === undefined) {
          throw new PolicyDataError('certificate insert');
        }
        const line = await this.authority.sign({
          subject: input.subject,
          serial,
          keyId,
          principal,
          validity,
        });
        // Public metadata only; the certificate text itself is not audited.
        await tx.$queryRaw`
          INSERT INTO gateway.audit_log (actor_id, action, target, details)
          VALUES (${input.userId}::uuid, ${CERTIFICATE_ISSUED_ACTION},
                  ${`certificate:${certificateId}`},
                  ${JSON.stringify({
                    certificateId,
                    requestId: input.requestId,
                    serverId: request.server_id,
                    caFingerprint: ca.fingerprint,
                    serial: serial.toString(10),
                    keyId,
                    publicKeyFingerprint: input.subject.fingerprint,
                    principals: [principal],
                    validFrom: validity.validFrom.toISOString(),
                    validUntil: validity.validUntil.toISOString(),
                  })}::jsonb)`;
        statementsDone = true;
        return {
          kind: 'issued',
          certificate: {
            id: certificateId,
            requestId: input.requestId,
            serial,
            keyId,
            principals: [principal],
            caFingerprint: ca.fingerprint,
            publicKeyFingerprint: input.subject.fingerprint,
            validFrom: validity.validFrom,
            validUntil: validity.validUntil,
            certificate: line,
          },
        } as const;
      }, ISSUE_TX_OPTIONS);
      return result;
    } catch (error: unknown) {
      if (statementsDone) {
        this.logger.error(
          certificateIssuanceUnknownEvent(input.requestId, input.userId, error),
        );
        throw new CertificateOutcomeUnknownError(input.requestId);
      }
      this.logger.error(
        `CERTIFICATE NOT ISSUED: transaction rolled back (request=${input.requestId} cause=${safeCause(error)})`,
      );
      throw error;
    }
  }

  /** Statement 2 of issuance: every fact, one snapshot, one time. */
  private async readIssueFacts(
    tx: Tx,
    input: IssueInput,
    serverId: string,
  ): Promise<IssueFactsRow> {
    const rows = await tx.$queryRaw<IssueFactsRow[]>`
      WITH ${DECISION_TIME},
      me AS (SELECT u.username FROM gateway.users u
              WHERE u.id = ${input.userId}::uuid)
      SELECT t.now,
             EXISTS (SELECT 1 FROM gateway.users u
                      WHERE u.id = ${input.userId}::uuid AND ${ACCOUNT_ELIGIBLE})
               AS account_eligible,
             (SELECT username FROM me) AS username,
             (SELECT count(*)::int FROM gateway.users u2
               WHERE u2.username = (SELECT username FROM me))
               AS username_holders,
             s.id::text AS server_id, s.hostname, s.enabled AS server_enabled,
             g.granting_roles, g.min_minutes,
             (SELECT count(*)::int FROM gateway.certificates c
               WHERE c.request_id = ${input.requestId}::uuid)
               AS existing_certificates
        FROM t
        LEFT JOIN gateway.servers s ON s.id = ${serverId}::uuid
        CROSS JOIN LATERAL (
          SELECT count(*)::int AS granting_roles,
                 min(rp.max_session_minutes)::int AS min_minutes
            FROM gateway.user_roles ur
            JOIN gateway.role_permissions rp ON rp.role_id = ur.role_id
           WHERE ur.user_id = ${input.userId}::uuid
             AND rp.server_id = ${serverId}::uuid
             AND rp.can_ssh) g`;
    const row = rows[0];
    if (rows.length !== 1 || row === undefined || !isDate(row.now)) {
      throw new PolicyDataError('issuance facts');
    }
    return row;
  }

  /**
   * The revocation transaction. It records the revocation (the durable
   * intent) and returns the revoked serials of this CA that the KRL must
   * list. It never touches the KRL. If every statement succeeded but COMMIT
   * is not acknowledged, it still publishes the serials (fail safe: the
   * certificate is refused either way), logs the outcome for the operator
   * and throws CertificateOutcomeUnknownError.
   */
  private async revokeInTransaction(input: RevokeInput): Promise<Recorded> {
    const ca = this.authority.ca;
    let pending: readonly bigint[] | null = null;
    try {
      return await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('lock_timeout', ${`${AUTH_LOCK_TIMEOUT_MS}ms`}, true)`;
        await tx.$executeRaw`
          SELECT c.id FROM gateway.certificates c
           WHERE c.id = ${input.certificateId}::uuid
             FOR NO KEY UPDATE`;
        const rows = await tx.$queryRaw<RevokeFactsRow[]>`
          WITH ${DECISION_TIME}
          SELECT EXISTS (SELECT 1 FROM gateway.users u
                          WHERE u.id = ${input.actorId}::uuid
                            AND ${ACCOUNT_ELIGIBLE}) AS actor_eligible,
                 EXISTS (SELECT 1 FROM gateway.user_roles ur
                           JOIN gateway.roles r ON r.id = ur.role_id
                          WHERE ur.user_id = ${input.actorId}::uuid
                            AND r.name = ${CERTIFICATE_REVOKER_ROLE})
                   AS actor_revoker,
                 c.id::text AS certificate_id,
                 c.request_id::text AS request_id,
                 ar.user_id::text AS owner_id,
                 c.ca_fingerprint, c.serial::text AS serial, c.revoked
            FROM t
            LEFT JOIN gateway.certificates c
              ON c.id = ${input.certificateId}::uuid
            LEFT JOIN gateway.access_requests ar ON ar.id = c.request_id`;
        const facts = rows[0];
        if (rows.length !== 1 || facts === undefined) {
          throw new PolicyDataError('revocation facts');
        }
        if (!facts.actor_eligible) {
          return { kind: 'account_ineligible' } as const;
        }
        if (
          facts.certificate_id === null ||
          (facts.owner_id !== input.actorId && !facts.actor_revoker)
        ) {
          return { kind: 'not_found' } as const;
        }
        if (facts.revoked === true) {
          // Repeated revocation: the KRL is verified (and repaired) below.
          return {
            kind: 'already_revoked',
            serials: await this.revokedSerials(tx),
          } as const;
        }
        if (
          facts.ca_fingerprint !== ca.fingerprint ||
          facts.serial === null ||
          !/^[0-9]{1,19}$/.test(facts.serial)
        ) {
          // Issued by a different CA: this KRL cannot revoke it.
          throw new PolicyDataError('certificate CA');
        }
        const updated = await tx.$queryRaw<{ revoked_at: Date }[]>`
          UPDATE gateway.certificates
             SET revoked = true,
                 revoked_at = transaction_timestamp(),
                 revocation_reason = ${input.reason}
           WHERE id = ${input.certificateId}::uuid AND NOT revoked
          RETURNING revoked_at`;
        const revokedAt = updated[0]?.revoked_at;
        if (updated.length !== 1 || !isDate(revokedAt)) {
          throw new PolicyDataError('revocation update');
        }
        const serials = await this.revokedSerials(tx);
        await tx.$queryRaw`
          INSERT INTO gateway.audit_log (actor_id, action, target, details)
          VALUES (${input.actorId}::uuid, ${CERTIFICATE_REVOKED_ACTION},
                  ${`certificate:${input.certificateId}`},
                  ${JSON.stringify({
                    certificateId: input.certificateId,
                    requestId: facts.request_id,
                    ownerId: facts.owner_id,
                    caFingerprint: ca.fingerprint,
                    serial: facts.serial,
                    reason: input.reason,
                    revokedAt: revokedAt.toISOString(),
                    byRevokerRole: facts.owner_id !== input.actorId,
                  })}::jsonb)`;
        pending = serials;
        return {
          kind: 'revoked',
          serials,
          certificate: {
            id: input.certificateId,
            serial: BigInt(facts.serial),
            caFingerprint: ca.fingerprint,
            revokedAt,
            reason: input.reason,
          },
        } as const;
      }, REVOKE_TX_OPTIONS);
    } catch (error: unknown) {
      if (pending !== null) {
        // COMMIT not acknowledged: the revocation may or may not be stored.
        // Publish anyway (adding to the KRL only refuses the certificate).
        const listed = await this.authority.publishRevocations(pending).then(
          () => true,
          () => false,
        );
        this.logger.error(
          certificateRevocationUnknownEvent(
            input.certificateId,
            input.actorId,
            listed,
            error,
          ),
        );
        throw new CertificateOutcomeUnknownError(input.certificateId);
      }
      this.logger.error(
        `CERTIFICATE NOT REVOKED: transaction rolled back (certificate=${input.certificateId} cause=${safeCause(error)})`,
      );
      throw error;
    }
  }

  /**
   * After the revocation is committed: the KRL must list every revoked
   * serial of this CA. On failure the committed revocation stays (it is
   * never undone), an operator event is logged, and the client gets 503;
   * repeating the revocation request verifies and repairs the KRL.
   */
  private async publishCommitted(
    input: RevokeInput,
    serials: readonly bigint[],
  ): Promise<void> {
    if (serials.length === 0) {
      // Only possible for a certificate of another CA: nothing to publish.
      return;
    }
    try {
      await this.authority.publishRevocations(serials);
    } catch (error: unknown) {
      this.logger.error(
        certificateKrlNotPublishedEvent(
          input.certificateId,
          input.actorId,
          error,
        ),
      );
      throw new CertificateRevocationNotPublishedError(input.certificateId);
    }
  }

  /** All revoked serials of the configured CA (what the KRL must list). */
  private async revokedSerials(tx: Tx): Promise<bigint[]> {
    const rows = await tx.$queryRaw<{ serial: string }[]>`
      SELECT serial::text AS serial FROM gateway.certificates
       WHERE ca_fingerprint = ${this.authority.ca.fingerprint} AND revoked
       ORDER BY serial`;
    return rows.map((row) => {
      if (!/^[0-9]{1,19}$/.test(row.serial)) {
        throw new PolicyDataError('revoked serials');
      }
      return BigInt(row.serial);
    });
  }
}
