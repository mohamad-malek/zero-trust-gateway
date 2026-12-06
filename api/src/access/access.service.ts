/**
 * RBAC authorization and access requests (core access flow).
 *
 * Only the authenticated user's id is taken from the request context. The
 * roles the access token guard loaded are NOT used: every decision re-reads
 * account state, role memberships, grants and the target from PostgreSQL in
 * one snapshot (AccessRepository).
 *
 * HTTP success is not the access decision: POST /access/requests answers
 * 201 for every request that was decided and recorded, and the body's
 * `decision` (APPROVED or DENIED) is the authorization result. No session
 * or pending/manual decision is created here.
 *
 * Certificates: when the body carries a validated public key, issuance is
 * checked to be possible BEFORE the decision is recorded (configured, not
 * the CA key). After an APPROVED decision has committed, the certificates
 * module decides again on current data and issues one certificate bound to
 * that key (certificates.repository.ts). The response's `certificate` is
 * null for a DENIED decision or a request without a key. If issuance is
 * refused or fails, the request stays recorded as approved, the HTTP answer
 * is the issuance error (401, 403 or 503), and no certificate exists for
 * it; that approval can never be used for signing later.
 */
import { randomUUID } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import type { CurrentUser } from '../auth/account-state.repository';
import { authRequired } from '../auth/auth-errors';
import { notFound } from './access-errors';
import {
  AccessRepository,
  type AccessRequestRecord,
  type AuthorizedServer,
} from './access.repository';
import type { CreateAccessRequest } from './dto/access-requests';
import {
  CertificatesService,
  type CertificateView,
} from '../certificates/certificates.service';

export interface ServersResponse {
  readonly servers: readonly {
    readonly id: string;
    readonly hostname: string;
    readonly description: string | null;
    readonly environment: string;
    readonly ssh: true;
    readonly maxSessionMinutes: number;
  }[];
}

export interface AccessRequestView {
  readonly requestId: string;
  readonly serverId: string;
  readonly hostname: string;
  readonly reason: string;
  readonly decision: AccessRequestRecord['decision'];
  readonly decisionMethod: AccessRequestRecord['decisionMethod'];
  readonly decisionReason: string | null;
  readonly maxSessionMinutes: number | null;
  readonly riskScore: number | null;
  readonly factorScores: AccessRequestRecord['factorScores'];
  readonly requestedAt: string;
  readonly decidedAt: string | null;
}

export interface AccessRequestCreated extends AccessRequestView {
  /** Issued for an approved request with a public key; otherwise null. */
  readonly certificate: CertificateView | null;
}

function toServer(
  server: AuthorizedServer,
): ServersResponse['servers'][number] {
  return {
    id: server.id,
    hostname: server.hostname,
    description: server.description,
    environment: server.environment,
    ssh: true,
    maxSessionMinutes: server.maxSessionMinutes,
  };
}

/** Explicitly selected safe fields only. */
function toView(record: AccessRequestRecord): AccessRequestView {
  return {
    requestId: record.id,
    serverId: record.serverId,
    hostname: record.hostname,
    reason: record.reason,
    decision: record.decision,
    decisionMethod: record.decisionMethod,
    decisionReason: record.decisionReason,
    maxSessionMinutes: record.maxSessionMinutes,
    riskScore: record.riskScore,
    factorScores: record.factorScores,
    requestedAt: record.requestedAt.toISOString(),
    decidedAt:
      record.decidedAt === null ? null : record.decidedAt.toISOString(),
  };
}

@Injectable()
export class AccessService {
  constructor(
    private readonly repository: AccessRepository,
    private readonly certificates: CertificatesService,
  ) {}

  /** GET /servers: currently authorized, enabled targets. */
  async listServers(user: CurrentUser): Promise<ServersResponse> {
    const listing = await this.repository.listAuthorizedServers(user.id);
    if (listing.kind === 'account_ineligible') {
      throw authRequired();
    }
    return { servers: listing.servers.map(toServer) };
  }

  /** POST /access/requests: decide with RBAC and record the decision. */
  async createRequest(
    user: CurrentUser,
    body: CreateAccessRequest,
    sourceAddress: string,
  ): Promise<AccessRequestCreated> {
    if (body.publicKey !== undefined) {
      this.certificates.assertIssuable(body.publicKey);
    }
    const result = await this.repository.decideAndRecord({
      requestId: randomUUID(),
      userId: user.id,
      serverId: body.serverId,
      reason: body.reason,
      sourceAddress,
    });
    switch (result.kind) {
      case 'account_ineligible':
        throw authRequired();
      case 'unknown_server':
        throw notFound();
      case 'recorded': {
        const view = toView(result.record);
        if (
          result.record.decision !== 'APPROVED' ||
          body.publicKey === undefined
        ) {
          return { ...view, certificate: null };
        }
        const certificate = await this.certificates.issueForRequest(
          user,
          result.record.id,
          body.publicKey,
        );
        return { ...view, certificate };
      }
    }
  }

  /** GET /access/requests/:id: only the caller's own request. */
  async getRequest(
    user: CurrentUser,
    requestId: string,
  ): Promise<AccessRequestView> {
    const record = await this.repository.findOwnRequest(user.id, requestId);
    if (record === null) {
      throw notFound();
    }
    return toView(record);
  }
}
