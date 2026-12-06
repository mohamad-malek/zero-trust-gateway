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
 * `decision` (APPROVED or DENIED) is the authorization result. No
 * certificate, session or pending/manual decision is created here; the
 * response's `certificate` is always null.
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
  /** No certificate is issued by RBAC authorization (next gate). */
  readonly certificate: null;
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
  constructor(private readonly repository: AccessRepository) {}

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
      case 'recorded':
        return { ...toView(result.record), certificate: null };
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
