/**
 * Local service authentication for /internal/*.
 *
 * Two independent checks, both required:
 *   1. The TCP peer is a loopback address (the API also binds only to
 *      127.0.0.1; this is a second layer). Forwarding headers are ignored,
 *      and a request that came through the reverse proxy is refused.
 *   2. The request carries `Authorization: Bearer <token>` whose SHA-256
 *      digest equals the configured digest (constant-time comparison). The
 *      token is a random secret readable only by the gateway shell's
 *      service account; ordinary Gateway users cannot read it.
 *
 * Fail closed: not configured -> 503 (never open); anything else wrong ->
 * the same 401 as the other routes. The token is never logged.
 */
import {
  CanActivate,
  Inject,
  Injectable,
  type ExecutionContext,
} from '@nestjs/common';
import { createHash, timingSafeEqual } from 'node:crypto';
import type { Request } from 'express';
import { authRequired } from '../auth/auth-errors';
import { proxiedClientAddress } from '../auth/guards/trusted-proxy';
import { accessUnavailable } from '../access/access-errors';
import { SESSION_CONFIG, type SessionConfig } from './session-config';

const BEARER = /^Bearer ([\x21-\x7e]{32,256})$/;

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

/** Digest comparison without an early exit. */
export function tokenMatches(header: unknown, expected: Buffer): boolean {
  const token =
    typeof header === 'string' ? BEARER.exec(header)?.[1] : undefined;
  // Always hash something, so a missing header costs the same as a wrong one.
  const digest = createHash('sha256')
    .update(token ?? '')
    .digest();
  return token !== undefined && timingSafeEqual(digest, expected);
}

@Injectable()
export class InternalServiceGuard implements CanActivate {
  constructor(
    @Inject(SESSION_CONFIG) private readonly config: SessionConfig | null,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    if (this.config === null) {
      throw accessUnavailable();
    }
    const request = context.switchToHttp().getRequest<Request>();
    // A request that came through the reverse proxy is never internal.
    if (proxiedClientAddress(request) !== undefined) {
      throw authRequired();
    }
    const peer = request.socket.remoteAddress;
    if (peer === undefined || !LOOPBACK.has(peer)) {
      throw authRequired();
    }
    if (!tokenMatches(request.headers.authorization, this.config.tokenDigest)) {
      throw authRequired();
    }
    return true;
  }
}
