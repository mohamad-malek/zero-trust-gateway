/**
 * Guard for protected routes.
 *
 * 1. Requires exactly one `Authorization: Bearer <access token>` header.
 * 2. Verifies the token strictly (TokenService: HS256 with the access key,
 *    issuer, audience, purpose, exact claims, 30-minute lifetime). An MFA
 *    enrollment token fails here: different key, audience and purpose.
 * 3. Re-reads the account from the database on EVERY request: it must
 *    still exist, be ACTIVE, not be temporarily locked and have MFA
 *    enabled. Current roles are loaded from the database, never from the
 *    token, so role changes apply to already-issued tokens immediately.
 * Any failure gives the same 401; a database failure gives 503.
 */
import {
  Injectable,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import type { Request } from 'express';
import { AccountStateRepository } from '../account-state.repository';
import { authRequired, authUnavailable } from '../auth-errors';
import { TokenService } from '../tokens/token.service';
import { setCurrentUser } from './request-context';

const BEARER_PATTERN = /^Bearer ([A-Za-z0-9._-]{1,4096})$/;

/** Extracts the bearer token; undefined if absent or malformed. */
export function bearerToken(request: Request): string | undefined {
  const header = request.headers.authorization;
  if (typeof header !== 'string') {
    return undefined;
  }
  return BEARER_PATTERN.exec(header)?.[1];
}

@Injectable()
export class AccessTokenGuard implements CanActivate {
  constructor(
    private readonly tokens: TokenService,
    private readonly accounts: AccountStateRepository,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<Request>();
    const token = bearerToken(request);
    if (token === undefined) {
      throw authRequired();
    }
    let userId: string;
    try {
      userId = this.tokens.verifyAccessToken(token).userId;
    } catch {
      // InvalidTokenError or anything unexpected: never accept the token.
      throw authRequired();
    }
    let user;
    try {
      user = await this.accounts.findCurrentUser(userId);
    } catch (error: unknown) {
      throw authUnavailable(error);
    }
    if (
      user === null ||
      user.status !== 'ACTIVE' ||
      user.temporarilyLocked ||
      !user.mfaEnabled
    ) {
      throw authRequired();
    }
    setCurrentUser(request, user);
    return true;
  }
}
