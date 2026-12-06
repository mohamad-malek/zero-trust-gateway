/**
 * Guard for the write routes POST /access/requests and
 * POST /certificates/:id/revoke: bounded admission (one shared set of
 * permits, provided by CertificatesModule), then the unchanged access token
 * guard.
 *
 *   1. Local token check (no database): the bearer header and the access
 *      token are verified exactly as the access token guard does. A missing
 *      or invalid token is 401 and takes no permit, so overload never hides
 *      an authentication failure.
 *   2. Admission (access-request-admission.ts): one permit, or an immediate
 *      generic 503 (AccessOverloadedError) with no database access.
 *   3. The shared AccessTokenGuard runs unchanged: it verifies the token
 *      again and re-reads the current account state and roles from the
 *      database. Token claims never replace that check.
 *   A failure in step 3 (401 or 503) releases the permit after the lookup
 *   has settled. On success the permit is handed to the handler, which
 *   releases it when its database work has settled.
 */
import {
  Injectable,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { authRequired } from '../auth/auth-errors';
import {
  AccessTokenGuard,
  bearerToken,
} from '../auth/guards/access-token.guard';
import { TokenService } from '../auth/tokens/token.service';
import {
  AccessRequestAdmission,
  attachLease,
} from './access-request-admission';

@Injectable()
export class AccessRequestAdmissionGuard implements CanActivate {
  constructor(
    private readonly tokens: TokenService,
    private readonly accessToken: AccessTokenGuard,
    private readonly admission: AccessRequestAdmission,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const http = context.switchToHttp();
    const request = http.getRequest<Request>();
    const response = http.getResponse<Response>();

    const token = bearerToken(request);
    if (token === undefined) {
      throw authRequired();
    }
    try {
      this.tokens.verifyAccessToken(token);
    } catch {
      throw authRequired();
    }

    const lease = this.admission.acquire();
    attachLease(request, lease);
    response.once('close', () => lease.releaseIfUnclaimed());

    let allowed: boolean;
    try {
      allowed = await this.accessToken.canActivate(context);
    } catch (error: unknown) {
      lease.release();
      throw error;
    }
    if (!allowed) {
      lease.release();
      return false;
    }
    lease.grant();
    return true;
  }
}
