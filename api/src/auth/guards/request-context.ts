/**
 * Per-request authentication context, attached by the guards.
 */
import type { Request } from 'express';
import type { CurrentUser } from '../account-state.repository';
import { normaliseSource } from '../throttle/source-throttle';
import { proxiedClientAddress } from './trusted-proxy';

const CURRENT_USER = Symbol('zt.currentUser');

type ContextRequest = Request & { [CURRENT_USER]?: CurrentUser };

export function setCurrentUser(request: Request, user: CurrentUser): void {
  (request as ContextRequest)[CURRENT_USER] = user;
}

export function getCurrentUser(request: Request): CurrentUser | undefined {
  return (request as ContextRequest)[CURRENT_USER];
}

/**
 * Client address of a request: the address the trusted local proxy vouched
 * for (see trusted-proxy.ts), otherwise the TCP peer. Forwarding headers
 * are never read here.
 */
export function requestSource(request: Request): string {
  return (
    proxiedClientAddress(request) ??
    normaliseSource(request.socket.remoteAddress)
  );
}
