/**
 * Per-request authentication context, attached by the guards.
 */
import type { Request } from 'express';
import type { CurrentUser } from '../account-state.repository';
import { normaliseSource } from '../throttle/source-throttle';

const CURRENT_USER = Symbol('zt.currentUser');

type ContextRequest = Request & { [CURRENT_USER]?: CurrentUser };

export function setCurrentUser(request: Request, user: CurrentUser): void {
  (request as ContextRequest)[CURRENT_USER] = user;
}

export function getCurrentUser(request: Request): CurrentUser | undefined {
  return (request as ContextRequest)[CURRENT_USER];
}

/** Peer address of the TCP connection; forwarding headers are ignored. */
export function requestSource(request: Request): string {
  return normaliseSource(request.socket.remoteAddress);
}
