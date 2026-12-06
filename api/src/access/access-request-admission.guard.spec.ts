/**
 * POST admission guard: local token check first, permit before the
 * account lookup, the shared access token guard unchanged, and the permit
 * released on every guard failure, never while the lookup is in flight.
 */
import { EventEmitter } from 'node:events';
import {
  ServiceUnavailableException,
  UnauthorizedException,
  type ExecutionContext,
} from '@nestjs/common';
import type { AccessTokenGuard } from '../auth/guards/access-token.guard';
import type { TokenService } from '../auth/tokens/token.service';
import { AccessRequestAdmission, claimLease } from './access-request-admission';
import { AccessRequestAdmissionGuard } from './access-request-admission.guard';
import { AccessOverloadedError } from './access-write-admission';
import type { Request } from 'express';

const VALID = 'valid.token.value';

class FakeTokens {
  verified: string[] = [];
  verifyAccessToken(token: string): { userId: string } {
    this.verified.push(token);
    if (token !== VALID) {
      throw new Error('invalid');
    }
    return { userId: 'u' };
  }
}

/** Stands in for the shared AccessTokenGuard; each call can be held. */
class FakeAccessGuard {
  calls = 0;
  outcome: () => Promise<boolean> = () => Promise.resolve(true);
  canActivate(): Promise<boolean> {
    this.calls += 1;
    return this.outcome();
  }
}

function context(authorization?: string): {
  ctx: ExecutionContext;
  request: Request;
  response: EventEmitter;
} {
  const request = {
    headers: authorization === undefined ? {} : { authorization },
  } as unknown as Request;
  const response = new EventEmitter();
  const ctx = {
    switchToHttp: () => ({
      getRequest: () => request,
      getResponse: () => response,
    }),
  } as unknown as ExecutionContext;
  return { ctx, request, response };
}

describe('AccessRequestAdmissionGuard', () => {
  let tokens: FakeTokens;
  let inner: FakeAccessGuard;
  let admission: AccessRequestAdmission;
  let guard: AccessRequestAdmissionGuard;

  beforeEach(() => {
    tokens = new FakeTokens();
    inner = new FakeAccessGuard();
    admission = new AccessRequestAdmission({ limit: 1 });
    guard = new AccessRequestAdmissionGuard(
      tokens as unknown as TokenService,
      inner as unknown as AccessTokenGuard,
      admission,
    );
  });

  it.each([
    ['no header', undefined],
    ['not Bearer', `Basic ${VALID}`],
    ['invalid token', 'Bearer bad.token.value'],
  ])(
    '%s: 401 before any permit or database lookup, even when full',
    async (_label, header) => {
      const held = admission.acquire(); // capacity exhausted
      await expect(guard.canActivate(context(header).ctx)).rejects.toThrow(
        UnauthorizedException,
      );
      expect(inner.calls).toBe(0);
      expect(admission.inFlight).toBe(1);
      held.release();
    },
  );

  it('over the limit: AccessOverloadedError at once, the account lookup never runs', async () => {
    const held = admission.acquire();
    await expect(
      guard.canActivate(context(`Bearer ${VALID}`).ctx),
    ).rejects.toBeInstanceOf(AccessOverloadedError);
    expect(inner.calls).toBe(0);
    held.release();
  });

  it('success: the shared guard runs (current database state), the permit passes to the handler', async () => {
    const { ctx, request } = context(`Bearer ${VALID}`);
    await expect(guard.canActivate(ctx)).resolves.toBe(true);
    expect(inner.calls).toBe(1);
    expect(admission.inFlight).toBe(1);
    const lease = claimLease(request);
    expect(lease?.state).toBe('handler');
    lease?.release();
    expect(admission.inFlight).toBe(0);
  });

  it.each([
    ['401 (account no longer usable)', new UnauthorizedException('x')],
    ['503 (database failure)', new ServiceUnavailableException('x')],
  ])(
    'shared guard failure %s: rethrown, permit released',
    async (_l, error) => {
      inner.outcome = () => Promise.reject(error);
      const { ctx, request } = context(`Bearer ${VALID}`);
      await expect(guard.canActivate(ctx)).rejects.toBe(error);
      expect(admission.inFlight).toBe(0);
      expect(claimLease(request)).toBeUndefined();
    },
  );

  it('shared guard returns false: permit released', async () => {
    inner.outcome = () => Promise.resolve(false);
    await expect(
      guard.canActivate(context(`Bearer ${VALID}`).ctx),
    ).resolves.toBe(false);
    expect(admission.inFlight).toBe(0);
  });

  it('client cancellation during the lookup does not release the permit until the lookup settles', async () => {
    let finish: (ok: boolean) => void = () => undefined;
    inner.outcome = () =>
      new Promise<boolean>((resolve) => {
        finish = resolve;
      });
    const { ctx, request, response } = context(`Bearer ${VALID}`);
    const pending = guard.canActivate(ctx);
    await Promise.resolve();
    response.emit('close'); // the client went away
    expect(admission.inFlight).toBe(1); // lookup still in flight
    finish(true);
    await expect(pending).resolves.toBe(true);
    // The handler still owns it and releases it after its own work.
    const lease = claimLease(request);
    expect(lease).toBeDefined();
    expect(admission.inFlight).toBe(1);
    lease?.release();
    expect(admission.inFlight).toBe(0);
  });

  it('a response closed after the guard but before the handler releases the permit; the handler gets none', async () => {
    const { ctx, request, response } = context(`Bearer ${VALID}`);
    await guard.canActivate(ctx);
    response.emit('close');
    expect(admission.inFlight).toBe(0);
    expect(claimLease(request)).toBeUndefined();
  });
});
