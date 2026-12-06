/**
 * Bounded admission for POST /access/requests, covering the WHOLE protected
 * database work of the request: the token guard's account lookup AND the
 * decision transaction.
 *
 * Why: the access token guard re-reads the account from the database on
 * every request, before the controller runs. Write admission
 * (access-write-admission.ts) bounds only the decision transaction, so
 * without this bound any number of concurrent POSTs could reach the shared
 * Prisma pool (max 10, pg-connection.ts) through the account lookup.
 *
 * Rule: at most `limit` POST requests per process may be past local token
 * validation at once. A request over the limit is REFUSED AT ONCE
 * (AccessOverloadedError, generic 503 with Retry-After), before any
 * database access. There is no queue.
 *
 * Default limit 4, derived from the pool:
 *   - a POST holds at most ONE pooled connection at any moment (the guard's
 *     lookup finishes and returns its connection before the decision
 *     transaction asks for one), so POSTs use at most 4 of the 10
 *     connections, in the lookup and decision stages together;
 *   - at least 6 connections stay for the token guard of other routes,
 *     GET /servers, request lookups and authentication;
 *   - it equals the decision-transaction ceiling (4), so a POST that passes
 *     the lookup always finds a decision slot; the write ceiling is kept as
 *     a second, independent bound.
 *
 * Permit lifetime (AccessRequestLease):
 *   lookup   taken by the guard after local token validation; the account
 *            lookup is in flight. A guard failure (401, 503) releases it.
 *   granted  the guard succeeded; the handler has not started yet.
 *   handler  claimed by the handler, which releases it in `finally`, after
 *            all database work of the request has settled (success, 400,
 *            401, 404, rollback, unknown COMMIT).
 *   released
 * Client cancellation does NOT release a permit while database work is in
 * flight: when the response closes, only a permit still in `granted` (no
 * work in flight, handler not started) is released; the handler then finds
 * it released and does no database work.
 *
 * Scope: per process (in memory), like the write ceiling.
 */
import { Inject, Injectable, Optional } from '@nestjs/common';
import type { Request } from 'express';
import {
  AccessOverloadedError,
  DEFAULT_ACCESS_WRITE_LIMIT,
  SHARED_POOL_MAX,
} from './access-write-admission';

export interface AccessRequestAdmissionOptions {
  /** Most POST /access/requests past token validation at once. */
  readonly limit: number;
}

export const ACCESS_REQUEST_ADMISSION_OPTIONS = Symbol(
  'ACCESS_REQUEST_ADMISSION_OPTIONS',
);

/** One connection per POST at a time; equal to the decision ceiling. */
export const DEFAULT_ACCESS_REQUEST_LIMIT = DEFAULT_ACCESS_WRITE_LIMIT;

type LeaseState = 'lookup' | 'granted' | 'handler' | 'released';

/** One admitted POST request. Every transition is idempotent. */
export class AccessRequestLease {
  private current: LeaseState = 'lookup';

  constructor(private readonly free: () => void) {}

  get state(): LeaseState {
    return this.current;
  }

  /** The guard finished successfully: the account lookup has settled. */
  grant(): void {
    if (this.current === 'lookup') {
      this.current = 'granted';
    }
  }

  /** The handler takes ownership; false if the permit is no longer held. */
  claim(): boolean {
    if (this.current !== 'granted') {
      return false;
    }
    this.current = 'handler';
    return true;
  }

  /** Releases the permit (once). */
  release(): void {
    if (this.current !== 'released') {
      this.current = 'released';
      this.free();
    }
  }

  /**
   * The response closed (sent or aborted). Releases only a permit with no
   * database work in flight and no handler that owns it.
   */
  releaseIfUnclaimed(): void {
    if (this.current === 'granted') {
      this.release();
    }
  }
}

@Injectable()
export class AccessRequestAdmission {
  private readonly limit: number;
  private active = 0;

  constructor(
    @Optional()
    @Inject(ACCESS_REQUEST_ADMISSION_OPTIONS)
    options?: AccessRequestAdmissionOptions,
  ) {
    const limit = options?.limit ?? DEFAULT_ACCESS_REQUEST_LIMIT;
    if (!Number.isInteger(limit) || limit < 1 || limit >= SHARED_POOL_MAX) {
      throw new RangeError('access request limit out of range');
    }
    this.limit = limit;
  }

  /** Permits currently held (for tests and diagnostics). */
  get inFlight(): number {
    return this.active;
  }

  /** Takes one permit or throws AccessOverloadedError (no waiting). */
  acquire(): AccessRequestLease {
    if (this.active >= this.limit) {
      throw new AccessOverloadedError();
    }
    this.active += 1;
    return new AccessRequestLease(() => {
      this.active -= 1;
    });
  }
}

const leases = new WeakMap<Request, AccessRequestLease>();

export function attachLease(request: Request, lease: AccessRequestLease): void {
  leases.set(request, lease);
}

/**
 * The handler's permit, claimed for the handler; undefined if the request
 * holds no claimable permit (then it must do no database work).
 */
export function claimLease(request: Request): AccessRequestLease | undefined {
  const lease = leases.get(request);
  return lease !== undefined && lease.claim() ? lease : undefined;
}
