/**
 * Bounded admission for access-decision transactions (POST /access/requests).
 *
 * Why: every decision transaction ends by appending to the audit hash
 * chain, which takes ONE global lock. Under contention (a slow audit
 * append, or many requests at once) each waiting transaction keeps a
 * connection from the shared Prisma pool (max 10, pg-connection.ts) for up
 * to lock_timeout. Without a bound, enough concurrent requests could take
 * every pooled connection, so unrelated protected reads (token guard
 * account check, GET /servers, request lookups, authentication) would wait
 * for a connection and fail.
 *
 * Rule: at most `limit` decision transactions per process at once. A
 * request over the limit is REFUSED AT ONCE (AccessOverloadedError, a
 * generic 503): there is no queue, so waiting requests never pile up in
 * memory and never hold a connection. Admission is taken BEFORE the
 * transaction is opened and released in `finally` on every path (success,
 * denial, rollback, unknown COMMIT). The release function is idempotent.
 *
 * Default limit 4: leaves at least 6 of the 10 pooled connections for
 * reads and authentication. Extra concurrent writers would not add
 * throughput anyway: the audit-chain lock serializes their last statement.
 * The same bound is used for concurrent authentication attempts
 * (attempt-lock pool size 4).
 *
 * Scope: per process (in memory). Each application process has its own
 * Prisma pool, so a per-process bound protects that pool; it does not bound
 * the total across several processes (the database's own connection limit
 * does).
 */
import { Inject, Injectable, Optional } from '@nestjs/common';

export interface AccessWriteAdmissionOptions {
  /** Most decision transactions in progress at once in this process. */
  readonly limit: number;
}

export const ACCESS_WRITE_ADMISSION_OPTIONS = Symbol(
  'ACCESS_WRITE_ADMISSION_OPTIONS',
);

/** Shared Prisma pool size (pg-connection.ts); the limit must stay below. */
export const SHARED_POOL_MAX = 10;

export const DEFAULT_ACCESS_WRITE_LIMIT = 4;

/** Over the limit: refused without waiting. Reported as a generic 503. */
export class AccessOverloadedError extends Error {
  constructor() {
    super('access decision capacity reached');
    this.name = 'AccessOverloadedError';
  }
}

@Injectable()
export class AccessWriteAdmission {
  private readonly limit: number;
  private active = 0;

  constructor(
    @Optional()
    @Inject(ACCESS_WRITE_ADMISSION_OPTIONS)
    options?: AccessWriteAdmissionOptions,
  ) {
    const limit = options?.limit ?? DEFAULT_ACCESS_WRITE_LIMIT;
    if (!Number.isInteger(limit) || limit < 1 || limit >= SHARED_POOL_MAX) {
      throw new RangeError('access write limit out of range');
    }
    this.limit = limit;
  }

  /** Decision transactions currently admitted (for tests and diagnostics). */
  get inFlight(): number {
    return this.active;
  }

  /**
   * Takes one slot or throws AccessOverloadedError. Returns the release
   * function; calling it more than once releases only once.
   */
  acquire(): () => void {
    if (this.active >= this.limit) {
      throw new AccessOverloadedError();
    }
    this.active += 1;
    let released = false;
    return () => {
      if (!released) {
        released = true;
        this.active -= 1;
      }
    };
  }
}
