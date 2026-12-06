/**
 * POST admission permits: bounded, queue-free, and released exactly once,
 * never while database work is in flight.
 */
import {
  AccessRequestAdmission,
  attachLease,
  claimLease,
  DEFAULT_ACCESS_REQUEST_LIMIT,
} from './access-request-admission';
import {
  AccessOverloadedError,
  DEFAULT_ACCESS_WRITE_LIMIT,
  SHARED_POOL_MAX,
} from './access-write-admission';
import type { Request } from 'express';

describe('AccessRequestAdmission', () => {
  it('default limit 4: equal to the decision ceiling, below the pool of 10', () => {
    expect(DEFAULT_ACCESS_REQUEST_LIMIT).toBe(4);
    expect(DEFAULT_ACCESS_REQUEST_LIMIT).toBe(DEFAULT_ACCESS_WRITE_LIMIT);
    expect(DEFAULT_ACCESS_REQUEST_LIMIT).toBeLessThan(SHARED_POOL_MAX);
    const admission = new AccessRequestAdmission();
    const leases = [1, 2, 3, 4].map(() => admission.acquire());
    expect(() => admission.acquire()).toThrow(AccessOverloadedError);
    leases.forEach((lease) => lease.release());
    expect(admission.inFlight).toBe(0);
  });

  it.each([0, -1, 2.5, Number.NaN, SHARED_POOL_MAX])(
    'rejects an unsafe limit: %p',
    (limit) => {
      expect(() => new AccessRequestAdmission({ limit })).toThrow(RangeError);
    },
  );

  it('lease lifecycle: lookup → granted → handler → released, each release counted once', () => {
    const admission = new AccessRequestAdmission({ limit: 1 });
    const lease = admission.acquire();
    expect(lease.state).toBe('lookup');
    expect(lease.claim()).toBe(false); // the lookup has not settled
    lease.releaseIfUnclaimed(); // a closed response during the lookup
    expect(lease.state).toBe('lookup');
    expect(admission.inFlight).toBe(1);
    lease.grant();
    expect(lease.claim()).toBe(true);
    expect(lease.claim()).toBe(false); // only one owner
    lease.releaseIfUnclaimed(); // a closed response while the handler runs
    expect(admission.inFlight).toBe(1);
    lease.release();
    lease.release();
    expect(lease.state).toBe('released');
    expect(admission.inFlight).toBe(0);
    admission.acquire();
    expect(() => admission.acquire()).toThrow(AccessOverloadedError);
  });

  it('a closed response releases a granted permit the handler never claimed; the handler then gets none', () => {
    const admission = new AccessRequestAdmission({ limit: 1 });
    const request = {} as Request;
    const lease = admission.acquire();
    attachLease(request, lease);
    lease.grant();
    lease.releaseIfUnclaimed();
    expect(admission.inFlight).toBe(0);
    expect(claimLease(request)).toBeUndefined();
    lease.grant(); // no effect once released
    expect(lease.state).toBe('released');
  });

  it('claimLease: a request without a permit has none', () => {
    expect(claimLease({} as Request)).toBeUndefined();
  });
});
