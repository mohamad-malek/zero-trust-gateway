/**
 * Bounded, queue-free admission for access-decision transactions.
 */
import {
  AccessOverloadedError,
  AccessWriteAdmission,
  DEFAULT_ACCESS_WRITE_LIMIT,
  SHARED_POOL_MAX,
} from './access-write-admission';

describe('AccessWriteAdmission', () => {
  it('default limit is 4, below the shared pool of 10', () => {
    expect(DEFAULT_ACCESS_WRITE_LIMIT).toBe(4);
    expect(SHARED_POOL_MAX).toBe(10);
    const admission = new AccessWriteAdmission();
    const releases = [1, 2, 3, 4].map(() => admission.acquire());
    expect(admission.inFlight).toBe(4);
    expect(() => admission.acquire()).toThrow(AccessOverloadedError);
    releases.forEach((release) => release());
    expect(admission.inFlight).toBe(0);
  });

  it('refuses at once over the limit (no queue) and admits again after a release', () => {
    const admission = new AccessWriteAdmission({ limit: 2 });
    const a = admission.acquire();
    admission.acquire();
    expect(() => admission.acquire()).toThrow(AccessOverloadedError);
    expect(admission.inFlight).toBe(2);
    a();
    expect(() => admission.acquire()).not.toThrow();
    expect(admission.inFlight).toBe(2);
  });

  it('release is idempotent: a double release cannot free a slot it does not own', () => {
    const admission = new AccessWriteAdmission({ limit: 1 });
    const release = admission.acquire();
    release();
    release();
    expect(admission.inFlight).toBe(0);
    admission.acquire();
    expect(() => admission.acquire()).toThrow(AccessOverloadedError);
  });

  it.each([0, -1, 1.5, Number.NaN, SHARED_POOL_MAX, 100])(
    'rejects an unsafe limit: %p',
    (limit) => {
      expect(() => new AccessWriteAdmission({ limit })).toThrow(RangeError);
    },
  );

  it('the overload error carries no request data', () => {
    const error = new AccessOverloadedError();
    expect(error.name).toBe('AccessOverloadedError');
    expect(error.message).toBe('access decision capacity reached');
  });
});
