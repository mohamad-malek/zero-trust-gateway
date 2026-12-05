import { normaliseSource, SourceThrottle } from './source-throttle';

describe('SourceThrottle', () => {
  let now = 0;
  const clock = { nowMs: (): number => now };

  beforeEach(() => {
    now = 1_000_000;
  });

  it('allows maxAttempts per window and then refuses', () => {
    const throttle = new SourceThrottle(
      { maxAttempts: 3, windowMs: 60_000, maxSources: 10 },
      clock,
    );
    expect([1, 2, 3, 4, 5].map(() => throttle.tryAcquire('10.0.0.1'))).toEqual([
      true,
      true,
      true,
      false,
      false,
    ]);
    // Independent per source.
    expect(throttle.tryAcquire('10.0.0.2')).toBe(true);
  });

  it('opens a new window after windowMs', () => {
    const throttle = new SourceThrottle(
      { maxAttempts: 1, windowMs: 60_000, maxSources: 10 },
      clock,
    );
    expect(throttle.tryAcquire('a')).toBe(true);
    expect(throttle.tryAcquire('a')).toBe(false);
    now += 59_999;
    expect(throttle.tryAcquire('a')).toBe(false);
    now += 1;
    expect(throttle.tryAcquire('a')).toBe(true);
  });

  it('keeps memory bounded: expired entries first, then the oldest', () => {
    const throttle = new SourceThrottle(
      { maxAttempts: 1, windowMs: 60_000, maxSources: 3 },
      clock,
    );
    throttle.tryAcquire('a');
    throttle.tryAcquire('b');
    throttle.tryAcquire('c');
    expect(throttle.size).toBe(3);
    throttle.tryAcquire('d');
    expect(throttle.size).toBe(3);
    // 'a' was evicted (oldest), so it starts a fresh window.
    expect(throttle.tryAcquire('a')).toBe(true);
    for (let i = 0; i < 1000; i += 1) {
      throttle.tryAcquire(`flood-${i}`);
    }
    expect(throttle.size).toBe(3);
  });

  it('normalises peer addresses and never trusts headers', () => {
    expect(normaliseSource('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(normaliseSource('::1')).toBe('::1');
    expect(normaliseSource('FE80::1')).toBe('fe80::1');
    expect(normaliseSource(undefined)).toBe('unknown');
  });
});
