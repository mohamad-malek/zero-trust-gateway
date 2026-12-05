import type {
  AccountStateRepository,
  AdmissionState,
} from './account-state.repository';
import {
  Attempt,
  AttemptAdmission,
  AttemptAlreadySettledError,
} from './attempt-admission';
import { FakeAttemptLock } from '../../test/support/fake-attempt-lock';
import type { AccountAttemptLocks } from './attempt-lock';

describe('AttemptAdmission (unit, fakes)', () => {
  let log: string[];
  let lockFree: boolean;
  let state: AdmissionState | Error;

  function gate(): AttemptAdmission {
    const locks = {
      tryAcquire: () => {
        log.push('try-lock');
        return Promise.resolve(
          lockFree ? new FakeAttemptLock(() => log.push('release')) : null,
        );
      },
    } as unknown as AccountAttemptLocks;
    const accounts = {
      readAdmission: () => {
        log.push('read');
        return state instanceof Error
          ? Promise.reject(state)
          : Promise.resolve(state);
      },
    } as unknown as AccountStateRepository;
    return new AttemptAdmission(locks, accounts);
  }

  beforeEach(() => {
    log = [];
    lockFree = true;
    state = {
      kind: 'admissible',
      failureState: { count: 2, windowStart: '2030-01-01 00:00:00+00' },
    };
  });

  it('lock taken first, then the state is read; the attempt keeps the lock', async () => {
    const result = await gate().admit('u1');
    expect(log).toEqual(['try-lock', 'read']);
    expect(result.kind).toBe('admitted');
    if (result.kind !== 'admitted') return;
    expect(result.attempt.userId).toBe('u1');
    expect(result.attempt.admittedState).toEqual({
      count: 2,
      windowStart: '2030-01-01 00:00:00+00',
    });
    await result.attempt.end();
    expect(log).toEqual(['try-lock', 'read', 'release']);
  });

  it('another attempt holds the lock: refused at once, state not even read', async () => {
    lockFree = false;
    expect(await gate().admit('u1')).toEqual({
      kind: 'refused',
      reason: 'attempt_in_progress',
    });
    expect(log).toEqual(['try-lock']);
  });

  it.each(['account_locked', 'temporarily_locked', 'attempt_limit'] as const)(
    'state refuses (%s): the lock is released before returning',
    async (reason) => {
      state = { kind: 'refused', reason };
      expect(await gate().admit('u1')).toEqual({ kind: 'refused', reason });
      expect(log).toEqual(['try-lock', 'read', 'release']);
    },
  );

  it('a database error while reading the state releases the lock and fails', async () => {
    state = new Error('db down');
    await expect(gate().admit('u1')).rejects.toThrow('db down');
    expect(log).toEqual(['try-lock', 'read', 'release']);
  });
});

describe('Attempt', () => {
  it('accepts exactly one result write', () => {
    const attempt = new Attempt(
      'u1',
      { count: 0, windowStart: null },
      new FakeAttemptLock(),
    );
    attempt.settle();
    expect(() => attempt.settle()).toThrow(AttemptAlreadySettledError);
  });
});
