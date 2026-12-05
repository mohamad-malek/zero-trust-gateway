import { randomBytes, randomUUID } from 'node:crypto';
import { HttpException } from '@nestjs/common';
import type {
  AccountState,
  AccountStateRepository,
  AuditDetails,
} from './account-state.repository';
import { Attempt, AttemptAlreadySettledError } from './attempt-admission';
import { FakeAttemptLock } from '../../test/support/fake-attempt-lock';
import { AttemptLockLostError } from './attempt-lock';
import { AuthService } from './auth.service';
import { LdapUnavailableError } from './ldap/ldap-directory';
import { MfaSecretCipher } from './mfa/mfa-secret-cipher';
import { generateTotpSecret, timeStepAt, totpAt } from './mfa/totp';
import type {
  PrimaryAuthenticator,
  PrimaryOutcome,
} from './primary-authenticator';
import type { TokenService } from './tokens/token.service';

const NOW = 1_900_000_020_000;
const PASSWORD = 'SENTINEL_PW_5d1e';

type Call = [string, ...unknown[]];

describe('AuthService.login (unit, fakes)', () => {
  const cipher = new MfaSecretCipher(randomBytes(32), 1);
  const secret = generateTotpSecret();
  let calls: Call[];
  let outcome: PrimaryOutcome | Error;
  let completeResult: boolean | Error;
  let attempt: Attempt;
  const newAttempt = (userId: string): Attempt =>
    new Attempt(
      userId,
      { count: 0, windowStart: null },
      new FakeAttemptLock(() => calls.push(['end', userId])),
    );
  let service: AuthService;
  let account: AccountState;

  beforeEach(() => {
    calls = [];
    completeResult = true;
    const id = randomUUID();
    account = {
      id,
      username: 'alice',
      status: 'ACTIVE',
      mfaEnabled: true,
      mfaSecretEnc: cipher.encrypt(Buffer.from(secret, 'ascii'), id),
      mfaLastUsedStep: null,
      temporarilyLocked: false,
      activationPending: false,
    };
    attempt = newAttempt(id);
    outcome = { kind: 'verified', account, attempt };
    const primary = {
      verify: (username: string, password: string) => {
        calls.push(['primary', username, password]);
        return outcome instanceof Error
          ? Promise.reject(outcome)
          : Promise.resolve(outcome);
      },
    } as unknown as PrimaryAuthenticator;
    const accounts = {
      audit: (
        action: string,
        actor: string | null,
        _t: unknown,
        details: AuditDetails,
      ) => {
        calls.push(['audit', action, actor, details]);
        return Promise.resolve();
      },
      recordFailure: (
        settling: Attempt,
        action: string,
        details: AuditDetails,
      ) => {
        settling.settle();
        calls.push(['failure', settling.userId, action, details]);
        return Promise.resolve({ failedCount: 1, lockedNow: false });
      },
      completeLogin: (settling: Attempt, _env: Uint8Array, step: number) => {
        settling.settle();
        calls.push(['complete', settling.userId, step]);
        return completeResult instanceof Error
          ? Promise.reject(completeResult)
          : Promise.resolve(completeResult);
      },
    } as unknown as AccountStateRepository;
    const tokens = {
      issueAccessToken: (userId: string) => {
        calls.push(['token', userId]);
        return {
          token: 't',
          expiresAt: new Date(NOW + 1_800_000),
          expiresIn: 1800,
        };
      },
    } as unknown as TokenService;
    service = new AuthService(primary, accounts, cipher, tokens, {
      nowMs: () => NOW,
    });
  });

  const request = (
    totp = totpAt(secret, NOW),
  ): { username: string; password: string; totp: string } => ({
    username: 'alice',
    password: PASSWORD,
    totp,
  });

  async function status(promise: Promise<unknown>): Promise<number> {
    try {
      await promise;
    } catch (error) {
      return (error as HttpException).getStatus();
    }
    return 200;
  }

  it('success: completes the transaction, THEN signs the token', async () => {
    await expect(service.login(request(), '127.0.0.1')).resolves.toMatchObject({
      token: 't',
    });
    const order = calls.map((c) => c[0]);
    expect(order).toEqual(['primary', 'complete', 'token', 'end']);
    expect(calls[1]).toEqual(['complete', account.id, timeStepAt(NOW)]);
  });

  it('no token when the conditional update fails (replay/race/lock): refused and audited', async () => {
    completeResult = false;
    expect(await status(service.login(request(), 's'))).toBe(401);
    expect(calls.map((c) => c[0])).toEqual([
      'primary',
      'complete',
      'audit',
      'end',
    ]);
    expect(calls[2]?.[3]).toEqual({
      reason: 'state_changed_or_replay',
      source: 's',
    });
    expect(calls.find((c) => c[0] === 'token')).toBeUndefined();
  });

  it('wrong TOTP is counted; a code at or before the last step is an audited replay', async () => {
    const wrong = totpAt(secret, NOW) === '000000' ? '111111' : '000000';
    expect(await status(service.login(request(wrong), 's'))).toBe(401);
    expect(calls.at(-2)).toEqual([
      'failure',
      account.id,
      'auth.login.failed',
      { reason: 'invalid_totp', source: 's' },
    ]);
    calls = [];
    account = { ...account, mfaLastUsedStep: BigInt(timeStepAt(NOW)) };
    outcome = { kind: 'verified', account, attempt: newAttempt(account.id) };
    expect(await status(service.login(request(), 's'))).toBe(401);
    expect(calls.map((c) => c[0])).toEqual(['primary', 'audit', 'end']);
    expect(calls.at(-2)?.[3]).toEqual({ reason: 'totp_replay', source: 's' });
  });

  it('wrong password is counted; denials are audited but not counted', async () => {
    outcome = { kind: 'invalid_password', userId: account.id, attempt };
    expect(await status(service.login(request(), 's'))).toBe(401);
    expect(calls.map((c) => c[0])).toEqual(['primary', 'failure', 'end']);
    calls = [];
    outcome = {
      kind: 'denied',
      reason: 'temporarily_locked',
      userId: account.id,
    };
    expect(await status(service.login(request(), 's'))).toBe(401);
    expect(calls.map((c) => c[0])).toEqual(['primary', 'audit']);
  });

  it('MFA not enabled: refused without counting', async () => {
    outcome = {
      kind: 'verified',
      account: { ...account, mfaEnabled: false },
      attempt,
    };
    expect(await status(service.login(request(), 's'))).toBe(401);
    expect(calls.map((c) => c[0])).toEqual(['primary', 'audit', 'end']);
    expect(calls.at(-2)?.[3]).toEqual({
      reason: 'mfa_not_enabled',
      source: 's',
    });
  });

  it('unreadable secret (other user / tampered envelope) fails closed with 503', async () => {
    outcome = {
      kind: 'verified',
      account: { ...account, id: randomUUID() },
      attempt,
    };
    expect(await status(service.login(request(), 's'))).toBe(503);
    expect(calls.find((c) => c[0] === 'token')).toBeUndefined();
    expect(calls.filter((c) => c[0] === 'end')).toHaveLength(1);
    expect(calls.find((c) => c[0] === 'failure')).toBeUndefined();
  });

  it('a failing success transaction ends the attempt, records nothing else and issues no token', async () => {
    completeResult = new Error('transaction rolled back');
    await expect(service.login(request(), 's')).rejects.toThrow(
      'transaction rolled back',
    );
    expect(calls.map((c) => c[0])).toEqual(['primary', 'complete', 'end']);
  });

  it('every admitted attempt writes at most one result and always ends (lock released) exactly once', async () => {
    const wrong = totpAt(secret, NOW) === '000000' ? '111111' : '000000';
    const cases: [string, () => void, string, string[]][] = [
      ['success', () => undefined, request().totp, ['complete', 'end']],
      [
        'lost race',
        () => (completeResult = false),
        request().totp,
        ['complete', 'end'],
      ],
      [
        'wrong password',
        () =>
          (outcome = {
            kind: 'invalid_password',
            userId: account.id,
            attempt,
          }),
        request().totp,
        ['failure', 'end'],
      ],
      ['wrong code', () => undefined, wrong, ['failure', 'end']],
      [
        'replayed step',
        () =>
          (outcome = {
            kind: 'verified',
            account: { ...account, mfaLastUsedStep: BigInt(timeStepAt(NOW)) },
            attempt,
          }),
        request().totp,
        ['end'],
      ],
    ];
    for (const [, setup, totp, expected] of cases) {
      calls = [];
      completeResult = true;
      attempt = newAttempt(account.id);
      outcome = { kind: 'verified', account, attempt };
      setup();
      await status(service.login(request(totp), 's'));
      const ends = calls
        .map((c) => c[0])
        .filter((name) => ['failure', 'complete', 'end'].includes(name));
      expect(ends).toEqual(expected);
    }
  });

  it('lock lost before the TOTP check: the code is not checked, nothing is written, no token', async () => {
    const lock = new FakeAttemptLock(() => calls.push(['end', account.id]));
    attempt = new Attempt(account.id, { count: 0, windowStart: null }, lock);
    outcome = { kind: 'verified', account, attempt };
    lock.lose();
    await expect(service.login(request(), 's')).rejects.toBeInstanceOf(
      AttemptLockLostError,
    );
    expect(calls.map((c) => c[0])).toEqual(['primary', 'end']);
  });

  it('a second result write for the same attempt is refused (duplicate settlement)', async () => {
    attempt.settle();
    // The attempt already has a result: the next write throws before any
    // database change (the exception filter turns it into a 503).
    await expect(service.login(request(), 's')).rejects.toBeInstanceOf(
      AttemptAlreadySettledError,
    );
    expect(calls.map((c) => c[0])).toEqual(['primary', 'end']);
  });

  it('directory outage: 503, audited, no failure counted', async () => {
    outcome = new LdapUnavailableError();
    expect(await status(service.login(request(), 's'))).toBe(503);
    expect(calls.map((c) => c[0])).toEqual(['primary', 'audit']);
    expect(calls[1]?.[3]).toEqual({
      reason: 'directory_unavailable',
      source: 's',
    });
  });

  it('never puts the password or code into audit details', async () => {
    outcome = { kind: 'invalid_password', userId: account.id, attempt };
    await status(service.login(request('123456'), 's'));
    const audited = JSON.stringify(calls.filter((c) => c[0] !== 'primary'));
    expect(audited).not.toContain(PASSWORD);
    expect(audited).not.toContain('123456');
  });
});
