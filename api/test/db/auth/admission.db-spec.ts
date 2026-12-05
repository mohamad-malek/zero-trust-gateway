/**
 * Attempt admission and failure accounting (REAL test database, MOCKED
 * directory), with two independent application instances (separate Nest
 * apps, separate connection and attempt-lock pools) sharing one database.
 *
 * Properties under test:
 *   - at most ONE credential check per account at a time, across both
 *     instances, and never more than MAX_FAILED_ATTEMPTS (5) checks per
 *     window;
 *   - only CONFIRMED failures are counted; pending or refused attempts
 *     never are, so they can never start a lockout;
 *   - the 5th confirmed failure in a window starts exactly one lockout; a
 *     failure confirmed after its window expired starts a new window;
 *   - a success resets only the failure state it was admitted with;
 *   - interruption, failed cleanup and audit failure fail closed.
 *
 * Lock ownership loss and failure-write outcomes: lock-ownership.db-spec.ts.
 *
 * Checks are counted where they happen: directory user binds (password)
 * and MFA secret decryptions (one per TOTP check).
 */
import type request from 'supertest';
import { setTimeout as sleep } from 'node:timers/promises';
import { AccountStateRepository } from '../../../src/auth/account-state.repository';
import {
  AttemptAdmission,
  AttemptAlreadySettledError,
  type Attempt,
} from '../../../src/auth/attempt-admission';
import { AttemptLockLostError } from '../../../src/auth/attempt-lock';
import { MfaSecretCipher } from '../../../src/auth/mfa/mfa-secret-cipher';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  accessToken,
  attemptLockHolder,
  auditFor,
  blockAuditChain,
  chainValid,
  code,
  dbNow,
  ensureRoles,
  FakeDirectory,
  login,
  newClock,
  newPrisma,
  provision,
  spawnLockHolder,
  startAuthApp,
  userRow,
  waitForAttemptLock,
  writeActivation,
  type AuthApp,
  type TestClock,
  type TestUser,
} from './auth-harness';

const WRONG = { password: 'wrong' };

describe('attempt admission and failure accounting across two instances (real database, mocked directory)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let a: AuthApp;
  let b: AuthApp;
  let senior: TestUser;

  beforeAll(async () => {
    prisma = newPrisma();
    await ensureRoles(prisma);
    directory = new FakeDirectory();
    clock = newClock();
    a = await startAuthApp(directory, clock);
    b = await startAuthApp(directory, clock);
    senior = await provision(prisma, directory, { roles: ['senior'] });
  });

  afterAll(async () => {
    await a.close();
    await b.close();
    await prisma.$disconnect();
  });

  afterEach(() => {
    directory.userBindDelayMs = 0;
    directory.userBindDelayFor = undefined;
    directory.failUserBinds = false;
    directory.onUserBind = undefined;
    jest.restoreAllMocks();
    expect(directory.openSessions).toBe(0);
  });

  /** n requests over both instances, all in flight together. */
  function both(
    n: number,
    send: (app: AuthApp) => Promise<request.Response>,
  ): Promise<request.Response[]> {
    return Promise.all(
      Array.from({ length: n }, (_v, i) => send(i % 2 === 0 ? a : b)),
    );
  }

  function decryptSpies(): jest.SpyInstance[] {
    return [a, b].map((app) =>
      jest.spyOn(app.app.get(MfaSecretCipher), 'decrypt'),
    );
  }

  const calls = (spies: jest.SpyInstance[]): number =>
    spies.reduce((sum, spy) => sum + spy.mock.calls.length, 0);

  /** Resolves when the next user bind starts (the check is in progress). */
  function nextBindStarted(): Promise<void> {
    return new Promise((resolve) => {
      directory.onUserBind = (): void => {
        directory.onUserBind = undefined;
        resolve();
      };
    });
  }

  async function reasons(userId: string): Promise<string[]> {
    return (await auditFor(prisma, userId)).map((x) => {
      const reason = x.details['reason'];
      return typeof reason === 'string' ? reason : x.action;
    });
  }

  async function lockouts(userId: string): Promise<number> {
    return (await auditFor(prisma, userId)).filter(
      (x) => x.details['lockoutStarted'] === true,
    ).length;
  }

  describe('bounded credential checks under concurrency', () => {
    it('20 concurrent wrong passwords: one check at a time, at most 5 in total; only confirmed failures counted', async () => {
      const user = await provision(prisma, directory);
      directory.userBindDelayMs = 80;
      const first = await both(20, (app) =>
        login(app, { ...user, ...WRONG }, '000000'),
      );
      expect(first.map((r) => r.status)).toEqual(Array(20).fill(401));
      const firstBinds = directory.userBinds(user.uid);
      expect(firstBinds).toBeGreaterThanOrEqual(1);
      expect(firstBinds).toBeLessThanOrEqual(5);
      // Refused attempts (another check in progress) were never counted.
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(
        firstBinds,
      );
      // Keep attacking until the account locks.
      for (let wave = 0; wave < 10; wave += 1) {
        if ((await userRow(prisma, user.id)).temp_locked) break;
        await both(20, (app) => login(app, { ...user, ...WRONG }, '000000'));
      }
      expect(directory.peakConcurrentUserBinds(user.uid)).toBe(1);
      expect(directory.userBinds(user.uid)).toBe(5);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      const all = await reasons(user.id);
      expect(all.filter((r) => r === 'invalid_password')).toHaveLength(5);
      expect(all).toContain('attempt_in_progress');
      expect(await lockouts(user.id)).toBe(1);
      // Locked: nothing more is checked.
      await both(20, (app) => login(app, { ...user, ...WRONG }, '000000'));
      expect(directory.userBinds(user.uid)).toBe(5);
    });

    it('concurrent wrong TOTP codes (right password): the same policy, 5 TOTP checks in total, then locked', async () => {
      const user = await provision(prisma, directory);
      const spies = decryptSpies();
      directory.userBindDelayMs = 40;
      const wrong = code(user, clock) === '000000' ? '111111' : '000000';
      for (let wave = 0; wave < 10; wave += 1) {
        if ((await userRow(prisma, user.id)).temp_locked) break;
        const responses = await both(20, (app) => login(app, user, wrong));
        expect(responses.every((r) => r.status === 401)).toBe(true);
      }
      expect(directory.peakConcurrentUserBinds(user.uid)).toBe(1);
      expect(directory.userBinds(user.uid)).toBe(5);
      expect(calls(spies)).toBe(5);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      expect(row.mfa_last_used_step).toBeNull();
      expect(await lockouts(user.id)).toBe(1);
      // Locked: even the correct password and code are refused unchecked.
      expect((await login(a, user, code(user, clock))).status).toBe(401);
      expect(directory.userBinds(user.uid)).toBe(5);
      expect(calls(spies)).toBe(5);
    });

    it('enrollment password checks obey the same policy: 5 binds in total, code never consumed', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, senior.id);
      directory.userBindDelayMs = 40;
      for (let wave = 0; wave < 10; wave += 1) {
        if ((await userRow(prisma, user.id)).temp_locked) break;
        const responses = await both(12, (app) =>
          app.http.post('/api/v1/auth/mfa/enroll').send({
            username: user.uid,
            password: 'wrong',
            activationCode,
          }),
        );
        expect(responses.every((r) => r.status === 401)).toBe(true);
      }
      expect(directory.peakConcurrentUserBinds(user.uid)).toBe(1);
      expect(directory.userBinds(user.uid)).toBe(5);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      expect(row.mfa_activation_hash).not.toBeNull(); // not consumed
      expect(row.mfa_secret_enc).toBeNull();
    });

    it('MFA confirmation obeys the same policy: 5 TOTP checks in total, MFA stays off', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, senior.id);
      const started = await a.http.post('/api/v1/auth/mfa/enroll').send({
        username: user.uid,
        password: user.password,
        activationCode,
      });
      expect(started.status).toBe(200);
      const { enrollmentToken } = started.body as { enrollmentToken: string };
      // A successful enrollment start changes no failure state.
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(0);
      const spies = decryptSpies();
      for (let wave = 0; wave < 10; wave += 1) {
        if ((await userRow(prisma, user.id)).temp_locked) break;
        const responses = await both(12, (app) =>
          app.http
            .post('/api/v1/auth/mfa/verify')
            .set('Authorization', `Bearer ${enrollmentToken}`)
            .send({ totp: '000000' }),
        );
        expect(responses.every((r) => r.status === 401)).toBe(true);
      }
      expect(calls(spies)).toBe(5);
      const row = await userRow(prisma, user.id);
      expect(row.mfa_enabled).toBe(false);
      expect(row.temp_locked).toBe(true);
      expect(row.failed_login_count).toBe(5);
      expect(await lockouts(user.id)).toBe(1);
    });
  });

  describe('pending attempts are never failures', () => {
    it('one confirmed failure while four more attempts arrive: no lockout (they are refused, not counted)', async () => {
      const user = await provision(prisma, directory);
      directory.userBindDelayMs = 600;
      const started = nextBindStarted();
      const slow = login(a, { ...user, ...WRONG }, '000000');
      await started;
      // The attempt in progress is not in the counter.
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(0);
      const others = await both(4, (app) =>
        login(app, { ...user, ...WRONG }, '000000'),
      );
      expect(others.map((r) => r.status)).toEqual(Array(4).fill(401));
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(0);
      expect((await slow).status).toBe(401);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(1);
      expect(row.temp_locked).toBe(false);
      expect(row.locked_until).toBeNull();
      expect(directory.userBinds(user.uid)).toBe(1);
      expect(
        (await reasons(user.id)).filter((r) => r === 'attempt_in_progress'),
      ).toHaveLength(4);
      expect(await lockouts(user.id)).toBe(0);
    });

    it('four confirmed failures and a pending valid login: no premature lockout, the login succeeds and resets', async () => {
      const user = await provision(prisma, directory);
      for (let i = 1; i <= 4; i += 1) {
        expect((await login(a, { ...user, ...WRONG }, '000000')).status).toBe(
          401,
        );
      }
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(4);
      directory.userBindDelayFor = (password) =>
        password === user.password ? 600 : 0;
      clock.advance(30_000);
      const started = nextBindStarted();
      const valid = login(b, user, code(user, clock));
      await started;
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(4);
      expect(row.temp_locked).toBe(false);
      // Concurrent wrong passwords are refused before any check.
      const others = await both(3, (app) =>
        login(app, { ...user, ...WRONG }, '000000'),
      );
      expect(others.map((r) => r.status)).toEqual(Array(3).fill(401));
      expect((await userRow(prisma, user.id)).temp_locked).toBe(false);
      expect((await valid).status).toBe(200);
      const after = await userRow(prisma, user.id);
      expect(after.failed_login_count).toBe(0);
      expect(after.locked_until).toBeNull();
      expect(await lockouts(user.id)).toBe(0);
    });
  });

  describe('lockout threshold and windows', () => {
    it('the fifth confirmed failure in the window (passwords and codes mixed) starts exactly one lockout', async () => {
      const user = await provision(prisma, directory);
      const wrongCode = code(user, clock) === '000000' ? '111111' : '000000';
      const attempts = [
        () => login(a, { ...user, ...WRONG }, '000000'),
        () => login(b, user, wrongCode),
        () => login(a, { ...user, ...WRONG }, '000000'),
        () => login(b, user, wrongCode),
      ];
      for (const [i, attempt] of attempts.entries()) {
        expect((await attempt()).status).toBe(401);
        const row = await userRow(prisma, user.id);
        expect(row.failed_login_count).toBe(i + 1);
        expect(row.temp_locked).toBe(false);
      }
      const before = await dbNow(prisma);
      expect((await login(a, { ...user, ...WRONG }, '000000')).status).toBe(
        401,
      );
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      const lockMs = (row.locked_until?.getTime() ?? 0) - before.getTime();
      expect(lockMs).toBeGreaterThan(14 * 60_000);
      expect(lockMs).toBeLessThanOrEqual(15 * 60_000 + 5_000);
      expect(await lockouts(user.id)).toBe(1);
      const binds = directory.userBinds(user.uid);
      expect((await login(b, user, code(user, clock))).status).toBe(401);
      expect(directory.userBinds(user.uid)).toBe(binds); // refused unchecked
      expect((await reasons(user.id)).at(-1)).toBe('temporarily_locked');
    });

    it('a failure confirmed after its window expired starts a new window: no lockout from the old one', async () => {
      const user = await provision(prisma, directory);
      // Four failures in a window that expires in about half a second.
      await prisma.$executeRaw`
        UPDATE gateway.users SET failed_login_count = 4,
               failed_login_window_start = clock_timestamp()
                 - interval '15 minutes' + interval '500 milliseconds'
         WHERE id = ${user.id}::uuid`;
      const oldWindow = (await userRow(prisma, user.id))
        .failed_login_window_start;
      directory.userBindDelayMs = 1_200;
      let admittedAt = new Date(0);
      directory.onUserBind = (): void => {
        directory.onUserBind = undefined;
        void dbNow(prisma).then((now) => (admittedAt = now));
      };
      // Admitted while the old window (4 failures) was still active ...
      const response = await login(a, { ...user, ...WRONG }, '000000');
      expect(response.status).toBe(401);
      expect(admittedAt.getTime()).toBeLessThan(
        (oldWindow?.getTime() ?? 0) + 15 * 60_000,
      );
      // ... but confirmed after it expired: counted as 1 in a new window.
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(1);
      expect(row.temp_locked).toBe(false);
      expect(row.locked_until).toBeNull();
      expect(row.failed_login_window_start?.getTime()).toBeGreaterThan(
        (oldWindow?.getTime() ?? 0) + 15 * 60_000,
      );
      expect(await lockouts(user.id)).toBe(0);
    });
  });

  describe('late and duplicate results', () => {
    it.each([
      [
        'a temporary lockout',
        `failed_login_count = 5, failed_login_window_start = clock_timestamp(),
         locked_until = clock_timestamp() + interval '15 minutes'`,
      ],
      ['an administrative lock', `status = 'LOCKED'`],
      [
        'a newer confirmed failure',
        `failed_login_count = 2, failed_login_window_start = clock_timestamp()`,
      ],
    ])(
      'a delayed success cannot clear %s established while it was being checked',
      async (_name, change) => {
        const user = await provision(prisma, directory);
        directory.userBindDelayMs = 500;
        clock.advance(30_000);
        const started = nextBindStarted();
        const slow = login(a, user, code(user, clock));
        await started;
        // Written by another writer (administrator, or another process
        // after a lost attempt lock), not through this account's lock.
        await prisma.$executeRawUnsafe(
          `UPDATE gateway.users SET ${change} WHERE id = $1::uuid`,
          user.id,
        );
        const changed = await userRow(prisma, user.id);
        expect((await slow).status).toBe(401);
        const row = await userRow(prisma, user.id);
        expect(row.failed_login_count).toBe(changed.failed_login_count);
        expect(row.locked_until).toEqual(changed.locked_until);
        expect(row.status).toBe(changed.status);
        expect(row.mfa_last_used_step).toBeNull();
        expect(await reasons(user.id)).toContain('state_changed_or_replay');
        expect(await reasons(user.id)).not.toContain('auth.login.succeeded');
      },
    );

    it('duplicate and stale results cannot corrupt newer counters', async () => {
      const user = await provision(prisma, directory);
      const gate = a.app.get(AttemptAdmission);
      const repo = a.app.get(AccountStateRepository);
      const admit = async (): Promise<Attempt> => {
        const result = await gate.admit(user.id);
        if (result.kind !== 'admitted') throw new Error(result.reason);
        return result.attempt;
      };
      const audit = { reason: 'invalid_password', source: 'test' } as const;

      // Duplicate: a second result write for one attempt is refused before
      // any database change.
      const first = await admit();
      await repo.recordFailure(first, 'auth.login.failed', audit);
      await expect(
        repo.recordFailure(first, 'auth.login.failed', audit),
      ).rejects.toBeInstanceOf(AttemptAlreadySettledError);
      const envelope =
        (await userRow(prisma, user.id)).mfa_secret_enc ?? new Uint8Array();
      await expect(
        repo.completeLogin(first, envelope, 1, audit),
      ).rejects.toBeInstanceOf(AttemptAlreadySettledError);
      await first.end();
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(1);

      // Stale: an attempt admitted at count 1 whose success arrives after
      // a newer failure (count 2) cannot reset it.
      const stale = await admit();
      await stale.end(); // its lock is gone (as after a lost session)
      expect((await login(b, { ...user, ...WRONG }, '000000')).status).toBe(
        401,
      );
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(2);
      // Its lock is gone, so its result write is refused by the fence (the
      // compare-and-set on the admitted failure state is a second guard).
      await expect(
        repo.completeLogin(stale, envelope, 1, audit),
      ).rejects.toBeInstanceOf(AttemptLockLostError);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(2);
      expect(row.mfa_last_used_step).toBeNull();
    });

    it('replays and lost races are not counted: 12 concurrent logins with one code → one token, count 0', async () => {
      const user = await provision(prisma, directory);
      directory.userBindDelayMs = 40;
      clock.advance(30_000);
      const totp = code(user, clock);
      const responses = await both(12, (app) => login(app, user, totp));
      expect(responses.filter((r) => r.status === 200)).toHaveLength(1);
      // The same code again, sequentially: a replay, refused, not counted.
      expect((await login(b, user, totp)).status).toBe(401);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(0);
      expect(row.temp_locked).toBe(false);
      expect(await reasons(user.id)).toContain('totp_replay');
    });
  });

  describe('interruption, failed cleanup and audit failure fail closed', () => {
    it('another process holds the account lock: refused without a check; after that process is killed, login works', async () => {
      const user = await provision(prisma, directory);
      const holder = await spawnLockHolder(user.id);
      try {
        clock.advance(30_000);
        const refused = await both(4, (app) =>
          login(app, user, code(user, clock)),
        );
        expect(refused.map((r) => r.status)).toEqual(Array(4).fill(401));
        expect(directory.userBinds(user.uid)).toBe(0);
        expect((await userRow(prisma, user.id)).failed_login_count).toBe(0);
      } finally {
        holder.kill();
      }
      await waitForAttemptLock(prisma, user.id, false);
      expect((await login(a, user, code(user, clock))).status).toBe(200);
    });

    it('a directory failure during the password check records nothing (503) and frees the lock', async () => {
      const user = await provision(prisma, directory);
      directory.failUserBinds = true;
      for (let i = 0; i < 7; i += 1) {
        expect((await login(i % 2 === 0 ? a : b, user, '000000')).status).toBe(
          503,
        );
      }
      expect(directory.userBinds(user.uid)).toBe(7);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(0);
      expect(row.temp_locked).toBe(false);
      expect(await attemptLockHolder(prisma, user.id)).toBeNull();
    });

    it('audit failure at the threshold: 503, no token, but the fifth failure and the lockout are still recorded', async () => {
      const user = await provision(prisma, directory);
      for (let i = 0; i < 4; i += 1) {
        await login(a, { ...user, ...WRONG }, '000000');
      }
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(4);
      const held = await blockAuditChain(prisma);
      let response;
      try {
        response = await login(b, { ...user, ...WRONG }, '000000');
      } finally {
        await held.commit();
      }
      expect(response.status).toBe(503);
      expect(response.text).not.toContain('accessToken');
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      // The policy holds: correct credentials are now refused unchecked.
      const binds = directory.userBinds(user.uid);
      clock.advance(30_000);
      expect((await login(a, user, code(user, clock))).status).toBe(401);
      expect(directory.userBinds(user.uid)).toBe(binds);
    });

    it('audit failure on a wrong TOTP code at the threshold: same, no token, locked', async () => {
      const user = await provision(prisma, directory);
      const wrong = code(user, clock) === '000000' ? '111111' : '000000';
      for (let i = 0; i < 4; i += 1) {
        await login(a, user, wrong);
      }
      const held = await blockAuditChain(prisma);
      let response;
      try {
        response = await login(b, user, wrong);
      } finally {
        await held.commit();
      }
      expect(response.status).toBe(503);
      expect(response.text).not.toContain('accessToken');
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      expect(row.mfa_last_used_step).toBeNull();
    });

    it('a rolled-back success (audit append timed out): 503, no token, nothing recorded; the same login then works', async () => {
      const user = await provision(prisma, directory);
      const held = await blockAuditChain(prisma);
      let response;
      try {
        response = await login(a, user, code(user, clock));
      } finally {
        await held.commit();
      }
      expect(response.status).toBe(503);
      expect(response.text).not.toContain('accessToken');
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(0);
      expect(row.mfa_last_used_step).toBeNull();
      expect(await reasons(user.id)).not.toContain('auth.login.succeeded');
      await sleep(10);
      expect((await login(b, user, code(user, clock))).status).toBe(200);
    });
  });

  it('the senior used here can still log in (accounts are independent)', async () => {
    clock.advance(30_000);
    expect(await accessToken(a, senior, clock)).toEqual(expect.any(String));
  });

  it('the audit hash chain is still valid', async () => {
    expect(await chainValid(prisma)).toBe(true);
  });
});
