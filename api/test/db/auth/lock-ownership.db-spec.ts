/**
 * Lock ownership loss and failure-write outcomes (REAL test database,
 * MOCKED directory), with two independent application instances.
 *
 * An attempt owns its account through a session-level advisory lock, and
 * every result write runs on that same session (the fence). These tests end
 * the original attempt's lock session in the middle of the attempt, admit a
 * replacement attempt on the OTHER instance before the original finishes,
 * then let the original continue. The original must not issue a token,
 * start or confirm MFA enrollment, reset newer state or change the failure
 * count, whether or not the loss was detected in memory first:
 *   - "detected":   the normal path (connection error event, abort signal);
 *   - "undetected": the in-memory ownership flag is forced to say "held",
 *                   so only the database fence stands in the way.
 *
 * Failure-write outcomes and the audit outbox: audit-outbox.db-spec.ts.
 */
import { Logger } from '@nestjs/common';
import { setTimeout as sleep } from 'node:timers/promises';
import type request from 'supertest';
import { AccountStateRepository } from '../../../src/auth/account-state.repository';
import { AttemptLock } from '../../../src/auth/attempt-lock';
import { totpAt } from '../../../src/auth/mfa/totp';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  attemptLockHolder,
  auditFor,
  chainValid,
  code,
  ensureRoles,
  FakeDirectory,
  login,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  terminateBackend,
  userRow,
  waitForAttemptLock,
  writeActivation,
  type AuthApp,
  type TestClock,
  type TestUser,
} from './auth-harness';

const WRONG = { password: 'wrong' };
const DETECTION = ['detected', 'undetected'] as const;
type Detection = (typeof DETECTION)[number];
type Settlement =
  'recordFailure' | 'completeLogin' | 'consumeActivation' | 'confirmEnrollment';

describe('lock ownership loss across two instances (real database, mocked directory)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let a: AuthApp;
  let b: AuthApp;
  let senior: TestUser;
  let errors: string[];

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

  beforeEach(() => {
    errors = [];
    jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation((message: unknown) => {
        errors.push(String(message));
      });
  });

  afterEach(() => {
    directory.userBindDelayMs = 0;
    directory.userBindDelayFor = undefined;
    directory.onUserBind = undefined;
    jest.restoreAllMocks();
    expect(directory.openSessions).toBe(0);
  });

  /** Forces the in-memory ownership flag to "held": only the fence remains. */
  function setDetection(mode: Detection): void {
    if (mode === 'undetected') {
      jest.spyOn(AttemptLock.prototype, 'held', 'get').mockReturnValue(true);
    }
  }

  /** Pauses one instance's result write until resume() (then runs it). */
  function pauseAt(
    app: AuthApp,
    method: Settlement,
  ): { reached: Promise<void>; resume: () => void } {
    const repo = app.app.get(AccountStateRepository);
    const original = (repo[method] as (...args: unknown[]) => unknown).bind(
      repo,
    );
    let arrived: () => void = () => undefined;
    const reached = new Promise<void>((resolve) => (arrived = resolve));
    let resume: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => (resume = resolve));
    jest.spyOn(repo, method).mockImplementation((async (...args: unknown[]) => {
      arrived();
      await gate;
      return original(...args);
    }) as never);
    return { reached, resume };
  }

  /**
   * Ends the account's lock session from the database side, as a network
   * failure or a server-side kill would, and waits until PostgreSQL has
   * released the lock.
   */
  async function loseLockSession(userId: string): Promise<void> {
    const pid = await attemptLockHolder(prisma, userId);
    expect(pid).not.toBeNull();
    await terminateBackend(prisma, pid ?? 0);
    await waitForAttemptLock(prisma, userId, false);
  }

  async function wrongLogins(
    app: AuthApp,
    user: TestUser,
    n: number,
  ): Promise<void> {
    for (let i = 0; i < n; i += 1) {
      expect((await login(app, { ...user, ...WRONG }, '000000')).status).toBe(
        401,
      );
    }
  }

  async function failureEvents(
    userId: string,
    reason: string,
  ): Promise<number> {
    return (await auditFor(prisma, userId)).filter(
      (x) => x.details['reason'] === reason,
    ).length;
  }

  async function lockouts(userId: string): Promise<number> {
    return (await auditFor(prisma, userId)).filter(
      (x) => x.details['lockoutStarted'] === true,
    ).length;
  }

  /** Sends at once (a supertest request only starts when awaited). */
  async function enroll(
    app: AuthApp,
    user: TestUser,
    password: string,
    ac: string,
  ): Promise<request.Response> {
    return app.http
      .post('/api/v1/auth/mfa/enroll')
      .send({ username: user.uid, password, activationCode: ac });
  }

  async function confirm(
    app: AuthApp,
    enrollmentToken: string,
    totp: string,
  ): Promise<request.Response> {
    return app.http
      .post('/api/v1/auth/mfa/verify')
      .set('Authorization', `Bearer ${enrollmentToken}`)
      .send({ totp });
  }

  function sanitized(user: TestUser): void {
    for (const line of errors) {
      expect(line).not.toContain(user.password);
      expect(line).not.toContain(WRONG.password + ' ');
      expect(line).not.toContain(user.totpSecret ?? '\u0000');
      expect(line).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}/); // no token
    }
  }

  describe('the lock session is lost during the credential check', () => {
    it('socket loss while the bind is in flight, at the 5-failure threshold: the bind is cancelled, nothing is counted; the replacement starts exactly one lockout', async () => {
      const user = await provision(prisma, directory);
      await wrongLogins(a, user, 4);
      let slow = 1;
      directory.userBindDelayFor = () => (slow-- > 0 ? 10_000 : 0);
      const cancelledBefore = directory.cancelledUserBinds;
      const startedAt = Date.now();
      const original = login(a, { ...user, ...WRONG }, '000000');
      await waitForAttemptLock(prisma, user.id, true);
      await sleep(50); // the bind is now in flight
      await loseLockSession(user.id);
      // Replacement admitted on the other instance while the original's
      // bind is (from the directory's point of view) still running.
      expect((await login(b, { ...user, ...WRONG }, '000000')).status).toBe(
        401,
      );
      const late = await original;
      expect(late.status).toBe(503);
      expect(late.text).not.toContain('accessToken');
      expect(Date.now() - startedAt).toBeLessThan(5_000); // cancelled
      expect(directory.cancelledUserBinds).toBe(cancelledBefore + 1);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      expect(await lockouts(user.id)).toBe(1);
      expect(await failureEvents(user.id, 'invalid_password')).toBe(5);
    });

    it('hold limit reached while the bind is in flight: the attempt is aborted, the bind cancelled, nothing written, the lock freed in bounded time', async () => {
      const c = await startAuthApp(
        directory,
        clock,
        {},
        { attemptLock: { maxHoldMs: 500 } },
      );
      try {
        const user = await provision(prisma, directory);
        await wrongLogins(a, user, 2);
        let slow = 1;
        directory.userBindDelayFor = () => (slow-- > 0 ? 10_000 : 0);
        const startedAt = Date.now();
        const late = await login(c, user, code(user, clock));
        const took = Date.now() - startedAt;
        expect(late.status).toBe(503);
        expect(late.text).not.toContain('accessToken');
        expect(took).toBeGreaterThanOrEqual(450);
        expect(took).toBeLessThan(5_000);
        await waitForAttemptLock(prisma, user.id, false);
        const row = await userRow(prisma, user.id);
        expect(row.failed_login_count).toBe(2); // neither counted nor reset
        expect(row.mfa_last_used_step).toBeNull();
        // The replacement works normally.
        clock.advance(30_000);
        expect((await login(b, user, code(user, clock))).status).toBe(200);
      } finally {
        await c.close();
      }
    });
  });

  describe('the lock session is lost after the check, before its result is written (fence)', () => {
    it.each(DETECTION)(
      'failure result (%s): not written after a replacement reached the threshold; exactly one lockout, count unchanged',
      async (mode) => {
        const user = await provision(prisma, directory);
        await wrongLogins(a, user, 4);
        setDetection(mode);
        const paused = pauseAt(a, 'recordFailure');
        const original = login(a, { ...user, ...WRONG }, '000000');
        await paused.reached;
        await loseLockSession(user.id);
        expect((await login(b, { ...user, ...WRONG }, '000000')).status).toBe(
          401,
        );
        expect((await userRow(prisma, user.id)).temp_locked).toBe(true);
        paused.resume();
        expect((await original).status).toBe(503);
        const row = await userRow(prisma, user.id);
        expect(row.failed_login_count).toBe(5);
        expect(row.temp_locked).toBe(true);
        expect(await lockouts(user.id)).toBe(1);
        expect(await failureEvents(user.id, 'invalid_password')).toBe(5);
        const notRecorded = errors.filter((e) =>
          e.startsWith('FAILURE NOT RECORDED'),
        );
        expect(notRecorded).toHaveLength(1);
        // detected: refused before any statement; undetected: the statements
        // reached the database session, which no longer exists (the fence).
        expect(notRecorded[0]).toContain(
          mode === 'detected'
            ? 'cause=AttemptLockLostError'
            : 'cause=SettlementRolledBackError',
        );
        expect(errors.some((e) => e.startsWith('AUDIT EVENT PENDING'))).toBe(
          false,
        );
        sanitized(user);
      },
    );

    it.each(DETECTION)(
      'successful login (%s): no token, and the newer lockout and failure count are not reset',
      async (mode) => {
        const user = await provision(prisma, directory);
        await wrongLogins(a, user, 4);
        clock.advance(30_000);
        setDetection(mode);
        const paused = pauseAt(a, 'completeLogin');
        const original = login(a, user, code(user, clock));
        await paused.reached; // password and TOTP were both correct
        await loseLockSession(user.id);
        expect((await login(b, { ...user, ...WRONG }, '000000')).status).toBe(
          401,
        );
        paused.resume();
        const late = await original;
        expect(late.status).toBe(503);
        expect(late.text).not.toContain('accessToken');
        const row = await userRow(prisma, user.id);
        expect(row.failed_login_count).toBe(5);
        expect(row.temp_locked).toBe(true);
        expect(row.mfa_last_used_step).toBeNull();
        expect(await failureEvents(user.id, 'state_changed_or_replay')).toBe(0);
        expect(
          (await auditFor(prisma, user.id)).map((x) => x.action),
        ).not.toContain('auth.login.succeeded');
      },
    );

    it.each(DETECTION)(
      'enrollment start (%s): the activation code is not consumed and no secret is returned; the replacement result stands',
      async (mode) => {
        const user = await provision(prisma, directory, { mfa: false });
        const ac = await writeActivation(prisma, user.id, senior.id);
        setDetection(mode);
        const paused = pauseAt(a, 'consumeActivation');
        const original = enroll(a, user, user.password, ac);
        await paused.reached;
        await loseLockSession(user.id);
        expect((await enroll(b, user, 'wrong', ac)).status).toBe(401);
        paused.resume();
        const late = await original;
        expect(late.status).toBe(503);
        expect(late.text).not.toContain('secret');
        let row = await userRow(prisma, user.id);
        expect(row.mfa_activation_hash).not.toBeNull(); // not consumed
        expect(row.mfa_secret_enc).toBeNull();
        expect(row.failed_login_count).toBe(1); // only the replacement
        jest.restoreAllMocks();
        // Nothing was corrupted: the same code still works once.
        expect((await enroll(b, user, user.password, ac)).status).toBe(200);
        row = await userRow(prisma, user.id);
        expect(row.mfa_activation_hash).toBeNull();
      },
    );

    it.each(DETECTION)(
      'MFA confirmation (%s): MFA is not enabled by the lost attempt; the replacement result stands',
      async (mode) => {
        const user = await provision(prisma, directory, { mfa: false });
        const ac = await writeActivation(prisma, user.id, senior.id);
        const started = await enroll(a, user, user.password, ac);
        expect(started.status).toBe(200);
        const material = started.body as {
          enrollmentToken: string;
          secret: string;
        };
        const good = totpAt(material.secret, clock.nowMs());
        const bad = good === '000000' ? '111111' : '000000';
        setDetection(mode);
        const paused = pauseAt(a, 'confirmEnrollment');
        const original = confirm(a, material.enrollmentToken, good);
        await paused.reached;
        await loseLockSession(user.id);
        expect((await confirm(b, material.enrollmentToken, bad)).status).toBe(
          401,
        );
        paused.resume();
        expect((await original).status).toBe(503);
        let row = await userRow(prisma, user.id);
        expect(row.mfa_enabled).toBe(false);
        expect(row.mfa_last_used_step).toBeNull();
        expect(row.failed_login_count).toBe(1); // only the replacement
        jest.restoreAllMocks();
        expect((await confirm(b, material.enrollmentToken, good)).status).toBe(
          200,
        );
        row = await userRow(prisma, user.id);
        expect(row.mfa_enabled).toBe(true);
      },
    );
  });

  it('the audit hash chain is still valid', async () => {
    expect(await chainValid(prisma)).toBe(true);
  });
});
