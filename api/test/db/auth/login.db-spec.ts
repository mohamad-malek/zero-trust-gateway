/**
 * Login, lockout, replay protection and concurrency against the REAL test
 * database (zt_test) with a MOCKED directory. See auth-harness.ts.
 */
import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import { timeStepAt } from '../../../src/auth/mfa/totp';
import { AccountStateRepository } from '../../../src/auth/account-state.repository';
import { AttemptAdmission } from '../../../src/auth/attempt-admission';
import {
  auditAfter,
  auditFor,
  chainValid,
  code,
  ensureRoles,
  FakeDirectory,
  lastAuditId,
  login,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  uniqueUid,
  userRow,
  type AuthApp,
  type TestClock,
} from './auth-harness';
import { TEST_LDAP_BIND_DN } from '../../support/auth-test-env';

const GENERIC_401 = {
  statusCode: 401,
  message: 'Authentication failed',
  error: 'Unauthorized',
};

describe('POST /api/v1/auth/login (real database, mocked directory)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let t: AuthApp;

  beforeAll(async () => {
    prisma = newPrisma();
    await ensureRoles(prisma);
    directory = new FakeDirectory();
    clock = newClock();
    t = await startAuthApp(directory, clock);
  });

  afterAll(async () => {
    await t.close();
    await prisma.$disconnect();
  });

  afterEach(() => {
    directory.available = true;
    expect(directory.openSessions).toBe(0); // every LDAP connection closed
  });

  describe('successful authentication', () => {
    it('LDAP password + valid TOTP → 30-minute access token; state and audit are correct', async () => {
      const user = await provision(prisma, directory, { roles: ['operator'] });
      const response = await login(t, user, code(user, clock));
      expect(response.status).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      const body = response.body as Record<string, unknown>;
      expect(Object.keys(body).sort()).toEqual([
        'accessToken',
        'expiresAt',
        'expiresIn',
        'tokenType',
      ]);
      expect(body['tokenType']).toBe('Bearer');
      expect(body['expiresIn']).toBe(1800);
      const row = await userRow(prisma, user.id);
      expect(row.mfa_last_used_step).toBe(BigInt(timeStepAt(clock.nowMs())));
      expect(row.failed_login_count).toBe(0);
      const audit = await auditFor(prisma, user.id);
      expect(audit.map((a) => a.action)).toEqual(['auth.login.succeeded']);
      expect(audit[0]?.details).toEqual({
        source: '127.0.0.1',
        totpStep: timeStepAt(clock.nowMs()),
        // The attempt id: evidence for reconciling an unknown COMMIT outcome.
        attemptId: expect.stringMatching(
          /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
        ) as unknown,
      });
    });

    it('accepts the previous and next 30-second step, rejects two steps away', async () => {
      const prev = await provision(prisma, directory);
      expect((await login(t, prev, code(prev, clock, -1))).status).toBe(200);
      const next = await provision(prisma, directory);
      expect((await login(t, next, code(next, clock, +1))).status).toBe(200);
      const far = await provision(prisma, directory);
      expect((await login(t, far, code(far, clock, -2))).status).toBe(401);
      expect((await login(t, far, code(far, clock, +2))).status).toBe(401);
    });

    it('a successful login resets earlier failures', async () => {
      const user = await provision(prisma, directory);
      await login(t, { uid: user.uid, password: 'wrong' }, code(user, clock));
      await login(t, { uid: user.uid, password: 'wrong' }, code(user, clock));
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(2);
      expect((await login(t, user, code(user, clock))).status).toBe(200);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(0);
      expect(row.failed_login_window_start).toBeNull();
    });
  });

  describe('refusals are generic and audited', () => {
    it('wrong password: 401, counted, no password in the audit log', async () => {
      const user = await provision(prisma, directory);
      const response = await login(
        t,
        { uid: user.uid, password: 'SENTINEL_WRONG_PW' },
        code(user, clock),
      );
      expect(response.status).toBe(401);
      expect(response.body).toEqual(GENERIC_401);
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(1);
      const audit = await auditFor(prisma, user.id);
      expect(audit.map((a) => [a.action, a.details['reason']])).toEqual([
        ['auth.login.failed', 'invalid_password'],
      ]);
      expect(JSON.stringify(audit.map((a) => a.details))).not.toContain(
        'SENTINEL_WRONG_PW',
      );
    });

    it('wrong TOTP: 401 and counted', async () => {
      const user = await provision(prisma, directory);
      const wrong = code(user, clock) === '000000' ? '111111' : '000000';
      expect((await login(t, user, wrong)).body).toEqual(GENERIC_401);
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(1);
    });

    it('unknown user, unprovisioned identity, ambiguous and disabled entries all look the same, with NO user bind', async () => {
      const before = await prisma.user.count();
      const marker = await lastAuditId(prisma);
      const bindsBefore = directory.binds.length;

      const unknown = await login(
        t,
        { uid: uniqueUid(), password: 'x' },
        '123456',
      );
      const unprovisioned = directory.add({
        uid: uniqueUid(),
        password: 'pw',
        ipaUniqueId: randomUUID(),
      });
      const notProvisioned = await login(t, unprovisioned, '123456');
      const twin = uniqueUid();
      directory.add({ uid: twin, password: 'pw', ipaUniqueId: randomUUID() });
      directory.add({ uid: twin, password: 'pw', ipaUniqueId: randomUUID() });
      const ambiguous = await login(t, { uid: twin, password: 'pw' }, '123456');
      const disabled = await provision(prisma, directory);
      const entry = directory.users.find((u) => u.uid === disabled.uid);
      if (entry) entry.disabled = true;
      const disabledResponse = await login(t, disabled, code(disabled, clock));

      for (const response of [
        unknown,
        notProvisioned,
        ambiguous,
        disabledResponse,
      ]) {
        expect(response.status).toBe(401);
        expect(response.body).toEqual(GENERIC_401);
      }
      // No account is ever created automatically.
      expect(await prisma.user.count()).toBe(before + 1);
      const reasons = (await auditAfter(prisma, marker)).map(
        (a) => a.details['reason'],
      );
      expect(reasons).toEqual([
        'unknown_user',
        'not_provisioned',
        'ambiguous_identity',
        'directory_disabled',
      ]);
      // No password bind was made for any refused identity: binds against
      // real directory accounts could count against their password policy.
      expect(
        directory.binds
          .slice(bindsBefore)
          .filter((dn) => dn !== TEST_LDAP_BIND_DN),
      ).toEqual([]);
      // An unknown username is never written to the audit log.
      const details = JSON.stringify(
        (await auditAfter(prisma, marker)).map((a) => [a.target, a.details]),
      );
      expect(details).not.toContain(twin);
    });

    it('stable identity: same username but a different directory id is NOT the local account', async () => {
      const local = await provision(prisma, directory, { inDirectory: false });
      // The directory now has an entry with the same uid but another ipaUniqueID.
      directory.add({
        uid: local.uid,
        password: local.password,
        ipaUniqueId: randomUUID(),
      });
      const response = await login(t, local, code(local, clock));
      expect(response.status).toBe(401);
      const audit = await auditFor(prisma, local.id);
      expect(audit).toEqual([]); // not attributed to the local account
    });

    it('administratively LOCKED account: refused before any password bind', async () => {
      const user = await provision(prisma, directory, { status: 'LOCKED' });
      const response = await login(t, user, code(user, clock));
      expect(response.status).toBe(401);
      expect(directory.userBinds(user.uid)).toBe(0);
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(0);
      expect(
        (await auditFor(prisma, user.id)).map((a) => a.details['reason']),
      ).toEqual(['account_locked']);
    });

    it('MFA not enabled: refused after the password, not counted', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      expect((await login(t, user, '123456')).status).toBe(401);
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(0);
      expect(
        (await auditFor(prisma, user.id)).map((a) => a.details['reason']),
      ).toEqual(['mfa_not_enabled']);
    });

    it('an empty password never reaches the directory (anonymous-bind bypass)', async () => {
      const user = await provision(prisma, directory);
      const response = await t.http
        .post('/api/v1/auth/login')
        .send({ username: user.uid, password: '', totp: code(user, clock) });
      expect(response.status).toBe(400);
      expect(directory.userBinds(user.uid)).toBe(0);
    });

    it('directory outage: generic 503, audited, nothing counted', async () => {
      const user = await provision(prisma, directory);
      directory.available = false;
      const marker = await lastAuditId(prisma);
      const response = await login(t, user, code(user, clock));
      expect(response.status).toBe(503);
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(0);
      expect(
        (await auditAfter(prisma, marker)).map((a) => a.details['reason']),
      ).toEqual(['directory_unavailable']);
    });
  });

  describe('TOTP replay protection', () => {
    it('the exact accepted step cannot be used again (sequentially)', async () => {
      const user = await provision(prisma, directory);
      const totp = code(user, clock);
      expect((await login(t, user, totp)).status).toBe(200);
      const replay = await login(t, user, totp);
      expect(replay.status).toBe(401);
      expect(
        (await auditFor(prisma, user.id)).map(
          (a) => a.details['reason'] ?? a.action,
        ),
      ).toEqual(['auth.login.succeeded', 'totp_replay']);
    });

    it('an older step is refused after a newer one was accepted', async () => {
      const user = await provision(prisma, directory);
      expect((await login(t, user, code(user, clock, +1))).status).toBe(200);
      expect((await login(t, user, code(user, clock, 0))).status).toBe(401);
      expect((await login(t, user, code(user, clock, -1))).status).toBe(401);
    });

    it('CONCURRENT: 12 simultaneous logins with one valid code → exactly one token', async () => {
      const user = await provision(prisma, directory);
      const totp = code(user, clock);
      const responses = await Promise.all(
        Array.from({ length: 12 }, () => login(t, user, totp)),
      );
      const statuses = responses.map((r) => r.status).sort();
      expect(statuses.filter((s) => s === 200)).toHaveLength(1);
      expect(statuses.filter((s) => s === 401)).toHaveLength(11);
      const audit = await auditFor(prisma, user.id);
      expect(
        audit.filter((a) => a.action === 'auth.login.succeeded'),
      ).toHaveLength(1);
      expect(
        audit.filter((a) => a.action === 'auth.login.failed'),
      ).toHaveLength(11);
      const row = await userRow(prisma, user.id);
      expect(row.mfa_last_used_step).toBe(BigInt(timeStepAt(clock.nowMs())));
      // Losing a race with the correct code is not a guess: no lockout.
      expect(row.failed_login_count).toBe(0);
      expect(row.temp_locked).toBe(false);
    });
  });

  describe('persistent account lockout (5 failures / 15 minutes → 15-minute lock)', () => {
    it('locks after the 5th failure; the correct password and code are then refused without a bind', async () => {
      const user = await provision(prisma, directory);
      for (let i = 1; i <= 5; i += 1) {
        expect(
          (await login(t, { uid: user.uid, password: 'wrong' }, '000000'))
            .status,
        ).toBe(401);
        expect((await userRow(prisma, user.id)).failed_login_count).toBe(i);
      }
      const row = await userRow(prisma, user.id);
      expect(row.temp_locked).toBe(true);
      expect(row.status).toBe('ACTIVE'); // temporary lock, not the administrative status
      const lockMs =
        (row.locked_until?.getTime() ?? 0) -
        (row.failed_login_window_start?.getTime() ?? 0);
      expect(lockMs).toBeGreaterThanOrEqual(15 * 60_000);
      expect(lockMs).toBeLessThan(16 * 60_000);
      const lockEvents = (await auditFor(prisma, user.id)).filter(
        (a) => a.details['lockoutStarted'] === true,
      );
      expect(lockEvents).toHaveLength(1);

      const bindsBefore = directory.userBinds(user.uid);
      expect((await login(t, user, code(user, clock))).status).toBe(401);
      expect(directory.userBinds(user.uid)).toBe(bindsBefore);
      expect((await auditFor(prisma, user.id)).at(-1)?.details['reason']).toBe(
        'temporarily_locked',
      );
    });

    it('lockout expiry: after locked_until passes, the correct credentials work and state resets', async () => {
      const user = await provision(prisma, directory);
      for (let i = 0; i < 5; i += 1)
        await login(t, { uid: user.uid, password: 'wrong' }, '000000');
      expect((await userRow(prisma, user.id)).temp_locked).toBe(true);
      // Move the lock and window into the past (database clock), as if 16 minutes passed.
      await prisma.$executeRaw`
        UPDATE gateway.users SET locked_until = now() - interval '1 minute',
               failed_login_window_start = now() - interval '16 minutes'
         WHERE id = ${user.id}::uuid`;
      expect((await login(t, user, code(user, clock))).status).toBe(200);
      const row = await userRow(prisma, user.id);
      expect(row.locked_until).toBeNull();
      expect(row.failed_login_count).toBe(0);
    });

    it('window expiry: failures older than 15 minutes start a new window', async () => {
      const user = await provision(prisma, directory);
      for (let i = 0; i < 4; i += 1)
        await login(t, { uid: user.uid, password: 'wrong' }, '000000');
      await prisma.$executeRaw`
        UPDATE gateway.users SET failed_login_window_start = now() - interval '15 minutes 1 second'
         WHERE id = ${user.id}::uuid`;
      await login(t, { uid: user.uid, password: 'wrong' }, '000000');
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(1);
      expect(row.temp_locked).toBe(false);
    });

    it('restart persistence: a lockout survives an application restart', async () => {
      const user = await provision(prisma, directory);
      for (let i = 0; i < 5; i += 1)
        await login(t, { uid: user.uid, password: 'wrong' }, '000000');
      await t.close();
      t = await startAuthApp(directory, clock);
      expect((await login(t, user, code(user, clock))).status).toBe(401);
      expect((await userRow(prisma, user.id)).temp_locked).toBe(true);
    });

    it('CONCURRENT: 20 simultaneous wrong passwords → one check at a time, each check counted once, the rest refused unchecked', async () => {
      const user = await provision(prisma, directory);
      directory.userBindDelayMs = 60; // every admitted request overlaps
      let responses;
      try {
        responses = await Promise.all(
          Array.from({ length: 20 }, () =>
            login(t, { uid: user.uid, password: 'wrong' }, '000000'),
          ),
        );
      } finally {
        directory.userBindDelayMs = 0;
      }
      expect(responses.every((r) => r.status === 401)).toBe(true);
      // The attempt lock is taken BEFORE the password bind: one bind at a
      // time, never more than 5 per window.
      const binds = directory.userBinds(user.uid);
      expect(directory.peakConcurrentUserBinds(user.uid)).toBe(1);
      expect(binds).toBeGreaterThanOrEqual(1);
      expect(binds).toBeLessThanOrEqual(5);
      const audit = await auditFor(prisma, user.id);
      const counted = audit.filter(
        (a) => a.details['reason'] === 'invalid_password',
      );
      const refused = audit.filter((a) =>
        ['attempt_in_progress', 'attempt_limit', 'temporarily_locked'].includes(
          String(a.details['reason']),
        ),
      );
      expect(counted).toHaveLength(binds);
      expect(refused).toHaveLength(20 - binds);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(binds);
      expect(row.temp_locked).toBe(binds === 5);
      expect(
        counted.filter((a) => a.details['lockoutStarted'] === true),
      ).toHaveLength(binds === 5 ? 1 : 0);
    });

    it('a success that races a newer lockout cannot clear it', async () => {
      const user = await provision(prisma, directory);
      // A successful request was admitted (and its state read); then the
      // account is locked: the final conditional UPDATE must refuse.
      const admitted = await t.app.get(AttemptAdmission).admit(user.id);
      if (admitted.kind !== 'admitted') throw new Error(admitted.reason);
      const { attempt } = admitted;
      await prisma.$executeRaw`
        UPDATE gateway.users SET failed_login_count = 5,
               failed_login_window_start = now(), locked_until = now() + interval '15 minutes'
         WHERE id = ${user.id}::uuid`;
      const repo = t.app.get(AccountStateRepository);
      const before = await userRow(prisma, user.id);
      const ok = await repo.completeLogin(
        attempt,
        before.mfa_secret_enc ?? new Uint8Array(),
        timeStepAt(clock.nowMs()),
        { source: 'test' },
      );
      await attempt.end();
      expect(ok).toBe(false);
      const after = await userRow(prisma, user.id);
      expect(after.temp_locked).toBe(true);
      expect(after.failed_login_count).toBe(5);
      expect(after.mfa_last_used_step).toBeNull();
    });
  });

  it('the audit hash chain is still valid after all of the above', async () => {
    expect(await chainValid(prisma)).toBe(true);
  });
});
