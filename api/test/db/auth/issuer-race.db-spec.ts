/**
 * Issuer authorization races and time-sensitive decisions after lock waits
 * (REAL test database, MOCKED directory).
 *
 * Each test makes the request wait for a real PostgreSQL row lock held by a
 * separate test transaction, changes the issuer's authorization (or lets a
 * credential expire) while the request waits, and then lets it continue.
 * The request's decision runs after its locks are granted, so it must see
 * the change: the authorization linearization point is the decision
 * statement, not the start of the transaction.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  accessToken,
  activationHash,
  auditFor,
  chainValid,
  code,
  dbNow,
  ensureRoles,
  FakeDirectory,
  holdTransaction,
  login,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  userRow,
  waitForLockWaiter,
  writeActivation,
  type AuthApp,
  type TestClock,
  type TestUser,
} from './auth-harness';

describe('issuer revocation races and post-lock time checks (real database, mocked directory)', () => {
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
    expect(directory.openSessions).toBe(0);
  });

  async function newSenior(): Promise<{ user: TestUser; token: string }> {
    const user = await provision(prisma, directory, { roles: ['senior'] });
    clock.advance(30_000); // a fresh TOTP step for every login
    return { user, token: await accessToken(t, user, clock) };
  }

  function issue(
    token: string,
    userId: string,
  ): ReturnType<AuthApp['http']['post']> {
    return t.http
      .post('/api/v1/auth/mfa/activations')
      .set('Authorization', `Bearer ${token}`)
      .send({ userId });
  }

  function enroll(
    user: TestUser,
    activationCode: string,
  ): ReturnType<AuthApp['http']['post']> {
    return t.http
      .post('/api/v1/auth/mfa/enroll')
      .send({ username: user.uid, password: user.password, activationCode });
  }

  const lockRow =
    (id: string) =>
    (tx: Parameters<Parameters<PrismaClient['$transaction']>[0]>[0]) =>
      tx.$queryRaw`SELECT id FROM gateway.users WHERE id = ${id}::uuid FOR NO KEY UPDATE`;

  async function removeSenior(userId: string): Promise<void> {
    await prisma.$executeRaw`
      DELETE FROM gateway.user_roles ur USING gateway.roles r
       WHERE ur.role_id = r.id AND r.name = 'senior' AND ur.user_id = ${userId}::uuid`;
  }

  describe('issuance', () => {
    it('senior role removed while the request waits for the target row → 403, no credential', async () => {
      const { user: issuer, token } = await newSenior();
      const target = await provision(prisma, directory, { mfa: false });
      const held = await holdTransaction(prisma, lockRow(target.id));
      const pending = issue(token, target.id).then((r) => r);
      await waitForLockWaiter(prisma);
      await removeSenior(issuer.id); // commits while the request waits
      await held.commit();
      const response = await pending;
      expect(response.status).toBe(403);
      expect((await userRow(prisma, target.id)).mfa_activation_hash).toBeNull();
      expect(
        (await auditFor(prisma, issuer.id)).map((a) => a.details['reason']),
      ).toContain('issuer_not_authorized');
    });

    it('issuer LOCKED by a transaction holding the issuer row → 403 after it commits', async () => {
      const { user: issuer, token } = await newSenior();
      const target = await provision(prisma, directory, { mfa: false });
      const held = await holdTransaction(
        prisma,
        (tx) =>
          tx.$executeRaw`UPDATE gateway.users SET status = 'LOCKED' WHERE id = ${issuer.id}::uuid`,
      );
      const pending = issue(token, target.id).then((r) => r);
      await waitForLockWaiter(prisma);
      await held.commit();
      // The guard read the issuer before the lock, so the request reached
      // the transaction; the decision after the lock sees LOCKED.
      const response = await pending;
      expect(response.status).toBe(403);
      expect((await userRow(prisma, target.id)).mfa_activation_hash).toBeNull();
    });

    it('issuer temporarily locked while the request waits → 403', async () => {
      const { user: issuer, token } = await newSenior();
      const target = await provision(prisma, directory, { mfa: false });
      const held = await holdTransaction(
        prisma,
        (tx) =>
          tx.$executeRaw`UPDATE gateway.users SET failed_login_count = 5,
                failed_login_window_start = clock_timestamp(),
                locked_until = clock_timestamp() + interval '15 minutes'
              WHERE id = ${issuer.id}::uuid`,
      );
      const pending = issue(token, target.id).then((r) => r);
      await waitForLockWaiter(prisma);
      await held.commit();
      expect((await pending).status).toBe(403);
      expect((await userRow(prisma, target.id)).mfa_activation_hash).toBeNull();
    });
  });

  describe('consumption (enrollment start)', () => {
    it('senior role removed (in the transaction holding the issuer row) → refused, code and pending secret unchanged', async () => {
      const { user: issuer } = await newSenior();
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, issuer.id);
      const held = await holdTransaction(prisma, async (tx) => {
        await lockRow(issuer.id)(tx);
        await tx.$executeRaw`
          DELETE FROM gateway.user_roles ur USING gateway.roles r
           WHERE ur.role_id = r.id AND r.name = 'senior' AND ur.user_id = ${issuer.id}::uuid`;
      });
      const pending = enroll(user, activationCode).then((r) => r);
      await waitForLockWaiter(prisma);
      await held.commit();
      const response = await pending;
      expect(response.status).toBe(401);
      expect(response.text).not.toContain('enrollmentToken');
      const row = await userRow(prisma, user.id);
      expect(Buffer.from(row.mfa_activation_hash ?? [])).toEqual(
        activationHash(activationCode),
      );
      expect(row.mfa_secret_enc).toBeNull();
      expect(row.failed_login_count).toBe(0); // not a guess: nothing recorded
    });

    it('issuer LOCKED while the request waits for the issuer row → refused, nothing consumed', async () => {
      const { user: issuer } = await newSenior();
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, issuer.id);
      const held = await holdTransaction(
        prisma,
        (tx) =>
          tx.$executeRaw`UPDATE gateway.users SET status = 'LOCKED' WHERE id = ${issuer.id}::uuid`,
      );
      const pending = enroll(user, activationCode).then((r) => r);
      await waitForLockWaiter(prisma);
      await held.commit();
      expect((await pending).status).toBe(401);
      const row = await userRow(prisma, user.id);
      expect(row.mfa_activation_hash).not.toBeNull();
      expect(row.mfa_secret_enc).toBeNull();
    });

    it('control: an issuer still authorized after the wait → enrollment succeeds', async () => {
      const { user: issuer } = await newSenior();
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, issuer.id);
      const held = await holdTransaction(prisma, lockRow(issuer.id));
      const pending = enroll(user, activationCode).then((r) => r);
      await waitForLockWaiter(prisma);
      await held.commit();
      expect((await pending).status).toBe(200);
    });
  });

  describe('time-sensitive decisions use the database time AFTER the lock wait', () => {
    it('an activation code that expires while its request waits for a lock is refused, state unchanged', async () => {
      const { user: issuer } = await newSenior();
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, issuer.id);
      await prisma.$executeRaw`
        UPDATE gateway.users
           SET mfa_activation_expires_at = clock_timestamp() + interval '700 milliseconds'
         WHERE id = ${user.id}::uuid`;
      const before = await userRow(prisma, user.id);
      const held = await holdTransaction(prisma, lockRow(issuer.id));
      const pending = enroll(user, activationCode).then((r) => r);
      await waitForLockWaiter(prisma);
      // Still valid when the request started waiting ...
      expect((await dbNow(prisma)).getTime()).toBeLessThan(
        before.mfa_activation_expires_at?.getTime() ?? 0,
      );
      // ... and expired before the lock is granted.
      while (
        (await dbNow(prisma)).getTime() <=
        (before.mfa_activation_expires_at?.getTime() ?? 0) + 50
      ) {
        await sleep(25);
      }
      await held.commit();
      const response = await pending;
      expect(response.status).toBe(401);
      const after = await userRow(prisma, user.id);
      expect(after.mfa_activation_hash).toEqual(before.mfa_activation_hash);
      expect(after.mfa_activation_expires_at).toEqual(
        before.mfa_activation_expires_at,
      );
      expect(after.mfa_activation_issued_by).toBe(issuer.id);
      expect(after.mfa_secret_enc).toBeNull();
      expect(
        (await auditFor(prisma, user.id)).map((a) => a.details['reason']),
      ).toContain('invalid_activation');
    });

    it('a temporary lockout that ends while the request waits is evaluated at the post-lock time', async () => {
      const user = await provision(prisma, directory);
      await prisma.$executeRaw`
        UPDATE gateway.users SET failed_login_count = 5,
               failed_login_window_start = clock_timestamp() - interval '20 minutes',
               locked_until = clock_timestamp() + interval '600 milliseconds'
         WHERE id = ${user.id}::uuid`;
      const until =
        (await userRow(prisma, user.id)).locked_until?.getTime() ?? 0;
      const held = await holdTransaction(prisma, lockRow(user.id));
      clock.advance(30_000);
      const pending = t.http
        .post('/api/v1/auth/login')
        .send({
          username: user.uid,
          password: user.password,
          totp: code(user, clock),
        })
        .then((r) => r);
      await waitForLockWaiter(prisma);
      while ((await dbNow(prisma)).getTime() <= until + 50) {
        await sleep(25);
      }
      await held.commit();
      expect((await pending).status).toBe(200);
    });
  });

  it('CONCURRENT cross-account issuance, enrollment and logins: no deadlock, no lock timeout', async () => {
    const s1 = await newSenior();
    const s2 = await newSenior();
    const targets = await Promise.all(
      Array.from({ length: 3 }, () =>
        provision(prisma, directory, { mfa: false }),
      ),
    );
    const codes = await Promise.all(
      targets.map((target, i) =>
        writeActivation(prisma, target.id, (i % 2 === 0 ? s1 : s2).user.id),
      ),
    );
    directory.userBindDelayMs = 20;
    clock.advance(30_000);
    const requests = [
      ...targets.flatMap((target) => [
        issue(s1.token, target.id),
        issue(s2.token, target.id),
      ]),
      issue(s1.token, s2.user.id), // not eligible (MFA enabled)
      issue(s2.token, s1.user.id), // not eligible (MFA enabled)
      ...targets.map((target, i) => enroll(target, codes[i] ?? '')),
      login(t, s1.user, code(s1.user, clock)),
      login(t, s2.user, code(s2.user, clock)),
      ...targets.flatMap((target) => [
        issue(s1.token, target.id),
        issue(s2.token, target.id),
      ]),
    ];
    const responses = await Promise.all(requests.map((r) => r.then((x) => x)));
    directory.userBindDelayMs = 0;
    const statuses = responses.map((r) => r.status);
    // 503 would mean a deadlock (40P01) or a lock timeout (55P03).
    expect(statuses).not.toContain(503);
    expect(statuses).not.toContain(500);
    for (const status of statuses) {
      expect([200, 201, 401, 409]).toContain(status);
    }
  });

  it('the audit hash chain is still valid', async () => {
    expect(await chainValid(prisma)).toBe(true);
  });
});
