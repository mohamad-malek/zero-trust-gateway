/**
 * MFA activation issuance and enrollment against the REAL test database
 * with a MOCKED directory. See auth-harness.ts.
 */
import { createHash, randomBytes } from 'node:crypto';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import { createPrismaClient } from '../../../src/database/database-client';
import { totpAt, timeStepAt } from '../../../src/auth/mfa/totp';
import type { Test } from 'supertest';
import { migratorConfig } from '../db-test-env';
import {
  accessToken,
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
  userRow,
  type AuthApp,
  type TestClock,
  type TestUser,
} from './auth-harness';

interface Material {
  secret: string;
  otpauthUri: string;
  qrCodeDataUrl: string;
  enrollmentToken: string;
  expiresIn: number;
}

describe('MFA activation and enrollment (real database, mocked directory)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let t: AuthApp;
  let senior: TestUser;
  let seniorToken: string;

  beforeAll(async () => {
    prisma = newPrisma();
    await ensureRoles(prisma);
    directory = new FakeDirectory();
    clock = newClock();
    t = await startAuthApp(directory, clock);
    senior = await provision(prisma, directory, { roles: ['senior'] });
    seniorToken = await accessToken(t, senior, clock);
  });

  afterAll(async () => {
    await t.close();
    await prisma.$disconnect();
  });

  afterEach(() => {
    expect(directory.openSessions).toBe(0);
  });

  function issue(token: string, userId: string): Test {
    return t.http
      .post('/api/v1/auth/mfa/activations')
      .set('Authorization', `Bearer ${token}`)
      .send({ userId });
  }

  async function issueCode(userId: string): Promise<string> {
    const response = await issue(seniorToken, userId);
    expect(response.status).toBe(201);
    return (response.body as { activationCode: string }).activationCode;
  }

  function enroll(
    user: { uid: string; password: string },
    activationCode: string,
  ): Test {
    return t.http
      .post('/api/v1/auth/mfa/enroll')
      .send({ username: user.uid, password: user.password, activationCode });
  }

  function verify(token: string, totp: string): Test {
    return t.http
      .post('/api/v1/auth/mfa/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({ totp });
  }

  describe('issuance', () => {
    it('a senior issues a one-time code: only its SHA-256 is stored, expiry ≤ 15 min, issuer recorded', async () => {
      const target = await provision(prisma, directory, { mfa: false });
      const response = await issue(seniorToken, target.id);
      expect(response.status).toBe(201);
      expect(response.headers['cache-control']).toBe('no-store');
      const body = response.body as {
        activationCode: string;
        expiresAt: string;
      };
      expect(body.activationCode).toMatch(/^[A-Za-z0-9_-]{43}$/);
      const row = await userRow(prisma, target.id);
      const expected = createHash('sha256')
        .update(body.activationCode)
        .digest();
      expect(Buffer.from(row.mfa_activation_hash ?? []).equals(expected)).toBe(
        true,
      );
      expect(row.mfa_activation_issued_by).toBe(senior.id);
      const lifetime =
        (row.mfa_activation_expires_at?.getTime() ?? 0) -
        (row.mfa_activation_issued_at?.getTime() ?? 0);
      expect(lifetime).toBe(15 * 60_000);
      const events = await auditFor(prisma, target.id);
      expect(events.map((e) => [e.action, e.actorId])).toEqual([
        ['mfa.activation.issued', senior.id],
      ]);
      expect(JSON.stringify(events.map((e) => e.details))).not.toContain(
        body.activationCode,
      );
    });

    it('a non-senior is refused (403) and the refusal is audited', async () => {
      const operator = await provision(prisma, directory, {
        roles: ['operator'],
      });
      const token = await accessToken(t, operator, clock);
      const target = await provision(prisma, directory, { mfa: false });
      const response = await issue(token, target.id);
      expect(response.status).toBe(403);
      expect(response.body).toEqual({
        statusCode: 403,
        message: 'Not permitted',
        error: 'Forbidden',
      });
      expect((await userRow(prisma, target.id)).mfa_activation_hash).toBeNull();
      expect(
        (await auditFor(prisma, operator.id)).at(-1)?.details['reason'],
      ).toBe('issuer_not_authorized');
    });

    it('self-issuance, enabled MFA (no reset), LOCKED and unknown targets are refused (409)', async () => {
      const enabled = await provision(prisma, directory);
      const locked = await provision(prisma, directory, {
        status: 'LOCKED',
        mfa: false,
      });
      for (const userId of [
        senior.id,
        enabled.id,
        locked.id,
        '00000000-0000-4000-8000-000000000000',
      ]) {
        const response = await issue(seniorToken, userId);
        expect(response.status).toBe(409);
      }
      expect(
        (await userRow(prisma, enabled.id)).mfa_activation_hash,
      ).toBeNull();
    });

    it('authorization is current: a senior whose role was removed is refused with the same token', async () => {
      const exSenior = await provision(prisma, directory, {
        roles: ['senior'],
      });
      const token = await accessToken(t, exSenior, clock);
      await prisma.userRole.deleteMany({ where: { userId: exSenior.id } });
      const target = await provision(prisma, directory, { mfa: false });
      expect((await issue(token, target.id)).status).toBe(403);
    });

    it('requires an access token (an enrollment token is refused)', async () => {
      const target = await provision(prisma, directory, { mfa: false });
      const activation = await issueCode(target.id);
      const material = (await enroll(target, activation)).body as Material;
      expect((await issue(material.enrollmentToken, senior.id)).status).toBe(
        401,
      );
    });
  });

  describe('enrollment', () => {
    it('full flow: password + code → pending secret → verify → MFA enabled → login works', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activation = await issueCode(user.id);
      const response = await enroll(user, activation);
      expect(response.status).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['pragma']).toBe('no-cache');
      const material = response.body as Material;
      expect(material.secret).toMatch(/^[A-Z2-7]{32}$/);
      expect(material.otpauthUri).toContain(`secret=${material.secret}`);
      expect(material.qrCodeDataUrl).toMatch(/^data:image\/png;base64,/);
      expect(material.expiresIn).toBe(600);

      let row = await userRow(prisma, user.id);
      expect(row.mfa_enabled).toBe(false); // pending until verified
      expect(row.mfa_secret_enc).not.toBeNull();
      expect(
        Buffer.from(row.mfa_secret_enc ?? []).includes(
          Buffer.from(material.secret),
        ),
      ).toBe(false);
      expect(row.mfa_activation_hash).toBeNull(); // consumed

      // Not yet enabled: login is refused.
      expect(
        (await login(t, user, totpAt(material.secret, clock.nowMs()))).status,
      ).toBe(401);

      const confirm = await verify(
        material.enrollmentToken,
        totpAt(material.secret, clock.nowMs()),
      );
      expect(confirm.status).toBe(200);
      expect(confirm.body).toEqual({ mfaEnabled: true });
      row = await userRow(prisma, user.id);
      expect(row.mfa_enabled).toBe(true);
      expect(row.mfa_last_used_step).toBe(BigInt(timeStepAt(clock.nowMs())));

      // The code used for verification cannot be replayed to log in...
      expect(
        (await login(t, user, totpAt(material.secret, clock.nowMs()))).status,
      ).toBe(401);
      // ...but the next step works.
      clock.advance(30_000);
      expect(
        (await login(t, user, totpAt(material.secret, clock.nowMs()))).status,
      ).toBe(200);

      const actions = (await auditFor(prisma, user.id)).map((e) => e.action);
      expect(actions).toEqual(
        expect.arrayContaining([
          'mfa.activation.issued',
          'mfa.enrollment.started',
          'mfa.enrollment.completed',
        ]),
      );
      const all = JSON.stringify(
        (await auditFor(prisma, user.id)).map((e) => e.details),
      );
      for (const secretValue of [
        material.secret,
        activation,
        material.enrollmentToken,
        user.password,
      ]) {
        expect(all).not.toContain(secretValue);
      }
      // The enrollment token is single-purpose and now useless.
      expect(
        (
          await verify(
            material.enrollmentToken,
            code({ ...user, totpSecret: material.secret }, clock),
          )
        ).status,
      ).toBe(401);
    });

    it('an activation code cannot be reused', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activation = await issueCode(user.id);
      expect((await enroll(user, activation)).status).toBe(200);
      expect((await enroll(user, activation)).status).toBe(401);
    });

    it('an expired activation code is refused', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activation = await issueCode(user.id);
      await prisma.$executeRaw`
        UPDATE gateway.users SET mfa_activation_issued_at = now() - interval '16 minutes',
               mfa_activation_expires_at = now() - interval '1 minute'
         WHERE id = ${user.id}::uuid`;
      expect((await enroll(user, activation)).status).toBe(401);
      expect((await userRow(prisma, user.id)).mfa_secret_enc).toBeNull();
    });

    it('a wrong password is counted and does not consume the code; a wrong code is refused', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activation = await issueCode(user.id);
      expect(
        (await enroll({ uid: user.uid, password: 'wrong' }, activation)).status,
      ).toBe(401);
      expect(
        (await userRow(prisma, user.id)).mfa_activation_hash,
      ).not.toBeNull();
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(1);
      expect(
        (await enroll(user, randomBytes(32).toString('base64url'))).status,
      ).toBe(401);
      // A 256-bit code cannot be guessed: refused and audited, not counted.
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(1);
      expect((await auditFor(prisma, user.id)).at(-1)?.details['reason']).toBe(
        'invalid_activation',
      );
      expect((await enroll(user, activation)).status).toBe(200);
    });

    it('a code issued by a senior who lost the role before use is refused', async () => {
      const issuer = await provision(prisma, directory, { roles: ['senior'] });
      const token = await accessToken(t, issuer, clock);
      const user = await provision(prisma, directory, { mfa: false });
      const activation = (await issue(token, user.id)).body as {
        activationCode: string;
      };
      await prisma.userRole.deleteMany({ where: { userId: issuer.id } });
      expect((await enroll(user, activation.activationCode)).status).toBe(401);
    });

    it('enabled MFA cannot be replaced through enrollment', async () => {
      const user = await provision(prisma, directory);
      const before = await userRow(prisma, user.id);
      expect(
        (await enroll(user, randomBytes(32).toString('base64url'))).status,
      ).toBe(401);
      const after = await userRow(prisma, user.id);
      expect(
        Buffer.from(after.mfa_secret_enc ?? []).equals(
          Buffer.from(before.mfa_secret_enc ?? []),
        ),
      ).toBe(true);
    });

    it('CONCURRENT: 8 simultaneous enrollments with one code → exactly one succeeds', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activation = await issueCode(user.id);
      const responses = await Promise.all(
        Array.from({ length: 8 }, () => enroll(user, activation)),
      );
      const ok = responses.filter((r) => r.status === 200);
      expect(ok).toHaveLength(1);
      expect(responses.filter((r) => r.status === 401)).toHaveLength(7);
      const started = (await auditFor(prisma, user.id)).filter(
        (e) => e.action === 'mfa.enrollment.started',
      );
      expect(started).toHaveLength(1);
      // The stored secret is the one returned to the single winner.
      const material = ok[0]?.body as Material;
      expect(
        (
          await verify(
            material.enrollmentToken,
            totpAt(material.secret, clock.nowMs()),
          )
        ).status,
      ).toBe(200);
    });

    it('an enrollment token is bound to its pending secret (a newer enrollment invalidates it)', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const first = (await enroll(user, await issueCode(user.id)))
        .body as Material;
      // Interrupted: the administrator issues a new code. While it is pending,
      // the old enrollment cannot be completed.
      const second = await issueCode(user.id);
      expect(
        (
          await verify(
            first.enrollmentToken,
            totpAt(first.secret, clock.nowMs()),
          )
        ).status,
      ).toBe(401);
      const material = (await enroll(user, second)).body as Material;
      // The old token is bound to the replaced secret.
      expect(
        (
          await verify(
            first.enrollmentToken,
            totpAt(first.secret, clock.nowMs()),
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await verify(
            first.enrollmentToken,
            totpAt(material.secret, clock.nowMs()),
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await verify(
            material.enrollmentToken,
            totpAt(material.secret, clock.nowMs()),
          )
        ).status,
      ).toBe(200);
    });

    it('verify: wrong code is counted; an access token is not an enrollment token; expired token refused', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const material = (await enroll(user, await issueCode(user.id)))
        .body as Material;
      const wrong =
        totpAt(material.secret, clock.nowMs()) === '000000'
          ? '111111'
          : '000000';
      expect((await verify(material.enrollmentToken, wrong)).status).toBe(401);
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(1);
      expect(
        (await verify(seniorToken, totpAt(material.secret, clock.nowMs())))
          .status,
      ).toBe(401);
      clock.advance(10 * 60_000);
      expect(
        (
          await verify(
            material.enrollmentToken,
            totpAt(material.secret, clock.nowMs()),
          )
        ).status,
      ).toBe(401);
      expect((await userRow(prisma, user.id)).mfa_enabled).toBe(false);
      clock.advance(-10 * 60_000);
    });

    it('owner bootstrap exception: an issuer-less code written by the table owner works and is audited', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activation = randomBytes(32).toString('base64url');
      const hash = createHash('sha256').update(activation).digest();
      // The test migration role owns the tables (operator bootstrap path).
      const owner = createPrismaClient(migratorConfig());
      try {
        await owner.$executeRaw`
          UPDATE gateway.users SET mfa_activation_hash = ${new Uint8Array(hash)},
                 mfa_activation_issued_at = now(),
                 mfa_activation_expires_at = now() + interval '15 minutes'
           WHERE id = ${user.id}::uuid`;
      } finally {
        await owner.$disconnect();
      }
      // The runtime role cannot do the same (no public bootstrap path).
      await expect(
        prisma.$executeRaw`
          UPDATE gateway.users SET mfa_activation_hash = ${new Uint8Array(hash)},
                 mfa_activation_issued_at = now(),
                 mfa_activation_expires_at = now() + interval '15 minutes'
           WHERE id = ${senior.id}::uuid`,
      ).rejects.toThrow();
      const events = await prisma.auditLog.findMany({
        where: { action: 'mfa.activation.bootstrap_issued', target: user.id },
      });
      expect(events).toHaveLength(1);
      const response = await enroll(user, activation);
      expect(response.status).toBe(200);
      const started = (await auditFor(prisma, user.id)).find(
        (e) => e.action === 'mfa.enrollment.started',
      );
      expect(started?.details['issuedBy']).toBeNull();
    });
  });

  it('the audit hash chain is still valid', async () => {
    expect(await chainValid(prisma)).toBe(true);
  });
});
