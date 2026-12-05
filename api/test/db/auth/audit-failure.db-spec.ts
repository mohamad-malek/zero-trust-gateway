/**
 * Audit-write failures and log hygiene against the REAL test database
 * (MOCKED directory).
 *
 * The audit failure is genuine and nothing is weakened: a separate test
 * transaction holds the audit-chain lock that the audit_log trigger takes,
 * so the application's audit append waits until its bounded lock_timeout
 * expires and PostgreSQL aborts the transaction. Grants, triggers and the
 * audit chain are unchanged.
 */
import { ConsoleLogger } from '@nestjs/common';
import { totpAt } from '../../../src/auth/mfa/totp';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  accessToken,
  activationHash,
  auditFor,
  blockAuditChain,
  chainValid,
  code,
  ensureRoles,
  FakeDirectory,
  KEYS,
  lastAuditId,
  auditAfter,
  login,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  userRow,
  writeActivation,
  type AuthApp,
  type TestClock,
  type TestUser,
} from './auth-harness';

const GENERIC_503 = {
  statusCode: 503,
  message: 'Authentication service unavailable',
  error: 'Service Unavailable',
};

/** Records everything the application logs, unfiltered. */
class CapturingLogger extends ConsoleLogger {
  readonly lines: string[] = [];
  private record(...parts: unknown[]): void {
    this.lines.push(
      parts
        .map((part) =>
          part instanceof Error
            ? `${part.message}\n${part.stack ?? ''}`
            : typeof part === 'string'
              ? part
              : JSON.stringify(part),
        )
        .join(' '),
    );
  }
  override log(...parts: unknown[]): void {
    this.record(...parts);
  }
  override error(...parts: unknown[]): void {
    this.record(...parts);
  }
  override warn(...parts: unknown[]): void {
    this.record(...parts);
  }
  override debug(...parts: unknown[]): void {
    this.record(...parts);
  }
  override verbose(...parts: unknown[]): void {
    this.record(...parts);
  }
  override fatal(...parts: unknown[]): void {
    this.record(...parts);
  }
}

describe('audit-write failures and log hygiene (real database, mocked directory)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let t: AuthApp;
  let logger: CapturingLogger;
  let senior: TestUser;
  let seniorToken: string;
  const bodies: string[] = [];

  beforeAll(async () => {
    prisma = newPrisma();
    await ensureRoles(prisma);
    directory = new FakeDirectory();
    clock = newClock();
    logger = new CapturingLogger();
    t = await startAuthApp(directory, clock, {}, { logger });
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

  describe('a required audit append that fails rolls the state change back', () => {
    it('login: no token, step not recorded, failure counter restored, no success event', async () => {
      const user = await provision(prisma, directory);
      const marker = await lastAuditId(prisma);
      const held = await blockAuditChain(prisma);
      const response = await login(t, user, code(user, clock)).finally(() =>
        held.commit(),
      );
      bodies.push(response.text);
      expect(response.status).toBe(503);
      expect(response.body).toEqual(GENERIC_503);
      const row = await userRow(prisma, user.id);
      expect(row.mfa_last_used_step).toBeNull();
      expect(row.failed_login_count).toBe(0);
      expect(
        (await auditAfter(prisma, marker)).filter(
          (x) => x.action === 'auth.login.succeeded',
        ),
      ).toEqual([]);
    });

    it('activation issuance: no code returned, no credential stored', async () => {
      const target = await provision(prisma, directory, { mfa: false });
      const held = await blockAuditChain(prisma);
      let response;
      try {
        response = await t.http
          .post('/api/v1/auth/mfa/activations')
          .set('Authorization', `Bearer ${seniorToken}`)
          .send({ userId: target.id });
      } finally {
        await held.commit();
      }
      bodies.push(response.text);
      expect(response.status).toBe(503);
      expect(response.body).toEqual(GENERIC_503);
      const row = await userRow(prisma, target.id);
      expect(row.mfa_activation_hash).toBeNull();
      expect(row.mfa_activation_issued_by).toBeNull();
      expect(
        (await auditFor(prisma, target.id)).filter(
          (x) => x.action === 'mfa.activation.issued',
        ),
      ).toEqual([]);
    });

    it('enrollment start: no secret or enrollment token returned; the code is NOT consumed', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, senior.id);
      const held = await blockAuditChain(prisma);
      let response;
      try {
        response = await t.http.post('/api/v1/auth/mfa/enroll').send({
          username: user.uid,
          password: user.password,
          activationCode,
        });
      } finally {
        await held.commit();
      }
      bodies.push(response.text);
      expect(response.status).toBe(503);
      expect(response.body).toEqual(GENERIC_503);
      const row = await userRow(prisma, user.id);
      expect(Buffer.from(row.mfa_activation_hash ?? [])).toEqual(
        activationHash(activationCode),
      );
      expect(row.mfa_secret_enc).toBeNull();
      expect(row.mfa_enabled).toBe(false);
      expect(row.failed_login_count).toBe(0);
      // The code still works once the database is healthy again.
      const retry = await t.http
        .post('/api/v1/auth/mfa/enroll')
        .send({ username: user.uid, password: user.password, activationCode });
      expect(retry.status).toBe(200);
    });

    it('MFA confirmation: MFA stays disabled', async () => {
      const user = await provision(prisma, directory, { mfa: false });
      const activationCode = await writeActivation(prisma, user.id, senior.id);
      const started = await t.http
        .post('/api/v1/auth/mfa/enroll')
        .send({ username: user.uid, password: user.password, activationCode });
      const material = started.body as {
        secret: string;
        enrollmentToken: string;
      };
      const held = await blockAuditChain(prisma);
      let response;
      try {
        response = await t.http
          .post('/api/v1/auth/mfa/verify')
          .set('Authorization', `Bearer ${material.enrollmentToken}`)
          .send({ totp: totpAt(material.secret, clock.nowMs()) });
      } finally {
        await held.commit();
      }
      bodies.push(response.text);
      expect(response.status).toBe(503);
      const row = await userRow(prisma, user.id);
      expect(row.mfa_enabled).toBe(false);
      expect(row.mfa_last_used_step).toBeNull();
    });

    it('a wrong password whose failure audit cannot be written still stays counted (503)', async () => {
      const user = await provision(prisma, directory);
      const held = await blockAuditChain(prisma);
      const response = await login(
        t,
        { uid: user.uid, password: 'wrong' },
        '000000',
      ).finally(() => held.commit());
      expect(response.status).toBe(503);
      // The failure and its audit event are one transaction; when that
      // fails, the failure is written again without the audit event, so a
      // confirmed wrong password is never lost to an audit failure.
      expect((await userRow(prisma, user.id)).failed_login_count).toBe(1);
    });
  });

  it('log hygiene: no password, activation code, MFA secret, token or key in logs or error bodies', async () => {
    const sentinels = {
      password: 'SENTINEL-PASSWORD-7c41e0',
      mfaSecret: 'SENTINELMFASECRETQQQQQQQQQQQQQQQ',
      bearer: 'SENTINEL.BEARER.TOKEN9f2a',
    };
    const user = await provision(prisma, directory, {
      totpSecret: sentinels.mfaSecret,
    });
    const directoryEntry = directory.users.find((u) => u.uid === user.uid);
    if (directoryEntry) directoryEntry.password = sentinels.password;
    const fresh = { ...user, password: sentinels.password };

    const enrollee = await provision(prisma, directory, { mfa: false });
    const activationCode = await writeActivation(
      prisma,
      enrollee.id,
      senior.id,
    );

    const responses = [
      // Credential-bearing requests on every path: success, wrong password,
      // wrong code, replay, audit failure, malformed bearer tokens.
      await login(t, fresh, code(fresh, clock)),
      await login(
        t,
        { uid: user.uid, password: 'x' + sentinels.password },
        '000000',
      ),
      await login(t, fresh, code(fresh, clock)),
      await t.http.post('/api/v1/auth/mfa/enroll').send({
        username: enrollee.uid,
        password: sentinels.password,
        activationCode,
      }),
      await t.http
        .get('/api/v1/me')
        .set('Authorization', `Bearer ${sentinels.bearer}`),
      await t.http
        .post('/api/v1/auth/mfa/verify')
        .set('Authorization', `Bearer ${sentinels.bearer}`)
        .send({ totp: '123456' }),
      await t.http
        .post('/api/v1/auth/mfa/activations')
        .set('Authorization', `Bearer ${sentinels.bearer}`)
        .send({ userId: enrollee.id }),
    ];
    const held = await blockAuditChain(prisma);
    clock.advance(30_000);
    responses.push(
      await login(t, fresh, code(fresh, clock)).finally(() => held.commit()),
    );
    const issued = await t.http
      .post('/api/v1/auth/mfa/activations')
      .set('Authorization', `Bearer ${seniorToken}`)
      .send({ userId: enrollee.id });
    const issuedCode = (issued.body as { activationCode: string })
      .activationCode;
    const enrolled = await t.http.post('/api/v1/auth/mfa/enroll').send({
      username: enrollee.uid,
      password: enrollee.password,
      activationCode: issuedCode,
    });
    const material = enrolled.body as {
      secret: string;
      enrollmentToken: string;
    };
    const success = responses[0];
    const accessTokenValue = (success?.body as { accessToken: string })
      .accessToken;
    expect(typeof accessTokenValue).toBe('string');

    const secrets = [
      sentinels.password,
      sentinels.mfaSecret,
      sentinels.bearer,
      activationCode,
      issuedCode,
      material.secret,
      material.enrollmentToken,
      accessTokenValue,
      seniorToken,
      KEYS.jwt.toString('base64'),
      KEYS.mfa.toString('base64'),
    ];
    const logs = logger.lines.join('\n');
    for (const secret of secrets) {
      expect(logs).not.toContain(secret);
    }
    // Error responses (everything but the intended successes) echo nothing.
    const errorBodies = [
      ...bodies,
      ...responses.filter((r) => r.status >= 400).map((r) => r.text),
    ];
    expect(errorBodies.length).toBeGreaterThanOrEqual(10);
    for (const body of errorBodies) {
      for (const secret of secrets) {
        expect(body).not.toContain(secret);
      }
    }
  });

  it('the audit hash chain is still valid', async () => {
    expect(await chainValid(prisma)).toBe(true);
  });
});
