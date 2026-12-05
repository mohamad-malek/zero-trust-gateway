/**
 * Protected route GET /api/v1/me: tokens are verified strictly and the
 * account is re-checked in the REAL database on every request.
 */
import { randomUUID } from 'node:crypto';
import { JwtService } from '@nestjs/jwt';
import type { Test } from 'supertest';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import { TokenService } from '../../../src/auth/tokens/token.service';
import type { AuthConfig } from '../../../src/auth/auth-config';
import {
  accessToken,
  ensureRoles,
  FakeDirectory,
  KEYS,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  type AuthApp,
  type TestClock,
} from './auth-harness';

describe('GET /api/v1/me (real database)', () => {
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

  function me(token: string): Test {
    return t.http.get('/api/v1/me').set('Authorization', `Bearer ${token}`);
  }

  it('returns the current account and its roles from the database (no-store)', async () => {
    const user = await provision(prisma, directory, {
      roles: ['operator', 'dba'],
    });
    const response = await me(await accessToken(t, user, clock));
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.body).toEqual({
      id: user.id,
      username: user.uid,
      fullName: null,
      email: null,
      status: 'ACTIVE',
      mfaEnabled: true,
      roles: ['dba', 'operator'],
    });
  });

  it('role changes after token issuance apply immediately (database is authoritative)', async () => {
    const user = await provision(prisma, directory, { roles: ['junior'] });
    const token = await accessToken(t, user, clock);
    const senior = await prisma.role.findUniqueOrThrow({
      where: { name: 'senior' },
    });
    await prisma.userRole.create({
      data: { userId: user.id, roleId: senior.id },
    });
    expect((await me(token)).body).toMatchObject({
      roles: ['junior', 'senior'],
    });
    await prisma.userRole.deleteMany({ where: { userId: user.id } });
    expect((await me(token)).body).toMatchObject({ roles: [] });
  });

  it('administrative LOCK, temporary lockout and disabled MFA revoke an issued token', async () => {
    const user = await provision(prisma, directory);
    const token = await accessToken(t, user, clock);
    expect((await me(token)).status).toBe(200);

    await prisma.user.update({
      where: { id: user.id },
      data: { status: 'LOCKED' },
    });
    expect((await me(token)).status).toBe(401);
    await prisma.user.update({
      where: { id: user.id },
      data: { status: 'ACTIVE' },
    });
    expect((await me(token)).status).toBe(200);

    await prisma.$executeRaw`
      UPDATE gateway.users SET failed_login_count = 5, failed_login_window_start = now(),
             locked_until = now() + interval '15 minutes' WHERE id = ${user.id}::uuid`;
    expect((await me(token)).status).toBe(401);
    await prisma.$executeRaw`
      UPDATE gateway.users SET failed_login_count = 0, failed_login_window_start = NULL,
             locked_until = NULL WHERE id = ${user.id}::uuid`;

    await prisma.user.update({
      where: { id: user.id },
      data: { mfaEnabled: false },
    });
    expect((await me(token)).status).toBe(401);
  });

  it('expires exactly 30 minutes after issuance', async () => {
    const user = await provision(prisma, directory);
    const token = await accessToken(t, user, clock);
    clock.advance(30 * 60_000 - 1000);
    expect((await me(token)).status).toBe(200);
    clock.advance(1000);
    expect((await me(token)).status).toBe(401);
    clock.advance(-30 * 60_000);
  });

  it('a validly signed token for a user that does not exist is refused', async () => {
    const tokens = new TokenService(
      new JwtService({}),
      { jwtSigningKey: KEYS.jwt } as unknown as AuthConfig,
      clock,
    );
    expect((await me(tokens.issueAccessToken(randomUUID()).token)).status).toBe(
      401,
    );
  });

  it('an enrollment token is refused by protected routes', async () => {
    const tokens = new TokenService(
      new JwtService({}),
      { jwtSigningKey: KEYS.jwt } as unknown as AuthConfig,
      clock,
    );
    const user = await provision(prisma, directory);
    const enrollment = tokens.issueEnrollmentToken(
      user.id,
      'A'.repeat(43),
    ).token;
    expect((await me(enrollment)).status).toBe(401);
  });
});
