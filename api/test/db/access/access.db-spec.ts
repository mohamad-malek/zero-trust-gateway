/**
 * RBAC authorization and access requests against the REAL local test
 * database (zt_test, runtime role sna12_app, verified TLS), through the
 * full HTTP application. The directory is the in-memory fake of the
 * authentication harness (used only to log in); everything this suite
 * checks — policy SQL, snapshots, constraints, triggers, the audit hash
 * chain, rollback — is real PostgreSQL.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { ConsoleLogger } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import type { Response as SuperResponse, Test as SuperTest } from 'supertest';
import { AccountStateRepository } from '../../../src/auth/account-state.repository';
import type { AuthConfig } from '../../../src/auth/auth-config';
import { TokenService } from '../../../src/auth/tokens/token.service';
import { AccessWriteAdmission } from '../../../src/access/access-write-admission';
import { AccessRequestAdmission } from '../../../src/access/access-request-admission';
import { ACCESS_DECIDED_ACTION } from '../../../src/access/access.repository';
import { PrismaService } from '../../../src/database/prisma.service';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  accessToken,
  blockAuditChain,
  chainValid,
  ensureRoles,
  FakeDirectory,
  KEYS,
  lastAuditId,
  auditAfter,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  waitForLockWaiter,
  type AuthApp,
  type TestClock,
  type TestUser,
} from '../auth/auth-harness';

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
}

/** The raw-query surface the access repository uses inside a transaction. */
interface RawTx {
  $executeRaw(
    strings: TemplateStringsArray,
    ...values: unknown[]
  ): Promise<number>;
  $queryRaw<T = unknown>(
    strings: TemplateStringsArray,
    ...values: unknown[]
  ): Promise<T>;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface StoredRequest {
  id: string;
  user_id: string;
  server_id: string;
  reason: string;
  source_ip: string;
  requested_at: Date;
  decided_at: Date | null;
  decision: string;
  decision_reason: string | null;
  decided_by: string | null;
  decision_method: string | null;
  risk_score_is_null: boolean;
  factor_scores_is_sql_null: boolean;
  max_session_minutes: number | null;
}

const SEED_MATRIX: Record<string, Record<string, number | null>> = {
  junior: { web01: 15, files01: null, db01: null },
  operator: { web01: 30, files01: 30, db01: null },
  dba: { web01: null, files01: null, db01: 30 },
  senior: { web01: 60, files01: 60, db01: 60 },
  auditor: { web01: null, files01: null, db01: null },
};

describe('RBAC and access requests (real database)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let logger: CapturingLogger;
  let t: AuthApp;
  const seedServers = new Map<string, string>();
  let sideEffectsBefore: { certificates: bigint; sessions: bigint };

  beforeAll(async () => {
    prisma = newPrisma();
    await ensureRoles(prisma);
    for (const server of await prisma.server.findMany()) {
      seedServers.set(server.hostname, server.id);
    }
    sideEffectsBefore = await sideEffects();
    directory = new FakeDirectory();
    clock = newClock();
    logger = new CapturingLogger();
    t = await startAuthApp(directory, clock, {}, { logger });
  });

  afterAll(async () => {
    await t.close();
    await prisma.$disconnect();
  });

  // --------------------------------------------------------------------
  // helpers
  // --------------------------------------------------------------------

  async function sideEffects(): Promise<{
    certificates: bigint;
    sessions: bigint;
  }> {
    const rows = await prisma.$queryRaw<
      { certificates: bigint; sessions: bigint }[]
    >`SELECT (SELECT count(*) FROM gateway.certificates) AS certificates,
             (SELECT count(*) FROM gateway.sessions) AS sessions`;
    return rows[0] ?? { certificates: -1n, sessions: -1n };
  }

  function seedId(hostname: string): string {
    const id = seedServers.get(hostname);
    if (id === undefined) throw new Error(`no seed server ${hostname}`);
    return id;
  }

  async function newServer(
    enabled = true,
  ): Promise<{ id: string; hostname: string }> {
    const [a, b] = randomBytes(2);
    const hostname = `t-${randomBytes(4).toString('hex')}`;
    const server = await prisma.server.create({
      data: {
        hostname,
        ip: `198.18.${a ?? 0}.${((b ?? 0) % 254) + 1}`,
        environment: 'LAB',
        sensitivity: 2,
        enabled,
      },
    });
    return { id: server.id, hostname };
  }

  async function newRole(): Promise<string> {
    const role = await prisma.role.create({
      data: { name: `t_${randomBytes(5).toString('hex')}` },
    });
    return role.id;
  }

  async function roleId(name: string): Promise<string> {
    return (await prisma.role.findUniqueOrThrow({ where: { name } })).id;
  }

  async function grant(
    role: string,
    serverId: string,
    minutes: number,
    canSsh = true,
  ): Promise<void> {
    await prisma.rolePermission.create({
      data: { roleId: role, serverId, canSsh, maxSessionMinutes: minutes },
    });
  }

  async function assign(userId: string, role: string): Promise<void> {
    await prisma.userRole.create({ data: { userId, roleId: role } });
  }

  async function userWithToken(
    roles: readonly string[] = [],
  ): Promise<{ user: TestUser; token: string }> {
    const user = await provision(prisma, directory, { roles });
    return { user, token: await accessToken(t, user, clock) };
  }

  function post(token: string, body: unknown): SuperTest {
    return t.http
      .post('/api/v1/access/requests')
      .set('Authorization', `Bearer ${token}`)
      .send(body as object);
  }

  function servers(token: string): SuperTest {
    return t.http
      .get('/api/v1/servers')
      .set('Authorization', `Bearer ${token}`);
  }

  function lookup(token: string, id: string): SuperTest {
    return t.http
      .get(`/api/v1/access/requests/${id}`)
      .set('Authorization', `Bearer ${token}`);
  }

  /** Waits until at least `n` backends wait for an advisory lock. */
  async function waitForAdvisoryWaiters(n: number): Promise<void> {
    for (let i = 0; i < 300; i += 1) {
      const rows = await prisma.$queryRaw<{ n: number }[]>`
        SELECT count(*)::int AS n FROM pg_locks
         WHERE locktype = 'advisory' AND NOT granted`;
      if ((rows[0]?.n ?? 0) >= n) {
        return;
      }
      await sleep(10);
    }
    throw new Error(`fewer than ${n} advisory lock waiters`);
  }

  async function stored(userId: string): Promise<StoredRequest[]> {
    return prisma.$queryRaw<StoredRequest[]>`
      SELECT id::text AS id, user_id::text AS user_id, server_id::text AS server_id,
             reason, host(source_ip) AS source_ip, requested_at, decided_at,
             decision::text AS decision, decision_reason,
             decided_by::text AS decided_by,
             decision_method::text AS decision_method,
             risk_score IS NULL AS risk_score_is_null,
             factor_scores IS NULL AS factor_scores_is_sql_null,
             max_session_minutes
        FROM gateway.access_requests
       WHERE user_id = ${userId}::uuid
       ORDER BY requested_at, id`;
  }

  // --------------------------------------------------------------------
  // policy
  // --------------------------------------------------------------------

  it('approved seed matrix: every role on every target (POST and GET /servers)', async () => {
    for (const [role, expected] of Object.entries(SEED_MATRIX)) {
      const { user, token } = await userWithToken([role]);
      const listed = await servers(token);
      expect(listed.status).toBe(200);
      const expectedListing = Object.entries(expected)
        .filter(([, minutes]) => minutes !== null)
        .map(([hostname, minutes]) => ({
          hostname,
          maxSessionMinutes: minutes,
        }))
        .sort((a, b) => a.hostname.localeCompare(b.hostname));
      expect(
        (
          listed.body as {
            servers: { hostname: string; maxSessionMinutes: number }[];
          }
        ).servers.map((s) => ({
          hostname: s.hostname,
          maxSessionMinutes: s.maxSessionMinutes,
        })),
      ).toEqual(expectedListing);

      for (const [hostname, minutes] of Object.entries(expected)) {
        const response = await post(token, {
          serverId: seedId(hostname),
          reason: `${role} to ${hostname}`,
        });
        expect(response.status).toBe(201);
        expect(response.body).toMatchObject(
          minutes === null
            ? {
                decision: 'DENIED',
                decisionReason: 'no_ssh_grant',
                maxSessionMinutes: null,
              }
            : {
                decision: 'APPROVED',
                decisionReason: 'ssh_grant',
                maxSessionMinutes: minutes,
              },
        );
        expect(response.body).toMatchObject({
          hostname,
          decisionMethod: 'RBAC',
          riskScore: null,
          factorScores: null,
          certificate: null,
        });
      }
      expect(await stored(user.id)).toHaveLength(3);
    }
  });

  it('no roles: empty listing and DENIED everywhere', async () => {
    const { token } = await userWithToken([]);
    expect((await servers(token)).body).toEqual({ servers: [] });
    for (const hostname of ['web01', 'db01', 'files01']) {
      const response = await post(token, {
        serverId: seedId(hostname),
        reason: 'no roles',
      });
      expect(response.body).toMatchObject({
        decision: 'DENIED',
        decisionReason: 'no_ssh_grant',
      });
    }
  });

  it('multiple granting roles: minimum duration among granting roles only', async () => {
    const { token } = await userWithToken(['junior', 'operator', 'senior']);
    const web = await post(token, { serverId: seedId('web01'), reason: 'r' });
    expect(web.body).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 15,
    });
    const files = await post(token, {
      serverId: seedId('files01'),
      reason: 'r',
    });
    expect(files.body).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 30,
    });
    const db = await post(token, { serverId: seedId('db01'), reason: 'r' });
    expect(db.body).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 60,
    });
  });

  it('a non-granting row (can_ssh=false) neither denies nor shortens the duration', async () => {
    const server = await newServer();
    const granting = await newRole();
    const nonGranting = await newRole();
    await grant(granting, server.id, 40);
    await grant(nonGranting, server.id, 5, false);
    const { user, token } = await userWithToken([]);
    await assign(user.id, granting);
    await assign(user.id, nonGranting);
    const response = await post(token, { serverId: server.id, reason: 'r' });
    expect(response.body).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 40,
    });
    const listed = (await servers(token)).body as {
      servers: { id: string; maxSessionMinutes: number }[];
    };
    expect(
      listed.servers.find((s) => s.id === server.id)?.maxSessionMinutes,
    ).toBe(40);
  });

  it('a disabled target is DENIED for everyone, including senior, and is not listed', async () => {
    const server = await newServer(false);
    await grant(await roleId('senior'), server.id, 60);
    const { token } = await userWithToken(['senior']);
    const denied = await post(token, { serverId: server.id, reason: 'r' });
    expect(denied.status).toBe(201);
    expect(denied.body).toMatchObject({
      decision: 'DENIED',
      decisionReason: 'server_disabled',
      maxSessionMinutes: null,
    });
    const ids = (): Promise<string[]> =>
      servers(token).then((r) =>
        (r.body as { servers: { id: string }[] }).servers.map((s) => s.id),
      );
    expect(await ids()).not.toContain(server.id);
    await prisma.server.update({
      where: { id: server.id },
      data: { enabled: true },
    });
    expect(
      (await post(token, { serverId: server.id, reason: 'r' })).body,
    ).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 60,
    });
    expect(await ids()).toContain(server.id);
    await prisma.server.update({
      where: { id: server.id },
      data: { enabled: false },
    });
    expect(
      (await post(token, { serverId: server.id, reason: 'r' })).body,
    ).toMatchObject({
      decision: 'DENIED',
      decisionReason: 'server_disabled',
    });
  });

  it('grant revocation and duration changes apply to the next decision', async () => {
    const server = await newServer();
    const role = await newRole();
    await grant(role, server.id, 20);
    const { user, token } = await userWithToken([]);
    await assign(user.id, role);
    const decide = async (): Promise<{
      decision: string;
      maxSessionMinutes: number | null;
    }> =>
      (await post(token, { serverId: server.id, reason: 'r' })).body as {
        decision: string;
        maxSessionMinutes: number | null;
      };
    expect(await decide()).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 20,
    });
    await prisma.rolePermission.update({
      where: { roleId_serverId: { roleId: role, serverId: server.id } },
      data: { maxSessionMinutes: 7 },
    });
    expect(await decide()).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 7,
    });
    await prisma.rolePermission.update({
      where: { roleId_serverId: { roleId: role, serverId: server.id } },
      data: { canSsh: false },
    });
    expect(await decide()).toMatchObject({
      decision: 'DENIED',
      maxSessionMinutes: null,
    });
    await prisma.rolePermission.update({
      where: { roleId_serverId: { roleId: role, serverId: server.id } },
      data: { canSsh: true },
    });
    expect(await decide()).toMatchObject({ decision: 'APPROVED' });
    await prisma.rolePermission.delete({
      where: { roleId_serverId: { roleId: role, serverId: server.id } },
    });
    expect(await decide()).toMatchObject({ decision: 'DENIED' });
  });

  it('role removal after token issuance: the next decision and listing use current roles', async () => {
    const { user, token } = await userWithToken(['dba']);
    expect(
      (await post(token, { serverId: seedId('db01'), reason: 'r' })).body,
    ).toMatchObject({
      decision: 'APPROVED',
    });
    await prisma.userRole.deleteMany({ where: { userId: user.id } });
    expect(
      (await post(token, { serverId: seedId('db01'), reason: 'r' })).body,
    ).toMatchObject({
      decision: 'DENIED',
      decisionReason: 'no_ssh_grant',
    });
    expect((await servers(token)).body).toEqual({ servers: [] });
  });

  // --------------------------------------------------------------------
  // freshness: changes between the guard and the decision
  // --------------------------------------------------------------------

  it('a role removed after the guard ran (stale guard role list) is not trusted', async () => {
    const { user, token } = await userWithToken(['senior']);
    const accounts = t.app.get(AccountStateRepository);
    const original = accounts.findCurrentUser.bind(accounts);
    const spy = jest
      .spyOn(accounts, 'findCurrentUser')
      .mockImplementationOnce(async (id: string) => {
        const current = await original(id); // roles: ['senior']
        await prisma.userRole.deleteMany({ where: { userId: user.id } });
        return current;
      });
    try {
      const response = await post(token, {
        serverId: seedId('db01'),
        reason: 'r',
      });
      expect(response.status).toBe(201);
      expect(response.body).toMatchObject({
        decision: 'DENIED',
        decisionReason: 'no_ssh_grant',
      });
    } finally {
      spy.mockRestore();
    }
  });

  it.each([
    ['administrative LOCK', { status: 'LOCKED' as const }],
    ['MFA disabled', { mfaEnabled: false }],
  ])(
    '%s after the guard ran → 401, nothing recorded',
    async (_label, change) => {
      const { user, token } = await userWithToken(['senior']);
      const accounts = t.app.get(AccountStateRepository);
      const original = accounts.findCurrentUser.bind(accounts);
      const spy = jest
        .spyOn(accounts, 'findCurrentUser')
        .mockImplementationOnce(async (id: string) => {
          const current = await original(id);
          await prisma.user.update({ where: { id: user.id }, data: change });
          return current;
        });
      const before = await lastAuditId(prisma);
      try {
        const response = await post(token, {
          serverId: seedId('web01'),
          reason: 'r',
        });
        expect(response.status).toBe(401);
      } finally {
        spy.mockRestore();
      }
      expect(await stored(user.id)).toEqual([]);
      expect(
        (await auditAfter(prisma, before)).filter((a) => a.actorId === user.id),
      ).toEqual([]);
    },
  );

  it('temporary lockout after the guard ran → 401, nothing recorded', async () => {
    const { user, token } = await userWithToken(['senior']);
    const accounts = t.app.get(AccountStateRepository);
    const original = accounts.findCurrentUser.bind(accounts);
    const spy = jest
      .spyOn(accounts, 'findCurrentUser')
      .mockImplementationOnce(async (id: string) => {
        const current = await original(id);
        await prisma.$executeRaw`
          UPDATE gateway.users SET failed_login_count = 5,
                 failed_login_window_start = now(),
                 locked_until = now() + interval '15 minutes'
           WHERE id = ${user.id}::uuid`;
        return current;
      });
    try {
      expect(
        (await post(token, { serverId: seedId('web01'), reason: 'r' })).status,
      ).toBe(401);
    } finally {
      spy.mockRestore();
    }
    expect(await stored(user.id)).toEqual([]);
  });

  it('decision time property: transaction_timestamp() precedes a later parameterised statement (extended protocol)', async () => {
    // The decision judges lockout expiry at transaction_timestamp(). Through
    // Prisma (extended protocol: Parse/Bind/Execute, as the application
    // uses), a statement issued later in the transaction is bound and
    // executed after that time, so its snapshot is never older than the
    // cutoff, while statement_timestamp() and clock_timestamp() are later.
    const rows = await prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT 1 AS one`;
      await new Promise((resolve) => setTimeout(resolve, 150));
      return tx.$queryRaw<
        { ok: boolean; tx_to_stmt_ms: number; stmt_to_clock_ok: boolean }[]
      >`
        SELECT transaction_timestamp() < statement_timestamp() AS ok,
               (extract(epoch FROM statement_timestamp() - transaction_timestamp())
                 * 1000)::float8 AS tx_to_stmt_ms,
               statement_timestamp() <= clock_timestamp() AS stmt_to_clock_ok
          FROM (SELECT ${'bound parameter'}::text AS p) x`;
    });
    expect(rows[0]?.ok).toBe(true);
    expect(rows[0]?.tx_to_stmt_ms).toBeGreaterThanOrEqual(150);
    expect(rows[0]?.stmt_to_clock_ok).toBe(true);
  });

  it('a temporary lockout is honoured until it expires, then the account is decided normally', async () => {
    const { user, token } = await userWithToken(['junior']);
    await prisma.$executeRaw`
      UPDATE gateway.users SET failed_login_count = 5, failed_login_window_start = now(),
             locked_until = clock_timestamp() + interval '1500 milliseconds'
       WHERE id = ${user.id}::uuid`;
    const body = { serverId: seedId('web01'), reason: 'r' };
    expect((await post(token, body)).status).toBe(401);
    expect((await servers(token)).status).toBe(401);
    await new Promise((resolve) => setTimeout(resolve, 1700));
    expect((await post(token, body)).body).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 15,
    });
    const rows = await stored(user.id);
    expect(rows).toHaveLength(1);
  });

  it('deterministic: a lockout that expires after the decision transaction started but BEFORE its facts snapshot is still active (POST)', async () => {
    // Synchronisation without production hooks: the test wraps the
    // application's PrismaService.$transaction for ONE call and pauses the
    // decision transaction right after its first statement (set_config),
    // before the facts statement takes its snapshot. While paused, it reads
    // that transaction's transaction_timestamp() (T0) and, from another
    // connection, commits a lockout that ends 1 ms after T0, then waits until
    // the database clock has passed that end. The facts snapshot therefore
    // SEES a lockout that has ALREADY EXPIRED by the wall clock, but had not
    // expired at T0. The decision must treat it as active: a later clock
    // (statement_timestamp, clock_timestamp, now() of a later statement)
    // would approve. A positive control with a lockout ending 1 ms BEFORE T0
    // is approved through the same barrier.
    const service = t.app.get(PrismaService);
    const run = async (
      offset: string,
    ): Promise<{
      status: number;
      userId: string;
      waitedForExpiry: boolean;
    }> => {
      const { user, token } = await userWithToken(['senior']);
      let waitedForExpiry = false;
      const barrier = async (tx: RawTx): Promise<void> => {
        const rows = await tx.$queryRaw<{ t0: string }[]>`
          SELECT transaction_timestamp()::text AS t0`;
        const t0 = rows[0]?.t0 ?? '';
        await prisma.$executeRaw`
          UPDATE gateway.users SET failed_login_count = 5,
                 failed_login_window_start = ${t0}::timestamptz,
                 locked_until = ${t0}::timestamptz + ${offset}::interval
           WHERE id = ${user.id}::uuid`;
        for (let i = 0; i < 200; i += 1) {
          const state = await prisma.$queryRaw<{ expired: boolean }[]>`
            SELECT clock_timestamp() > locked_until AS expired
              FROM gateway.users WHERE id = ${user.id}::uuid`;
          if (state[0]?.expired === true) {
            waitedForExpiry = true;
            return;
          }
          await sleep(5);
        }
        throw new Error('lockout did not expire');
      };
      type Work = (tx: RawTx) => Promise<unknown>;
      const original = service.$transaction.bind(service) as unknown as (
        work: Work,
        options?: unknown,
      ) => Promise<unknown>;
      const spy = jest.spyOn(service, '$transaction').mockImplementationOnce(((
        work: Work,
        options?: unknown,
      ) =>
        original(
          (tx: RawTx) =>
            work({
              $executeRaw: async (strings, ...values) => {
                const result = await tx.$executeRaw(strings, ...values);
                await barrier(tx); // after set_config, before the facts
                return result;
              },
              $queryRaw: (strings, ...values) =>
                tx.$queryRaw(strings, ...values),
            }),
          options,
        )) as never);
      try {
        const response = await post(token, {
          serverId: seedId('web01'),
          reason: 'r',
        });
        return { status: response.status, userId: user.id, waitedForExpiry };
      } finally {
        spy.mockRestore();
      }
    };

    const before = await lastAuditId(prisma);
    const inside = await run('1 millisecond');
    expect(inside.waitedForExpiry).toBe(true);
    expect(inside.status).toBe(401);
    expect(await stored(inside.userId)).toEqual([]);
    expect(
      (await auditAfter(prisma, before)).filter(
        (a) =>
          a.actorId === inside.userId && a.action === ACCESS_DECIDED_ACTION,
      ),
    ).toEqual([]);

    const control = await run('-1 millisecond');
    expect(control.waitedForExpiry).toBe(true);
    expect(control.status).toBe(201);
    expect(await stored(control.userId)).toHaveLength(1);
  });

  it('locked, temporarily locked and MFA-disabled accounts are refused on every route', async () => {
    const { user, token } = await userWithToken(['senior']);
    const all = async (): Promise<number[]> => [
      (await servers(token)).status,
      (await post(token, { serverId: seedId('web01'), reason: 'r' })).status,
      (await lookup(token, randomUUID())).status,
    ];
    await prisma.user.update({
      where: { id: user.id },
      data: { status: 'LOCKED' },
    });
    expect(await all()).toEqual([401, 401, 401]);
    await prisma.user.update({
      where: { id: user.id },
      data: { status: 'ACTIVE' },
    });
    await prisma.$executeRaw`
      UPDATE gateway.users SET failed_login_count = 5, failed_login_window_start = now(),
             locked_until = now() + interval '15 minutes' WHERE id = ${user.id}::uuid`;
    expect(await all()).toEqual([401, 401, 401]);
    await prisma.$executeRaw`
      UPDATE gateway.users SET failed_login_count = 0, failed_login_window_start = NULL,
             locked_until = NULL WHERE id = ${user.id}::uuid`;
    await prisma.user.update({
      where: { id: user.id },
      data: { mfaEnabled: false },
    });
    expect(await all()).toEqual([401, 401, 401]);
    expect(await stored(user.id)).toEqual([]);
  });

  it('missing, invalid, expired and enrollment tokens are refused (real database)', async () => {
    const { user, token } = await userWithToken(['senior']);
    const tokens = new TokenService(
      new JwtService({}),
      { jwtSigningKey: KEYS.jwt } as unknown as AuthConfig,
      clock,
    );
    const body = { serverId: seedId('web01'), reason: 'r' };
    expect(
      (await t.http.post('/api/v1/access/requests').send(body)).status,
    ).toBe(401);
    expect((await post(`${token.slice(0, -2)}xx`, body)).status).toBe(401);
    expect(
      (
        await post(
          tokens.issueEnrollmentToken(user.id, 'A'.repeat(43)).token,
          body,
        )
      ).status,
    ).toBe(401);
    expect(
      (await post(tokens.issueAccessToken(randomUUID()).token, body)).status,
    ).toBe(401);
    clock.advance(30 * 60_000);
    try {
      expect((await post(token, body)).status).toBe(401);
      expect((await servers(token)).status).toBe(401);
    } finally {
      clock.advance(-30 * 60_000);
    }
    expect(await stored(user.id)).toEqual([]);
  });

  // --------------------------------------------------------------------
  // concurrency: one coherent snapshot per decision
  // --------------------------------------------------------------------

  it('concurrent decisions while roles are swapped atomically see one coherent state', async () => {
    const server = await newServer();
    const roleA = await newRole();
    const roleB = await newRole();
    await grant(roleA, server.id, 15);
    await grant(roleB, server.id, 45);
    const { user, token } = await userWithToken([]);
    await assign(user.id, roleA);

    let stop = false;
    let swaps = 0;
    const swapper = (async () => {
      let hasA = true;
      while (!stop) {
        const [from, to] = hasA ? [roleA, roleB] : [roleB, roleA];
        // One transaction: at every committed state the user holds
        // exactly one of the two granting roles.
        await prisma.$transaction([
          prisma.userRole.deleteMany({
            where: { userId: user.id, roleId: from },
          }),
          prisma.userRole.create({ data: { userId: user.id, roleId: to } }),
        ]);
        hasA = !hasA;
        swaps += 1;
      }
    })();

    // 10 waves of 3 decisions + 1 listing, concurrent within a wave: below
    // the write admission limit (4), so every decision is admitted and
    // races the swapper (the limit itself is tested separately).
    const responses: SuperResponse[] = [];
    for (let wave = 0; wave < 10; wave += 1) {
      responses.push(
        ...(await Promise.all([
          servers(token),
          ...[1, 2, 3].map((i) =>
            post(token, { serverId: server.id, reason: `race ${wave}.${i}` }),
          ),
        ])),
      );
    }
    stop = true;
    await swapper;
    expect(swaps).toBeGreaterThan(0);

    for (const response of responses) {
      if ('servers' in (response.body as object)) {
        const listed = (
          response.body as {
            servers: { id: string; maxSessionMinutes: number }[];
          }
        ).servers;
        const entry = listed.find((s) => s.id === server.id);
        expect([15, 45]).toContain(entry?.maxSessionMinutes);
      } else {
        expect(response.status).toBe(201);
        expect(response.body).toMatchObject({ decision: 'APPROVED' });
        expect([15, 45]).toContain(
          (response.body as { maxSessionMinutes: number }).maxSessionMinutes,
        );
      }
    }
    const rows = await stored(user.id);
    expect(rows).toHaveLength(30);
    for (const row of rows) {
      expect(row.decision).toBe('APPROVED');
      expect([15, 45]).toContain(row.max_session_minutes);
    }
  });

  // --------------------------------------------------------------------
  // input handling
  // --------------------------------------------------------------------

  it('malformed input and client-supplied authorization fields are refused; nothing recorded', async () => {
    const { user, token } = await userWithToken(['senior']);
    const id = seedId('web01');
    const bodies: unknown[] = [
      {},
      { serverId: 'web01', reason: 'r' },
      { serverId: id.toUpperCase(), reason: 'r' },
      { serverId: id, reason: '' },
      { serverId: id, reason: '    ' },
      { serverId: id, reason: 'x'.repeat(501) },
      { serverId: id, reason: 'a\u0000b' },
      { serverId: id, reason: 'r', userId: randomUUID() },
      { serverId: id, reason: 'r', roles: ['senior'] },
      { serverId: id, reason: 'r', decision: 'APPROVED' },
      { serverId: id, reason: 'r', decisionMethod: 'MANUAL_APPROVAL' },
      { serverId: id, reason: 'r', maxSessionMinutes: 60 },
      { serverId: id, reason: 'r', sourceIp: '10.10.10.20' },
      { serverId: id, reason: 'r', riskScore: 0, factorScores: {} },
    ];
    for (const body of bodies) {
      const response = await post(token, body);
      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        statusCode: 400,
        message: 'Invalid request',
        error: 'Bad Request',
      });
    }
    expect(await stored(user.id)).toEqual([]);
  });

  it('forwarding headers cannot choose the stored source address', async () => {
    const { user, token } = await userWithToken(['junior']);
    const response = await post(token, {
      serverId: seedId('web01'),
      reason: 'spoof',
    })
      .set('X-Forwarded-For', '203.0.113.7, 10.10.10.20')
      .set('X-Real-IP', '203.0.113.8')
      .set('Forwarded', 'for=203.0.113.9');
    expect(response.status).toBe(201);
    const [row] = await stored(user.id);
    expect(row?.source_ip).toBe('127.0.0.1');
  });

  it('an unknown target id → 404, nothing recorded, no audit event', async () => {
    const { user, token } = await userWithToken(['senior']);
    const before = await lastAuditId(prisma);
    const response = await post(token, { serverId: randomUUID(), reason: 'r' });
    expect(response.status).toBe(404);
    expect(response.body).toEqual({
      statusCode: 404,
      message: 'Not found',
      error: 'Not Found',
    });
    expect(await stored(user.id)).toEqual([]);
    expect(
      (await auditAfter(prisma, before)).filter((a) => a.actorId === user.id),
    ).toEqual([]);
  });

  // --------------------------------------------------------------------
  // persistence and audit
  // --------------------------------------------------------------------

  it('APPROVED and DENIED rows: server-generated fields, SQL NULL risk data, matching audit events', async () => {
    const { user, token } = await userWithToken(['junior']);
    const before = await lastAuditId(prisma);
    const approved = await post(token, {
      serverId: seedId('web01'),
      reason: '  fix nginx  ',
    });
    const denied = await post(token, {
      serverId: seedId('db01'),
      reason: 'look at db',
    });
    expect(approved.status).toBe(201);
    expect(denied.status).toBe(201);

    const rows = await stored(user.id);
    const byId = new Map(rows.map((r) => [r.id, r]));
    const a = byId.get((approved.body as { requestId: string }).requestId);
    const d = byId.get((denied.body as { requestId: string }).requestId);
    expect(a).toMatchObject({
      user_id: user.id,
      server_id: seedId('web01'),
      reason: 'fix nginx',
      source_ip: '127.0.0.1',
      decision: 'APPROVED',
      decision_reason: 'ssh_grant',
      decided_by: null,
      decision_method: 'RBAC',
      risk_score_is_null: true,
      factor_scores_is_sql_null: true,
      max_session_minutes: 15,
    });
    expect(d).toMatchObject({
      server_id: seedId('db01'),
      decision: 'DENIED',
      decision_reason: 'no_ssh_grant',
      decided_by: null,
      decision_method: 'RBAC',
      risk_score_is_null: true,
      factor_scores_is_sql_null: true,
      max_session_minutes: null,
    });
    for (const row of [a, d]) {
      expect(row?.decided_at).not.toBeNull();
      // Both are the transaction start: the decision's time cutoff.
      expect(row?.decided_at?.getTime()).toBe(row?.requested_at.getTime());
    }

    const audit = (await auditAfter(prisma, before)).filter(
      (e) => e.actorId === user.id,
    );
    expect(audit).toHaveLength(2);
    expect(audit[0]).toMatchObject({
      action: 'access.request.decided',
      target: `access_request:${a?.id}`,
      details: {
        requestId: a?.id,
        serverId: seedId('web01'),
        hostname: 'web01',
        decision: 'APPROVED',
        decisionMethod: 'RBAC',
        decisionReason: 'ssh_grant',
        maxSessionMinutes: 15,
        source: '127.0.0.1',
      },
    });
    expect(audit[1]).toMatchObject({
      target: `access_request:${d?.id}`,
      details: {
        decision: 'DENIED',
        decisionReason: 'no_ssh_grant',
        maxSessionMinutes: null,
      },
    });
    // The free-text reason is never copied into the audit chain.
    expect(JSON.stringify(audit.map((e) => e.details))).not.toContain(
      'fix nginx',
    );
    expect(await chainValid(prisma)).toBe(true);
  });

  it('an audit append failure rolls the decision back (503, no row, no audit)', async () => {
    const { user, token } = await userWithToken(['senior']);
    const before = await lastAuditId(prisma);
    logger.lines.length = 0;
    const reason = 'SENTINEL_ROLLBACK_REASON_3f9a';
    const blocker = await blockAuditChain(prisma);
    let response;
    try {
      const pending = post(token, { serverId: seedId('db01'), reason }).then(
        (r) => r,
      );
      await waitForLockWaiter(prisma);
      response = await pending; // lock_timeout (3 s) fires inside the transaction
    } finally {
      await blocker.commit();
    }
    expect(response.status).toBe(503);
    expect(response.body).toEqual({
      statusCode: 503,
      message: 'Service unavailable',
      error: 'Service Unavailable',
    });
    expect(await stored(user.id)).toEqual([]);
    expect(
      (await auditAfter(prisma, before)).filter((a) => a.actorId === user.id),
    ).toEqual([]);
    const logs = logger.lines.join('\n');
    expect(logs).toContain('ACCESS DECISION NOT RECORDED');
    expect(logs).toContain('ACCESS UNAVAILABLE');
    expect(logs).not.toContain(reason);
    expect(logs).not.toContain(token);
    expect(await chainValid(prisma)).toBe(true);

    // The same request succeeds once the chain is free again.
    expect(
      (await post(token, { serverId: seedId('db01'), reason })).body,
    ).toMatchObject({
      decision: 'APPROVED',
    });
  });

  it('account-lookup stage under audit-lock contention: POST permits bound lookups and transactions together; the excess is refused before any lookup; reads still answer', async () => {
    // Test-only coordination (no production hook): the application's
    // AccountStateRepository.findCurrentUser is wrapped by a jest spy that
    // counts the writer's lookups and can hold them at a gate before they
    // run. Two writer requests wait for the audit-chain lock inside their
    // decision transactions; two more are held in the account-lookup stage.
    const posts = t.app.get(AccessRequestAdmission);
    const writes = t.app.get(AccessWriteAdmission);
    const { user, token } = await userWithToken(['senior']);
    const reader = await userWithToken(['junior']);
    const accounts = t.app.get(AccountStateRepository);
    const original = accounts.findCurrentUser.bind(accounts);
    let writerLookups = 0;
    let gate: Promise<void> | undefined;
    let openGate: () => void = () => undefined;
    let heldLookups = 0;
    const spy = jest
      .spyOn(accounts, 'findCurrentUser')
      .mockImplementation(async (id: string) => {
        if (id === user.id) {
          writerLookups += 1;
          // Holds exactly two lookups; any later one runs normally, so a
          // regression shows up as an extra lookup, not as a hang.
          if (gate !== undefined && heldLookups < 2) {
            heldLookups += 1;
            await gate;
          }
        }
        return original(id);
      });
    const before = await lastAuditId(prisma);
    const blocker = await blockAuditChain(prisma);
    const admitted: Promise<SuperResponse>[] = [];
    const timing = { readMs: Number.POSITIVE_INFINITY };
    try {
      // Stage 2: two decisions waiting for the audit-chain lock.
      admitted.push(
        ...[1, 2].map((i) =>
          post(token, { serverId: seedId('web01'), reason: `tx ${i}` }).then(
            (r) => r,
          ),
        ),
      );
      await waitForAdvisoryWaiters(2);
      // Stage 1: two requests held in the account lookup.
      gate = new Promise<void>((resolve) => (openGate = resolve));
      admitted.push(
        ...[3, 4].map((i) =>
          post(token, { serverId: seedId('web01'), reason: `lk ${i}` }).then(
            (r) => r,
          ),
        ),
      );
      for (let i = 0; i < 300 && heldLookups < 2; i += 1) {
        await sleep(5);
      }
      expect(heldLookups).toBe(2);
      expect(posts.inFlight).toBe(4);
      expect(writes.inFlight).toBe(2);

      // 20 more valid requests: refused at once, none reaches a lookup.
      const refused = await Promise.all(
        Array.from({ length: 20 }, (_, i) =>
          post(token, { serverId: seedId('web01'), reason: `x ${i}` }),
        ),
      );
      for (const response of refused) {
        expect(response.status).toBe(503);
        expect(response.body).toEqual({
          statusCode: 503,
          message: 'Service unavailable',
          error: 'Service Unavailable',
        });
        expect(response.headers['retry-after']).toBe('1');
      }
      expect(writerLookups).toBe(4);
      // An invalid token is still 401, not 503.
      expect((await post('invalid.token.value', {})).status).toBe(401);

      // Unrelated protected reads answer while the lock is held.
      const started = Date.now();
      const [listing, me, missing] = await Promise.all([
        servers(reader.token),
        t.http.get('/api/v1/me').set('Authorization', `Bearer ${reader.token}`),
        lookup(reader.token, randomUUID()),
      ]);
      timing.readMs = Date.now() - started;
      expect([listing.status, me.status, missing.status]).toEqual([
        200, 200, 404,
      ]);

      // The held lookups complete and join the audit-lock queue.
      openGate();
      await waitForAdvisoryWaiters(4);
      expect(writes.inFlight).toBe(4);
    } finally {
      openGate();
      await blocker.commit();
      spy.mockRestore();
    }
    expect(timing.readMs).toBeLessThan(1_500);

    const results = await Promise.all(admitted);
    expect(results.map((r) => r.status)).toEqual([201, 201, 201, 201]);
    expect(posts.inFlight).toBe(0);
    expect(writes.inFlight).toBe(0);
    expect(await stored(user.id)).toHaveLength(4);
    expect(
      (await auditAfter(prisma, before)).filter(
        (a) => a.actorId === user.id && a.action === ACCESS_DECIDED_ACTION,
      ),
    ).toHaveLength(4);
    expect(await chainValid(prisma)).toBe(true);
  });

  it('audit-lock contention: write admission bounds pooled connections, refuses the excess at once, and protected reads still answer', async () => {
    // The shared Prisma pool has 10 connections; at most 4 decision
    // transactions (the admission limit) may wait for the audit-chain lock.
    const admission = t.app.get(AccessWriteAdmission);
    const { user, token } = await userWithToken(['senior']);
    const reader = await userWithToken(['junior']);
    const before = await lastAuditId(prisma);
    const settled: SuperResponse[] = [];
    const blocker = await blockAuditChain(prisma);
    const timing = { readMs: Number.POSITIVE_INFINITY };
    const posts = Array.from({ length: 12 }, (_, i) =>
      post(token, { serverId: seedId('db01'), reason: `burst ${i}` }).then(
        (response) => {
          settled.push(response);
          return response;
        },
      ),
    );
    try {
      await waitForAdvisoryWaiters(4);
      expect(admission.inFlight).toBe(4);

      // Unrelated protected reads (each also runs the token guard's
      // database check) complete while 4 writers hold pooled connections.
      const started = Date.now();
      const [listing, me, missing] = await Promise.all([
        servers(reader.token),
        t.http.get('/api/v1/me').set('Authorization', `Bearer ${reader.token}`),
        lookup(reader.token, randomUUID()),
      ]);
      timing.readMs = Date.now() - started;
      expect(listing.status).toBe(200);
      expect(me.status).toBe(200);
      expect(missing.status).toBe(404);

      // The 8 requests over the limit were answered without waiting for
      // the audit-chain lock (it is still held here).
      for (let i = 0; i < 100 && settled.length < 8; i += 1) {
        await sleep(10);
      }
      expect(settled).toHaveLength(8);
      for (const refused of settled) {
        expect(refused.status).toBe(503);
        expect(refused.body).toEqual({
          statusCode: 503,
          message: 'Service unavailable',
          error: 'Service Unavailable',
        });
        expect(refused.headers['retry-after']).toBe('1');
      }
      expect(admission.inFlight).toBe(4);
    } finally {
      await blocker.commit();
    }
    expect(timing.readMs).toBeLessThan(1_500);

    const all = await Promise.all(posts);
    expect(all.filter((r) => r.status === 201)).toHaveLength(4);
    expect(all.filter((r) => r.status === 503)).toHaveLength(8);
    expect(admission.inFlight).toBe(0);
    // Exactly the admitted decisions were recorded, each with its audit
    // event, in a valid chain.
    const rows = await stored(user.id);
    expect(rows).toHaveLength(4);
    const audits = (await auditAfter(prisma, before)).filter(
      (a) => a.actorId === user.id,
    );
    expect(audits).toHaveLength(4);
    expect(await chainValid(prisma)).toBe(true);
    expect(logger.lines.join('\n')).toContain('ACCESS OVERLOADED');

    // Capacity is back once the chain is free.
    expect(
      (await post(token, { serverId: seedId('db01'), reason: 'after' })).status,
    ).toBe(201);
  });

  // --------------------------------------------------------------------
  // ownership (IDOR)
  // --------------------------------------------------------------------

  it('a request is visible only to its owner; others (even senior) get the same 404 as a random id', async () => {
    const owner = await userWithToken(['junior']);
    const other = await userWithToken(['junior']);
    const senior = await userWithToken(['senior']);
    const created = await post(owner.token, {
      serverId: seedId('web01'),
      reason: 'mine',
    });
    const id = (created.body as { requestId: string }).requestId;

    const own = await lookup(owner.token, id);
    expect(own.status).toBe(200);
    const { certificate, ...view } = created.body as Record<string, unknown>;
    expect(certificate).toBeNull();
    expect(own.body).toEqual(view);
    expect(own.headers['cache-control']).toBe('no-store');

    const random = await lookup(other.token, randomUUID());
    for (const intruder of [other, senior]) {
      const response = await lookup(intruder.token, id);
      expect(response.status).toBe(404);
      expect(response.body).toEqual(random.body);
    }
    // A malformed id never reaches the database.
    expect((await lookup(owner.token, `${id}'--`)).status).toBe(400);
  });

  // --------------------------------------------------------------------
  // side effects
  // --------------------------------------------------------------------

  it('creates no certificates and no sessions', async () => {
    expect(await sideEffects()).toEqual(sideEffectsBefore);
  });
});
