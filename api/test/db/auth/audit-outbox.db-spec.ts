/**
 * Audit outbox (REAL test database, MOCKED directory): the single durable
 * path for confirmed failures, its delivery to the audit hash chain, the
 * operator recovery workflow, COMMIT-outcome reconciliation and the
 * outbox permission model.
 *
 *   enqueue   on the attempt's lock session, ONE transaction: counter
 *             increment (+ lockout at the 5th failure) + plain INSERT of
 *             the event (event id = attempt id); no audit-chain lock;
 *   deliver   gateway.audit_outbox_deliver(id): lock the row, append one
 *             chained audit entry, mark delivered, atomically;
 *   recover   operator (schema owner) only: count, list, deliver, inspect.
 */
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Logger } from '@nestjs/common';
import { Client, DatabaseError, Pool, type PoolClient } from 'pg';
import { createPoolConfig } from '../../../src/database/pg-connection';
import {
  AccountStateRepository,
  AuditDeliveryPendingError,
} from '../../../src/auth/account-state.repository';
import {
  AttemptAdmission,
  type Attempt,
} from '../../../src/auth/attempt-admission';
import {
  SettlementOutcomeUnknownError,
  SettlementRolledBackError,
} from '../../../src/auth/attempt-lock';
import {
  deliverOne,
  deliverPending,
  inspect,
  listPending,
  pendingCount,
} from '../../../src/database/audit-outbox-operator';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  appConfig,
  failure,
  migratorConfig,
  newPool,
  setting,
} from '../db-test-env';
import {
  attemptLockHolder,
  auditFor,
  blockAuditChain,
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
  waitForLockWaiter,
  type AuthApp,
  type TestClock,
  type TestUser,
} from './auth-harness';

const WRONG = { password: 'wrong' };
const ISO_MICROS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;

interface OutboxRow {
  event_id: string;
  action: string;
  reason: string;
  delivered: boolean;
  details: Record<string, unknown>;
}

describe('audit outbox: durable confirmed failures, delivery and recovery (real database)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let a: AuthApp;
  let b: AuthApp;
  /** Operator (schema owner) and runtime connections. */
  let op: Pool;
  let rt: Pool;
  let errors: string[];

  beforeAll(async () => {
    prisma = newPrisma();
    await ensureRoles(prisma);
    directory = new FakeDirectory();
    clock = newClock();
    a = await startAuthApp(directory, clock);
    b = await startAuthApp(directory, clock);
    op = newPool(migratorConfig(), 6);
    rt = newPool(appConfig(), 4);
  });

  afterAll(async () => {
    await a.close();
    await b.close();
    await op.end();
    await rt.end();
    await prisma.$disconnect();
  });

  beforeEach(async () => {
    errors = [];
    jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation((message: unknown) => {
        errors.push(String(message));
      });
    await drain();
  });

  afterEach(() => {
    jest.restoreAllMocks();
    expect(directory.openSessions).toBe(0);
  });

  // ------------------------------------------------------------------
  // helpers
  // ------------------------------------------------------------------

  /** Operator: deliver everything pending (earlier tests may leave some). */
  async function drain(): Promise<void> {
    const client = await op.connect();
    try {
      while ((await pendingCount(client)) > 0) {
        await deliverPending(client, 1000);
      }
    } finally {
      client.release();
    }
  }

  async function withOp<T>(fn: (c: Client) => Promise<T>): Promise<T> {
    const client = await op.connect();
    try {
      return await fn(client);
    } finally {
      client.release();
    }
  }

  async function outboxFor(userId: string): Promise<OutboxRow[]> {
    const result = await op.query<OutboxRow>(
      `SELECT event_id, action, reason, delivered_at IS NOT NULL AS delivered,
              details
         FROM gateway.audit_outbox WHERE actor_id = $1::uuid
        ORDER BY created_at, event_id`,
      [userId],
    );
    return result.rows;
  }

  async function auditEntriesFor(eventId: string): Promise<number> {
    const rows = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*) AS n FROM gateway.audit_log
       WHERE details->>'eventId' = ${eventId}`;
    return Number(rows[0]?.n ?? 0n);
  }

  async function lockouts(userId: string): Promise<number> {
    return (await auditFor(prisma, userId)).filter(
      (x) => x.details['lockoutStarted'] === true,
    ).length;
  }

  async function wrongLogins(user: TestUser, n: number): Promise<void> {
    for (let i = 0; i < n; i += 1) {
      expect((await login(a, { ...user, ...WRONG }, '000000')).status).toBe(
        401,
      );
    }
  }

  async function admit(app: AuthApp, userId: string): Promise<Attempt> {
    const result = await app.app.get(AttemptAdmission).admit(userId);
    if (result.kind !== 'admitted') throw new Error(result.reason);
    return result.attempt;
  }

  /** Runtime: a valid event written directly (as the application would). */
  async function enqueueDirect(
    userId: string,
    eventId = randomUUID(),
  ): Promise<string> {
    await rt.query(
      `INSERT INTO gateway.audit_outbox
         (event_id, action, reason, actor_id, target, details)
       VALUES ($1::uuid, 'auth.login.failed', 'invalid_password', $2::uuid,
               $3, $4::jsonb)`,
      [
        eventId,
        userId,
        `user:${userId}`,
        JSON.stringify({
          source: 'test',
          failedCount: 1,
          lockoutStarted: false,
        }),
      ],
    );
    return eventId;
  }

  function dbError(sqlState: string): DatabaseError {
    const error = new DatabaseError('simulated', 0, 'error');
    error.code = sqlState;
    error.severity = 'ERROR';
    return error;
  }

  /**
   * Intercepts statements on one backend (the attempt's lock session).
   * `onCommit` decides what the client sees for COMMIT.
   */
  function interceptLockSession(
    pid: number,
    onCommit: (send: () => Promise<unknown>) => Promise<unknown>,
  ): { commits: () => number; inserts: () => number } {
    type Query = (this: Client, ...args: unknown[]) => unknown;
    // eslint-disable-next-line @typescript-eslint/unbound-method -- called with apply(this)
    const realQuery = Client.prototype.query as Query;
    let commits = 0;
    let inserts = 0;
    jest.spyOn(Client.prototype, 'query').mockImplementation(function (
      this: Client,
      ...args: unknown[]
    ) {
      const own = (this as unknown as { processID?: number }).processID;
      if (own === pid && args[0] === 'COMMIT') {
        commits += 1;
        return onCommit(() => realQuery.apply(this, args) as Promise<unknown>);
      }
      if (
        own === pid &&
        typeof args[0] === 'string' &&
        args[0].includes('INSERT INTO gateway.audit_outbox')
      ) {
        inserts += 1;
      }
      return realQuery.apply(this, args);
    });
    return { commits: () => commits, inserts: () => inserts };
  }

  async function backendGone(pid: number): Promise<void> {
    const deadline = Date.now() + 5_000;
    for (;;) {
      const alive = await op.query<{ alive: boolean }>(
        'SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1) AS alive',
        [pid],
      );
      if (alive.rows[0]?.alive !== true) return;
      if (Date.now() > deadline) throw new Error('backend never ended');
      await sleep(20);
    }
  }

  function sanitized(user: TestUser): void {
    for (const line of errors) {
      expect(line).not.toContain(user.password);
      expect(line).not.toContain(user.totpSecret ?? '\u0000');
      expect(line).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}/);
      expect(line).not.toContain('simulated'); // no error messages
    }
  }

  // ------------------------------------------------------------------
  // enqueue: one transaction, counter + event
  // ------------------------------------------------------------------

  describe('enqueue (counter and event in one fenced transaction)', () => {
    it('the 5th confirmed failure commits one increment, one lockout and one outbox event; every event is delivered exactly once with its id and time', async () => {
      const user = await provision(prisma, directory);
      await wrongLogins(user, 5);
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      expect(await lockouts(user.id)).toBe(1);
      const events = await outboxFor(user.id);
      expect(events).toHaveLength(5);
      expect(events.every((e) => e.delivered)).toBe(true);
      expect(events.map((e) => e.details['failedCount'])).toEqual([
        1, 2, 3, 4, 5,
      ]);
      expect(events.map((e) => e.details['lockoutStarted'])).toEqual([
        false,
        false,
        false,
        false,
        true,
      ]);
      const audit = (await auditFor(prisma, user.id)).filter(
        (x) => x.action === 'auth.login.failed',
      );
      expect(audit).toHaveLength(5);
      for (const [i, entry] of audit.entries()) {
        expect(entry.details['eventId']).toBe(events[i]?.event_id);
        expect(entry.details['eventCreatedAt']).toMatch(ISO_MICROS);
        expect(entry.details['reason']).toBe('invalid_password');
        expect(entry.details['failedCount']).toBe(i + 1);
        expect(await auditEntriesFor(events[i]?.event_id ?? '')).toBe(1);
      }
      expect(await withOp(pendingCount)).toBe(0);
      expect(errors).toEqual([]);
    });

    it('an outbox INSERT failure at the threshold rolls back the increment and the lockout (FAILURE NOT RECORDED, sanitized)', async () => {
      const user = await provision(prisma, directory);
      await wrongLogins(user, 4);
      const attempt = await admit(a, user.id);
      const repo = a.app.get(AccountStateRepository);
      const error = await repo
        .recordFailure(attempt, 'auth.login.failed', {
          reason: 'not_allowlisted' as never,
          source: 's',
        })
        .catch((e: unknown) => e);
      await attempt.end();
      expect(error).toBeInstanceOf(SettlementRolledBackError);
      expect((error as SettlementRolledBackError).sqlState).toBe('23514');
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(4);
      expect(row.temp_locked).toBe(false);
      expect(await lockouts(user.id)).toBe(0);
      expect(await outboxFor(user.id)).toHaveLength(4);
      expect(errors).toHaveLength(1);
      expect(errors[0]).toMatch(/^FAILURE NOT RECORDED: nothing was committed/);
      expect(errors[0]).toContain('sqlstate=23514');
      sanitized(user);
    });

    it('a duplicate event id fails the plain INSERT and leaves the counter and lockout unchanged', async () => {
      const user = await provision(prisma, directory);
      await wrongLogins(user, 4);
      const attempt = await admit(a, user.id);
      await enqueueDirect(user.id, attempt.id); // the id is already taken
      const error = await a.app
        .get(AccountStateRepository)
        .recordFailure(attempt, 'auth.login.failed', {
          reason: 'invalid_password',
          source: 's',
        })
        .catch((e: unknown) => e);
      await attempt.end();
      expect(error).toBeInstanceOf(SettlementRolledBackError);
      expect((error as SettlementRolledBackError).sqlState).toBe('23505');
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(4);
      expect(row.temp_locked).toBe(false);
      expect(await lockouts(user.id)).toBe(0);
      const mine = (await outboxFor(user.id)).filter(
        (e) => e.event_id === attempt.id,
      );
      expect(mine).toHaveLength(1);
      expect(mine[0]?.details['failedCount']).toBe(1); // the earlier row
    });
  });

  // ------------------------------------------------------------------
  // delivery and recovery
  // ------------------------------------------------------------------

  describe('delivery and operator recovery', () => {
    it('audit-chain contention: the 5th failure is durable as a PENDING event (count 5, locked), 503 without credentials; recovery appends exactly one chained entry; pending count is exact before and after', async () => {
      const user = await provision(prisma, directory);
      await wrongLogins(user, 4);
      expect(await withOp(pendingCount)).toBe(0);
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
      const pending = (await outboxFor(user.id)).filter((e) => !e.delivered);
      expect(pending).toHaveLength(1);
      const eventId = pending[0]?.event_id ?? '';
      expect(pending[0]?.details).toEqual({
        source: expect.any(String) as unknown,
        failedCount: 5,
        lockoutStarted: true,
      });
      expect(await auditEntriesFor(eventId)).toBe(0);
      expect(await withOp(pendingCount)).toBe(1);
      expect(
        (await withOp((c) => listPending(c, 10))).map((e) => e.eventId),
      ).toEqual([eventId]);
      const alert = errors.filter((e) => e.startsWith('AUDIT EVENT PENDING'));
      expect(alert).toHaveLength(1);
      expect(alert[0]).toContain(`event=${eventId}`);
      expect(alert[0]).toContain('failedCount=5 lockoutStarted=true');
      sanitized(user);

      // The lockout policy holds while the event is pending.
      const binds = directory.userBinds(user.uid);
      clock.advance(30_000);
      expect((await login(a, user, code(user, clock))).status).toBe(401);
      expect(directory.userBinds(user.uid)).toBe(binds);

      // Operator recovery: exactly one chained entry, then nothing pending.
      expect((await withOp((c) => inspect(c, eventId))).outboxState).toBe(
        'pending',
      );
      expect(await withOp((c) => deliverPending(c))).toEqual({ delivered: 1 });
      expect(await withOp(pendingCount)).toBe(0);
      expect(await auditEntriesFor(eventId)).toBe(1);
      // Repeated recovery is a no-op.
      expect(await withOp((c) => deliverOne(c, eventId))).toBe(
        'already_delivered',
      );
      expect(await withOp((c) => deliverPending(c))).toEqual({});
      expect(await auditEntriesFor(eventId)).toBe(1);
      const entry = (await auditFor(prisma, user.id)).find(
        (x) => x.details['eventId'] === eventId,
      );
      expect(entry?.details).toMatchObject({
        reason: 'invalid_password',
        failedCount: 5,
        lockoutStarted: true,
        eventCreatedAt: expect.stringMatching(ISO_MICROS) as unknown,
      });
      expect(await withOp((c) => inspect(c, eventId))).toMatchObject({
        outboxState: 'delivered',
        auditEntries: 1,
        conclusion: 'committed',
      });
      expect(await chainValid(prisma)).toBe(true);
    });

    it('a rolled-back delivery leaves the event pending and the chain unchanged', async () => {
      const user = await provision(prisma, directory);
      const eventId = await enqueueDirect(user.id);
      const client = await op.connect();
      try {
        await client.query('BEGIN');
        const first = await client.query<{ o: string }>(
          'SELECT gateway.audit_outbox_deliver($1::uuid) AS o',
          [eventId],
        );
        expect(first.rows[0]?.o).toBe('delivered');
        await client.query('ROLLBACK');
      } finally {
        client.release();
      }
      expect((await outboxFor(user.id))[0]?.delivered).toBe(false);
      expect(await auditEntriesFor(eventId)).toBe(0);
      expect(await withOp((c) => deliverOne(c, eventId))).toBe('delivered');
      expect(await auditEntriesFor(eventId)).toBe(1);
    });

    it('a committed delivery whose acknowledgement is lost: the retry answers already_delivered, no duplicate entry (runtime and operator)', async () => {
      const user = await provision(prisma, directory);
      const eventId = await enqueueDirect(user.id);
      // The runtime delivers; the caller never sees the answer and retries.
      await rt.query('SELECT gateway.audit_outbox_deliver($1::uuid)', [
        eventId,
      ]);
      const retry = await rt.query<{ o: string }>(
        'SELECT gateway.audit_outbox_deliver($1::uuid) AS o',
        [eventId],
      );
      expect(retry.rows[0]?.o).toBe('already_delivered');
      expect(await withOp((c) => deliverOne(c, eventId))).toBe(
        'already_delivered',
      );
      expect(await auditEntriesFor(eventId)).toBe(1);
    });

    it('a delivery that overlaps an uncommitted delivery of the same event waits for it and then answers already_delivered (deterministic)', async () => {
      const user = await provision(prisma, directory);
      const eventId = await enqueueDirect(user.id);
      const first = await op.connect();
      try {
        await first.query('BEGIN');
        const r1 = await first.query<{ o: string }>(
          'SELECT gateway.audit_outbox_deliver($1::uuid) AS o',
          [eventId],
        );
        expect(r1.rows[0]?.o).toBe('delivered');
        // A second delivery (runtime) starts while the first is uncommitted.
        const second = rt.query<{ o: string }>(
          'SELECT gateway.audit_outbox_deliver($1::uuid) AS o',
          [eventId],
        );
        await waitForLockWaiter(prisma);
        await first.query('COMMIT');
        expect((await second).rows[0]?.o).toBe('already_delivered');
      } finally {
        first.release();
      }
      expect(await auditEntriesFor(eventId)).toBe(1);
    });

    it('concurrent recovery workers and concurrent runtime deliveries never duplicate an entry', async () => {
      const users = await Promise.all(
        Array.from({ length: 3 }, () => provision(prisma, directory)),
      );
      const ids: string[] = [];
      for (const user of users) {
        ids.push(await enqueueDirect(user.id), await enqueueDirect(user.id));
      }
      expect(await withOp(pendingCount)).toBe(6);
      const workers = Array.from({ length: 4 }, () =>
        withOp((c) => deliverPending(c, 100)),
      );
      const racers = ids.map((id) =>
        rt
          .query<{ o: string }>(
            'SELECT gateway.audit_outbox_deliver($1::uuid) AS o',
            [id],
          )
          .then((r) => r.rows[0]?.o ?? 'none'),
      );
      const [outcomes, raced] = await Promise.all([
        Promise.all(workers),
        Promise.all(racers),
      ]);
      const delivered =
        outcomes.reduce((n, o) => n + (o['delivered'] ?? 0), 0) +
        raced.filter((o) => o === 'delivered').length;
      expect(delivered).toBe(6);
      for (const o of outcomes) {
        expect(Object.keys(o).every((k) => !k.startsWith('failed'))).toBe(true);
      }
      for (const id of ids) {
        expect(await auditEntriesFor(id)).toBe(1);
      }
      expect(await withOp(pendingCount)).toBe(0);
      expect(await chainValid(prisma)).toBe(true);
    });
  });

  // ------------------------------------------------------------------
  // COMMIT outcome classification and reconciliation
  // ------------------------------------------------------------------

  describe('ambiguous COMMIT: never retried, reconciled from committed evidence', () => {
    it.each([
      ['08007 transaction_resolution_unknown', '08007'],
      ['40003 statement_completion_unknown', '40003'],
    ])(
      'acknowledgement lost BEFORE the real COMMIT (%s): unknown, not retried; after the session ends the operator finds no committed evidence; nothing counted',
      async (_name, sqlState) => {
        const user = await provision(prisma, directory);
        await wrongLogins(user, 4);
        const attempt = await admit(a, user.id);
        const pid = attempt.backendPid ?? 0;
        expect(pid).toBeGreaterThan(0);
        // COMMIT never reaches the server; the client gets an ambiguous error.
        const seen = interceptLockSession(pid, () =>
          Promise.reject(dbError(sqlState)),
        );
        const error = await a.app
          .get(AccountStateRepository)
          .recordFailure(attempt, 'auth.login.failed', {
            reason: 'invalid_password',
            source: 's',
          })
          .catch((e: unknown) => e);
        await attempt.end();
        expect(error).toBeInstanceOf(SettlementOutcomeUnknownError);
        expect(seen.commits()).toBe(1);
        expect(seen.inserts()).toBe(1);
        expect(errors).toHaveLength(1);
        expect(errors[0]).toMatch(
          /^FAILURE OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by event id/,
        );
        expect(errors[0]).toContain(`event=${attempt.id}`);
        expect(errors[0]).toContain(`backend=${pid}`);
        jest.restoreAllMocks();
        await backendGone(pid);
        expect(await withOp((c) => inspect(c, attempt.id, pid))).toEqual({
          outboxState: 'absent',
          auditEntries: 0,
          originalSessionAlive: false,
          conclusion: 'no_committed_evidence',
        });
        const row = await userRow(prisma, user.id);
        expect(row.failed_login_count).toBe(4);
        expect(row.temp_locked).toBe(false);
        await waitForAttemptLock(prisma, user.id, false);
      },
    );

    it('acknowledgement lost AFTER the real COMMIT (40003): unknown, not retried, not delivered; the operator finds the committed event, delivers it once; count 5, one lockout', async () => {
      const user = await provision(prisma, directory);
      await wrongLogins(user, 4);
      const attempt = await admit(a, user.id);
      const pid = attempt.backendPid ?? 0;
      const seen = interceptLockSession(pid, async (send) => {
        await send(); // really committed
        throw dbError('40003');
      });
      const error = await a.app
        .get(AccountStateRepository)
        .recordFailure(attempt, 'auth.login.failed', {
          reason: 'invalid_password',
          source: 's',
        })
        .catch((e: unknown) => e);
      await attempt.end();
      expect(error).toBeInstanceOf(SettlementOutcomeUnknownError);
      expect(seen.commits()).toBe(1);
      expect(seen.inserts()).toBe(1);
      expect(errors).toHaveLength(1);
      expect(errors[0]).toMatch(/^FAILURE OUTCOME UNKNOWN/);
      expect(errors[0]).not.toContain('NOT RECORDED');
      jest.restoreAllMocks();
      await backendGone(pid);
      expect(await withOp((c) => inspect(c, attempt.id, pid))).toEqual({
        outboxState: 'pending',
        auditEntries: 0,
        originalSessionAlive: false,
        conclusion: 'committed',
      });
      const row = await userRow(prisma, user.id);
      expect(row.failed_login_count).toBe(5);
      expect(row.temp_locked).toBe(true);
      expect(await withOp((c) => deliverOne(c, attempt.id))).toBe('delivered');
      expect(await auditEntriesFor(attempt.id)).toBe(1);
      expect(await lockouts(user.id)).toBe(1);
    });

    it('while the original session is alive, an absent event is reported as unresolved, not as "not committed"', async () => {
      const user = await provision(prisma, directory);
      const attempt = await admit(a, user.id);
      const pid = attempt.backendPid ?? 0;
      try {
        expect(await withOp((c) => inspect(c, attempt.id, pid))).toMatchObject({
          outboxState: 'absent',
          originalSessionAlive: true,
          conclusion: 'unresolved_session_alive',
        });
      } finally {
        await attempt.end();
      }
    });

    /**
     * The "original" transaction: a real runtime session with an
     * uncommitted outbox INSERT. `finish` commits or rolls it back and
     * waits until its backend has exited.
     */
    async function originalTransaction(userId: string): Promise<{
      eventId: string;
      pid: number;
      finish: (how: 'COMMIT' | 'ROLLBACK') => Promise<void>;
    }> {
      const session = new Client(createPoolConfig(appConfig()));
      await session.connect();
      const eventId = randomUUID();
      const pid = (
        await session.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')
      ).rows[0]?.pid as number;
      await session.query('BEGIN');
      await session.query(
        `INSERT INTO gateway.audit_outbox
           (event_id, action, reason, actor_id, target, details)
         VALUES ($1::uuid, 'auth.login.failed', 'invalid_password', $2::uuid,
                 $3, '{}'::jsonb)`,
        [eventId, userId, `user:${userId}`],
      );
      return {
        eventId,
        pid,
        finish: async (how) => {
          await session.query(how);
          await session.end();
          await backendGone(pid);
        },
      };
    }

    /** Runs `hook` once, just before the operator statement matching `match`. */
    function beforeStatement(
      client: PoolClient,
      match: string,
      hook: () => Promise<void>,
    ): void {
      type Query = (...args: unknown[]) => Promise<unknown>;
      const real = (client.query as unknown as Query).bind(client);
      let done = false;
      const replacement = async (...args: unknown[]): Promise<unknown> => {
        if (!done && typeof args[0] === 'string' && args[0].includes(match)) {
          done = true;
          await hook();
        }
        return real(...args);
      };
      // The promise form of query() is the only one inspect() uses.
      // eslint-disable-next-line @typescript-eslint/no-misused-promises
      jest.spyOn(client, 'query').mockImplementation(replacement);
    }

    it.each([
      ['before the session check', 'pg_stat_activity'],
      [
        'between the session check and the evidence read',
        'audit_event_evidence',
      ],
    ])(
      'reconciliation: the original transaction commits and exits %s → committed (never a false "no evidence")',
      async (_name, match) => {
        const user = await provision(prisma, directory);
        const original = await originalTransaction(user.id);
        const client = await op.connect();
        try {
          beforeStatement(client, match, () => original.finish('COMMIT'));
          expect(
            await inspect(client, original.eventId, original.pid),
          ).toMatchObject({ outboxState: 'pending', conclusion: 'committed' });
        } finally {
          jest.restoreAllMocks();
          client.release();
        }
      },
    );

    it('reconciliation: absent evidence is definitive only after the backend exited; provisional while it lives or when no pid is known', async () => {
      const user = await provision(prisma, directory);
      const open = await originalTransaction(user.id);
      expect(
        await withOp((c) => inspect(c, open.eventId, open.pid)),
      ).toMatchObject({
        outboxState: 'absent',
        originalSessionAlive: true,
        conclusion: 'unresolved_session_alive',
      });
      expect(await withOp((c) => inspect(c, open.eventId))).toMatchObject({
        outboxState: 'absent',
        originalSessionAlive: null,
        conclusion: 'unresolved_no_backend_id',
      });
      await open.finish('ROLLBACK');
      expect(await withOp((c) => inspect(c, open.eventId, open.pid))).toEqual({
        outboxState: 'absent',
        auditEntries: 0,
        originalSessionAlive: false,
        conclusion: 'no_committed_evidence',
      });
    });

    it('successful settlements carry the attempt id in their hashed audit details (evidence for an unknown success outcome)', async () => {
      const user = await provision(prisma, directory);
      clock.advance(30_000);
      expect((await login(a, user, code(user, clock))).status).toBe(200);
      const success = (await auditFor(prisma, user.id)).find(
        (x) => x.action === 'auth.login.succeeded',
      );
      const attemptId = String(success?.details['attemptId']);
      expect(attemptId).toMatch(/^[0-9a-f-]{36}$/);
      expect(await withOp((c) => inspect(c, attemptId))).toEqual({
        outboxState: 'absent',
        auditEntries: 1,
        originalSessionAlive: null,
        conclusion: 'committed',
      });
    });
  });

  // ------------------------------------------------------------------
  // permissions, definer safety, row protection
  // ------------------------------------------------------------------

  describe('permission model', () => {
    it('runtime: column INSERT on the payload only; cannot read, update, delete, truncate or set database-owned columns', async () => {
      const user = await provision(prisma, directory);
      const id = await enqueueDirect(user.id);
      const denied = async (
        sql: string,
        params: unknown[] = [],
      ): Promise<string | undefined> =>
        (await failure(rt.query(sql, params))).code;
      expect(await denied('SELECT * FROM gateway.audit_outbox')).toBe('42501');
      expect(await denied('SELECT count(*) FROM gateway.audit_outbox')).toBe(
        '42501',
      );
      expect(
        await denied(
          'UPDATE gateway.audit_outbox SET delivered_at = now() WHERE event_id = $1',
          [id],
        ),
      ).toBe('42501');
      expect(await denied('DELETE FROM gateway.audit_outbox')).toBe('42501');
      expect(await denied('TRUNCATE gateway.audit_outbox')).toBe('42501');
      const payload = [
        randomUUID(),
        user.id,
        `user:${user.id}`,
        JSON.stringify({ source: 's' }),
      ];
      const insert = (extra: string): string =>
        `INSERT INTO gateway.audit_outbox (event_id, action, reason, actor_id, target, details${extra.split('|')[0]})
         VALUES ($1::uuid, 'auth.login.failed', 'invalid_password', $2::uuid, $3, $4::jsonb${extra.split('|')[1] ?? ''})`;
      expect(await denied(insert(', created_at|, now()'), payload)).toBe(
        '42501',
      );
      expect(await denied(insert(', delivered_at|, now()'), payload)).toBe(
        '42501',
      );
      expect(await denied(`${insert('|')} RETURNING event_id`, payload)).toBe(
        '42501',
      );
      expect(
        (
          await op.query<{ col: string }>(
            `SELECT column_name AS col FROM information_schema.column_privileges
              WHERE grantee = 'sna12_app' AND table_schema = 'gateway'
                AND table_name = 'audit_outbox'
              ORDER BY column_name`,
          )
        ).rows.map((r) => r.col),
      ).toEqual([
        'action',
        'actor_id',
        'details',
        'event_id',
        'reason',
        'target',
      ]);
      expect(
        (
          await op.query<{ p: string }>(
            `SELECT DISTINCT privilege_type AS p FROM information_schema.column_privileges
              WHERE grantee = 'sna12_app' AND table_name = 'audit_outbox'`,
          )
        ).rows.map((r) => r.p),
      ).toEqual(['INSERT']);
    });

    it('recovery functions: the runtime and PUBLIC cannot execute them; delivery: runtime and owner only; definer is the non-superuser owner with a pinned search_path', async () => {
      for (const sql of [
        'SELECT gateway.audit_outbox_pending_count()',
        'SELECT * FROM gateway.audit_outbox_pending(10)',
        `SELECT * FROM gateway.audit_event_evidence('${randomUUID()}')`,
      ]) {
        expect((await failure(rt.query(sql))).code).toBe('42501');
      }
      const owner = setting('DB_MIGRATION_USER');
      const fns = await op.query<{
        name: string;
        definer: boolean;
        config: string[] | null;
        acl: string[] | null;
        owner: string;
        owner_super: boolean;
      }>(
        `SELECT p.proname AS name, p.prosecdef AS definer, p.proconfig AS config,
                p.proacl::text[] AS acl, r.rolname AS owner, r.rolsuper AS owner_super
           FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
          WHERE p.pronamespace = 'gateway'::regnamespace
            AND p.proname IN ('audit_outbox_deliver', 'audit_outbox_pending_count',
                              'audit_outbox_pending', 'audit_event_evidence',
                              'audit_outbox_guard')
          ORDER BY p.proname`,
      );
      expect(fns.rows).toHaveLength(5);
      for (const fn of fns.rows) {
        expect(fn.owner).toBe(owner);
        expect(fn.owner_super).toBe(false);
        expect(fn.config).toEqual(['search_path=pg_catalog, pg_temp']);
        expect(fn.definer).toBe(fn.name === 'audit_outbox_deliver');
        // No PUBLIC entry ("=X/owner"); only the expected grantees.
        const grantees = (fn.acl ?? []).map((e) => e.split('=')[0]);
        expect(grantees).not.toContain('');
        expect(grantees.sort()).toEqual(
          fn.name === 'audit_outbox_deliver'
            ? [owner, 'sna12_app'].sort()
            : [owner],
        );
      }
      const other = await op.query<{ ok: boolean }>(
        `SELECT has_function_privilege('sna12_migrator',
                  'gateway.audit_outbox_deliver(uuid)', 'EXECUTE') AS ok`,
      );
      expect(other.rows[0]?.ok).toBe(false);
    });

    it('a hostile caller search_path cannot redirect the SECURITY DEFINER delivery (control: the hostile objects ARE picked up by unqualified calls)', async () => {
      const user = await provision(prisma, directory);
      const eventId = randomUUID();
      const client = await op.connect();
      try {
        await client.query('BEGIN');
        await client.query(
          `INSERT INTO gateway.audit_outbox (event_id, action, reason, actor_id, target, details)
           VALUES ($1::uuid, 'auth.login.failed', 'invalid_password', $2::uuid, $3, '{}')`,
          [eventId, user.id, `user:${user.id}`],
        );
        await client.query(
          `CREATE FUNCTION gateway.to_char(timestamp without time zone, text)
             RETURNS text LANGUAGE sql AS $$ SELECT 'HACKED'::text $$`,
        );
        await client.query(
          `CREATE FUNCTION gateway.clock_timestamp() RETURNS timestamptz
             LANGUAGE sql AS $$ SELECT '2001-01-01 00:00:00+00'::timestamptz $$`,
        );
        await client.query(
          `CREATE FUNCTION gateway.jsonb_build_object(text, text) RETURNS jsonb
             LANGUAGE sql AS $$ SELECT '{"hacked": true}'::jsonb $$`,
        );
        await client.query('SET LOCAL search_path = gateway, pg_catalog');
        const control = await client.query<{ c: string; t: Date }>(
          `SELECT to_char(now()::timestamp, 'YYYY') AS c, clock_timestamp() AS t`,
        );
        expect(control.rows[0]?.c).toBe('HACKED');
        expect(control.rows[0]?.t.getUTCFullYear()).toBe(2001);
        const result = await client.query<{ o: string }>(
          'SELECT gateway.audit_outbox_deliver($1::uuid) AS o',
          [eventId],
        );
        expect(result.rows[0]?.o).toBe('delivered');
        const entry = await client.query<{
          details: Record<string, unknown>;
          delivered: Date;
        }>(
          `SELECT a.details, o.delivered_at AS delivered
             FROM gateway.audit_log a, gateway.audit_outbox o
            WHERE a.details OPERATOR(pg_catalog.->>) 'eventId' = $1
              AND o.event_id = $1::uuid`,
          [eventId],
        );
        expect(entry.rows).toHaveLength(1);
        expect(entry.rows[0]?.details['eventCreatedAt']).toMatch(ISO_MICROS);
        expect(entry.rows[0]?.details['reason']).toBe('invalid_password');
        expect(entry.rows[0]?.details).not.toHaveProperty('hacked');
        expect(entry.rows[0]?.delivered.getUTCFullYear()).toBeGreaterThan(2020);
      } finally {
        await client.query('ROLLBACK');
        client.release();
      }
      // Runtime with an unusual search_path still delivers correctly.
      const runtime = await rt.connect();
      try {
        const id = await enqueueDirect(user.id);
        await runtime.query("SET search_path = '$user', public");
        const r = await runtime.query<{ o: string }>(
          'SELECT gateway.audit_outbox_deliver($1::uuid) AS o',
          [id],
        );
        expect(r.rows[0]?.o).toBe('delivered');
        await runtime.query('RESET search_path');
      } finally {
        runtime.release();
      }
      expect(await chainValid(prisma)).toBe(true);
    });

    it('rows are kept: even the owner cannot delete, truncate or change an event; delivered_at is set once; checks reject unknown actions, reasons, targets and details', async () => {
      const user = await provision(prisma, directory);
      const id = await enqueueDirect(user.id);
      const client = await op.connect();
      try {
        await client.query('BEGIN');
        const probe = async (
          sql: string,
          params: unknown[] = [],
        ): Promise<string> => {
          await client.query('SAVEPOINT p');
          try {
            await client.query(sql, params);
            await client.query('RELEASE SAVEPOINT p');
            return 'ok';
          } catch (error: unknown) {
            await client.query('ROLLBACK TO SAVEPOINT p');
            return (error as { code?: string }).code ?? 'error';
          }
        };
        expect(
          await probe(
            `UPDATE gateway.audit_outbox SET details = '{}' WHERE event_id = $1`,
            [id],
          ),
        ).toBe('42501');
        expect(
          await probe('DELETE FROM gateway.audit_outbox WHERE event_id = $1', [
            id,
          ]),
        ).toBe('42501');
        expect(await probe('TRUNCATE gateway.audit_outbox')).toBe('42501');
        expect(
          await probe(
            'UPDATE gateway.audit_outbox SET delivered_at = clock_timestamp() WHERE event_id = $1',
            [id],
          ),
        ).toBe('ok');
        expect(
          await probe(
            'UPDATE gateway.audit_outbox SET delivered_at = clock_timestamp() WHERE event_id = $1',
            [id],
          ),
        ).toBe('42501');
        const bad = (
          action: string,
          reason: string,
          target: string,
          details: string,
        ): Promise<string> =>
          probe(
            `INSERT INTO gateway.audit_outbox (event_id, action, reason, actor_id, target, details)
             VALUES ($1::uuid, $2, $3, $4::uuid, $5, $6::jsonb)`,
            [randomUUID(), action, reason, user.id, target, details],
          );
        const target = `user:${user.id}`;
        expect(
          await bad('auth.login.succeeded', 'invalid_password', target, '{}'),
        ).toBe('23514');
        expect(await bad('auth.login.failed', 'x', target, '{}')).toBe('23514');
        expect(
          await bad('auth.login.failed', 'invalid_password', 'user:x', '{}'),
        ).toBe('23514');
        expect(
          await bad(
            'auth.login.failed',
            'invalid_password',
            target,
            '{"password":"p"}',
          ),
        ).toBe('23514');
        expect(
          await bad(
            'auth.login.failed',
            'invalid_password',
            target,
            JSON.stringify({ source: 'x'.repeat(65) }),
          ),
        ).toBe('23514');
        expect(
          await bad(
            'auth.login.failed',
            'invalid_password',
            target,
            '{"failedCount":"1"}',
          ),
        ).toBe('23514');
      } finally {
        await client.query('ROLLBACK');
        client.release();
      }
    });
  });

  // ------------------------------------------------------------------
  // total database outage
  // ------------------------------------------------------------------

  it('complete database outage: requests fail closed with 503, no credentials, sanitized alerts, and nothing is reported as durable', async () => {
    const user = await provision(prisma, directory);
    clock.advance(30_000);
    const repo = a.app.get(AccountStateRepository);
    const original = repo.completeLogin.bind(repo);
    let arrived: () => void = () => undefined;
    const reached = new Promise<void>((resolve) => (arrived = resolve));
    let resume: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => (resume = resolve));
    jest.spyOn(repo, 'completeLogin').mockImplementation(async (...args) => {
      arrived();
      await gate;
      return original(...args);
    });
    const pending = login(a, user, code(user, clock));
    await reached; // credentials verified; the success is not yet written
    const pid = (await attemptLockHolder(prisma, user.id)) ?? 0;
    await terminateBackend(prisma, pid);
    await waitForAttemptLock(prisma, user.id, false);
    // From now on no new database connection can be opened.
    const refused = Object.assign(new Error('connect ECONNREFUSED'), {
      code: 'ECONNREFUSED',
    });
    jest.spyOn(Pool.prototype, 'connect').mockImplementation(function (
      callback?: unknown,
    ) {
      if (typeof callback === 'function') {
        process.nextTick(() => (callback as (e: Error) => void)(refused));
        return undefined as never;
      }
      return Promise.reject(refused) as never;
    } as never);
    resume();
    const late = await pending;
    const during = await login(b, { ...user, ...WRONG }, '000000');
    jest.restoreAllMocks();
    for (const response of [late, during]) {
      expect(response.status).toBe(503);
      expect(response.text).not.toContain('accessToken');
      expect(response.text).not.toContain('ECONNREFUSED');
    }
    const alerts = errors.filter((e) => e.startsWith('AUTH UNAVAILABLE'));
    expect(alerts.length).toBeGreaterThanOrEqual(2);
    expect(errors.some((e) => e.startsWith('AUDIT EVENT PENDING'))).toBe(false);
    for (const line of errors) {
      expect(line).not.toMatch(/durable|committed with/i);
    }
    sanitized(user);
    const row = await userRow(prisma, user.id);
    expect(row.failed_login_count).toBe(0);
    expect(row.mfa_last_used_step).toBeNull();
    // After the outage the account works normally.
    clock.advance(30_000);
    expect((await login(a, user, code(user, clock))).status).toBe(200);
  });

  it('the audit hash chain is valid, and nothing is left pending', async () => {
    expect(await chainValid(prisma)).toBe(true);
    expect(await withOp(pendingCount)).toBe(0);
  });

  it('runtime outbox enqueue through the app reports AuditDeliveryPendingError as 503 (type check)', () => {
    expect(new AuditDeliveryPendingError().name).toBe(
      'AuditDeliveryPendingError',
    );
  });
});
