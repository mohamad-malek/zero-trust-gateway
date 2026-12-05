import { Logger } from '@nestjs/common';
import { FakeAttemptLock } from '../../test/support/fake-attempt-lock';
import type { PrismaService } from '../database/prisma.service';
import {
  AccountStateRepository,
  AuditDeliveryPendingError,
} from './account-state.repository';
import { Attempt } from './attempt-admission';
import {
  AttemptLockLostError,
  SettlementOutcomeUnknownError,
  SettlementRolledBackError,
  type SqlExec,
  type SqlQuery,
} from './attempt-lock';

const SECRET_SENTINELS = ['SENTINEL_PASSWORD', '123456', 'eyJ', 'JBSWY3DP'];

/**
 * recordFailure (unit): the lock's transaction and the delivery call are
 * scripted. The real database behaviour is in lock-ownership.db-spec.ts
 * and audit-outbox.db-spec.ts.
 */
describe('AccountStateRepository.recordFailure outcomes (unit)', () => {
  let settlement: Error | 'ok';
  let delivery: Error | string;
  let statements: SqlQuery[];
  let deliveries: number;
  let transactions: number;
  let logged: string[];
  let lock: FakeAttemptLock;
  let attempt: Attempt;

  const exec: SqlExec = <T>(query: SqlQuery) => {
    statements.push(query);
    return Promise.resolve([{ failed_count: 5, locked_now: true }] as T[]);
  };
  const prisma = {
    $transaction: (
      work: (tx: { $executeRaw: unknown; $queryRaw: unknown }) => unknown,
    ): unknown =>
      work({
        $executeRaw: () => Promise.resolve(0),
        $queryRaw: () => {
          deliveries += 1;
          return delivery instanceof Error
            ? Promise.reject(delivery)
            : Promise.resolve([{ outcome: delivery }]);
        },
      }),
  } as unknown as PrismaService;
  const repo = new AccountStateRepository(prisma);

  beforeEach(() => {
    settlement = 'ok';
    delivery = 'delivered';
    statements = [];
    deliveries = 0;
    transactions = 0;
    logged = [];
    lock = new FakeAttemptLock(() => undefined, exec);
    jest
      .spyOn(lock, 'transaction')
      .mockImplementation(async <T>(work: (e: SqlExec) => Promise<T>) => {
        transactions += 1;
        const result = await work(exec);
        if (settlement instanceof Error) throw settlement;
        return result;
      });
    attempt = new Attempt('user-1', { count: 4, windowStart: 'w' }, lock);
    jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation((message: unknown) => {
        logged.push(String(message));
      });
  });

  afterEach(() => jest.restoreAllMocks());

  const record = (): Promise<unknown> =>
    repo.recordFailure(attempt, 'auth.login.failed', {
      reason: 'invalid_password',
      source: 's',
    });

  it('one fenced transaction: counter increment, then a plain outbox INSERT keyed by the attempt id; then one delivery', async () => {
    await expect(record()).resolves.toEqual({
      failedCount: 5,
      lockedNow: true,
    });
    expect(transactions).toBe(1);
    const insert = statements.find((q) => q.text.includes('audit_outbox'));
    expect(insert?.text).toMatch(/INSERT INTO gateway\.audit_outbox/);
    expect(insert?.text).not.toMatch(/ON CONFLICT|RETURNING/);
    expect(insert?.values).toContain(attempt.id);
    expect(statements.some((q) => q.text.includes('audit_log'))).toBe(false);
    expect(deliveries).toBe(1);
    expect(logged).toEqual([]);
  });

  it('already delivered (a lost delivery acknowledgement, retried by the operator): success', async () => {
    delivery = 'already_delivered';
    await expect(record()).resolves.toBeDefined();
  });

  it.each([
    ['delivery timed out', new Error('lock timeout') as Error | string],
    ['event not found', 'not_found'],
  ])(
    'committed but %s: event stays pending, AUDIT EVENT PENDING, 503 error',
    async (_name, answer) => {
      delivery = answer;
      await expect(record()).rejects.toBeInstanceOf(AuditDeliveryPendingError);
      expect(deliveries).toBe(1);
      expect(logged).toHaveLength(1);
      expect(logged[0]).toMatch(/^AUDIT EVENT PENDING: failure committed/);
      expect(logged[0]).toContain(`event=${attempt.id}`);
      expect(logged[0]).toContain('failedCount=5 lockoutStarted=true');
    },
  );

  it.each([
    ['definitely rolled back', new SettlementRolledBackError('23505')],
    ['lock lost before COMMIT', new AttemptLockLostError()],
  ])(
    '%s: nothing committed, no retry, no delivery, FAILURE NOT RECORDED',
    async (_name, error) => {
      settlement = error;
      await expect(record()).rejects.toBe(error);
      expect(transactions).toBe(1);
      expect(deliveries).toBe(0);
      expect(logged).toHaveLength(1);
      expect(logged[0]).toMatch(/^FAILURE NOT RECORDED: nothing was committed/);
    },
  );

  it('outcome unknown: NOT retried, no delivery, reported as unknown (not as "not recorded")', async () => {
    const unknown = new SettlementOutcomeUnknownError();
    settlement = unknown;
    await expect(record()).rejects.toBe(unknown);
    expect(transactions).toBe(1);
    expect(deliveries).toBe(0);
    expect(logged).toHaveLength(1);
    expect(logged[0]).toMatch(
      /^FAILURE OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by event id/,
    );
    expect(logged[0]).not.toContain('NOT RECORDED');
  });

  it('a result is written at most once, even after a failed write', async () => {
    settlement = new SettlementRolledBackError(null);
    await record().catch(() => undefined);
    settlement = 'ok';
    await expect(record()).rejects.toThrow('attempt already settled');
    expect(transactions).toBe(1);
  });

  it('log lines are sanitized: fixed text, ids, counters, codes only', async () => {
    delivery = new Error('SENTINEL_PASSWORD 123456');
    await record().catch(() => undefined);
    settlement = new SettlementOutcomeUnknownError();
    attempt = new Attempt('user-1', { count: 0, windowStart: null }, lock);
    await record().catch(() => undefined);
    expect(logged).toHaveLength(2);
    for (const line of logged) {
      for (const sentinel of SECRET_SENTINELS) {
        expect(line).not.toContain(sentinel);
      }
      expect(line).toMatch(/^[A-Z ]+: [a-z ,;-]+\(action=[a-z.]+ event=/);
    }
  });
});
