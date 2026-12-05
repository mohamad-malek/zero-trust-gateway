/**
 * The per-account attempt lock on the REAL test database: independent lock
 * services (separate pools, as in separate processes), a separate OS
 * process that is killed, ended sessions, the hold limit and pool
 * exhaustion. Every release path must free the lock within a bounded time
 * and nothing may crash the process.
 */
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  AccountAttemptLocks,
  DEFAULT_ATTEMPT_LOCK_OPTIONS,
  type AttemptLock,
  type AttemptLockOptions,
} from '../../../src/auth/attempt-lock';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import { appConfig } from '../db-test-env';
import {
  attemptLockHolder,
  blockAuditChain,
  newPrisma,
  spawnLockHolder,
  terminateBackend,
  waitForAttemptLock,
} from './auth-harness';

describe('attempt lock (real database sessions)', () => {
  let prisma: PrismaClient;
  const services: AccountAttemptLocks[] = [];

  function locks(
    options: Partial<AttemptLockOptions> = {},
  ): AccountAttemptLocks {
    const service = new AccountAttemptLocks(appConfig(), {
      ...DEFAULT_ATTEMPT_LOCK_OPTIONS,
      ...options,
    });
    services.push(service);
    return service;
  }

  async function mustAcquire(
    service: AccountAttemptLocks,
    userId: string,
  ): Promise<AttemptLock> {
    const lock = await service.tryAcquire(userId);
    if (lock === null) throw new Error('lock unexpectedly busy');
    return lock;
  }

  /** Polls until `service` can take the lock; returns the time it took. */
  async function acquiredWithin(
    service: AccountAttemptLocks,
    userId: string,
    limitMs: number,
  ): Promise<number> {
    const started = Date.now();
    for (;;) {
      const lock = await service.tryAcquire(userId);
      if (lock !== null) {
        await lock.release();
        return Date.now() - started;
      }
      if (Date.now() - started > limitMs) {
        throw new Error('lock was never released');
      }
      await sleep(50);
    }
  }

  beforeAll(() => {
    prisma = newPrisma();
  });

  afterAll(async () => {
    for (const service of services) await service.onModuleDestroy();
    await prisma.$disconnect();
  });

  it('one holder per account across independent services; other accounts are independent', async () => {
    const a = locks();
    const b = locks();
    const user = randomUUID();
    const held = await mustAcquire(a, user);
    expect(await b.tryAcquire(user)).toBeNull();
    expect(await a.tryAcquire(user)).toBeNull(); // also within one service
    const other = await mustAcquire(b, randomUUID());
    expect(await attemptLockHolder(prisma, user)).toEqual(expect.any(Number));
    await held.release();
    await held.release(); // idempotent
    await waitForAttemptLock(prisma, user, false);
    const again = await mustAcquire(b, user);
    await again.release();
    await other.release();
  });

  it('process interruption: a killed process holding the lock releases it (no cleanup code runs)', async () => {
    const user = randomUUID();
    const holder = await spawnLockHolder(user);
    const service = locks();
    expect(await service.tryAcquire(user)).toBeNull(); // fail closed while held
    holder.kill();
    expect(await acquiredWithin(service, user, 5_000)).toBeLessThan(5_000);
  });

  it('failed cleanup: the lock session ends during the attempt → release does not throw and the lock is free', async () => {
    const user = randomUUID();
    const service = locks();
    const held = await mustAcquire(service, user);
    const pid = await attemptLockHolder(prisma, user);
    expect(pid).not.toBeNull();
    await terminateBackend(prisma, pid ?? 0);
    await sleep(100); // the held connection sees the error (must not crash)
    await expect(held.release()).resolves.toBeUndefined();
    await waitForAttemptLock(prisma, user, false);
    const next = await mustAcquire(service, user); // pool still usable
    await next.release();
  });

  it('hold limit: an attempt that never ends loses its lock after maxHoldMs', async () => {
    const user = randomUUID();
    const leaky = locks({ maxHoldMs: 300 });
    const held = await mustAcquire(leaky, user);
    const other = locks();
    expect(await other.tryAcquire(user)).toBeNull();
    expect(await acquiredWithin(other, user, 3_000)).toBeLessThan(3_000);
    await expect(held.release()).resolves.toBeUndefined(); // late: no-op
  });

  it('unreachable application: the server ends the idle lock session after idleSessionTimeoutMs', async () => {
    const user = randomUUID();
    const stuck = locks({ idleSessionTimeoutMs: 1_000 });
    const held = await mustAcquire(stuck, user);
    const other = locks();
    expect(await other.tryAcquire(user)).toBeNull();
    const waited = await acquiredWithin(other, user, 5_000);
    expect(waited).toBeGreaterThanOrEqual(500);
    await expect(held.release()).resolves.toBeUndefined();
  });

  it('pool exhausted: a new attempt fails closed after connectTimeoutMs (no unbounded wait)', async () => {
    const small = locks({ poolMax: 1, connectTimeoutMs: 300 });
    const held = await mustAcquire(small, randomUUID());
    const started = Date.now();
    await expect(small.tryAcquire(randomUUID())).rejects.toThrow();
    expect(Date.now() - started).toBeLessThan(2_000);
    await held.release();
    const next = await mustAcquire(small, randomUUID());
    await next.release();
  });

  it('separate key space: holding the audit-chain lock does not block attempt locks', async () => {
    const audit = await blockAuditChain(prisma);
    try {
      const held = await mustAcquire(locks(), randomUUID());
      await held.release();
    } finally {
      await audit.commit();
    }
  });
});
