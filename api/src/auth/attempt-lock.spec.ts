import { EventEmitter } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';
import { DatabaseError, type PoolClient } from 'pg';
import {
  AttemptLock,
  AttemptLockLostError,
  SettlementOutcomeUnknownError,
  SettlementRolledBackError,
  type SqlQuery,
} from './attempt-lock';

type Reply = { rows?: unknown[]; command?: string } | Error;

/** Scripted stand-in for a checked-out pg client. */
class FakeClient extends EventEmitter {
  readonly queries: string[] = [];
  readonly releases: (boolean | undefined)[] = [];
  replies = new Map<string, Reply>();

  query(text: string): Promise<{ rows: unknown[]; command: string }> {
    this.queries.push(text);
    const reply = this.replies.get(text.split(' ')[0] ?? '');
    if (reply instanceof Error) return Promise.reject(reply);
    return Promise.resolve({
      rows: reply?.rows ?? [{ ok: true }],
      command: reply?.command ?? (text.split(' ')[0] as string),
    });
  }

  release(destroy?: boolean): void {
    this.releases.push(destroy);
  }
}

function dbError(code: string, severity: string): DatabaseError {
  const error = new DatabaseError('fake', 0, 'error');
  error.code = code;
  error.severity = severity;
  return error;
}

const STATEMENT: SqlQuery = { text: 'UPDATE x', values: [] };

describe('AttemptLock (fenced transactions, unit)', () => {
  let client: FakeClient;
  let lock: AttemptLock;

  beforeEach(() => {
    client = new FakeClient();
    lock = new AttemptLock(client as unknown as PoolClient, 7, 60_000);
  });

  afterEach(async () => {
    await lock.release();
  });

  it('commits on the lock session: BEGIN, lock_timeout, work, COMMIT', async () => {
    const result = await lock.transaction(async (exec) => {
      await exec(STATEMENT);
      return 'done';
    });
    expect(result).toBe('done');
    expect(client.queries).toEqual([
      'BEGIN ISOLATION LEVEL READ COMMITTED',
      "SELECT set_config('lock_timeout', $1, true)",
      'UPDATE x',
      'COMMIT',
    ]);
  });

  it('an error before COMMIT: ROLLBACK sent, definitely rolled back, lock still held', async () => {
    client.replies.set('UPDATE', dbError('55P03', 'ERROR'));
    const error = await lock
      .transaction((exec) => exec(STATEMENT))
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SettlementRolledBackError);
    expect((error as SettlementRolledBackError).sqlState).toBe('55P03');
    expect(client.queries).toContain('ROLLBACK');
    expect(client.queries).not.toContain('COMMIT');
    expect(lock.held).toBe(true);
  });

  it.each([
    ['answered with ROLLBACK', { command: 'ROLLBACK' }],
    ['serialization failure 40001', dbError('40001', 'ERROR') as Reply],
    ['deadlock 40P01', dbError('40P01', 'ERROR') as Reply],
    ['deferred unique violation 23505', dbError('23505', 'ERROR') as Reply],
  ])('COMMIT answered with %s: rollback proven', async (_name, reply) => {
    client.replies.set('COMMIT', reply);
    await expect(
      lock.transaction((exec) => exec(STATEMENT)),
    ).rejects.toBeInstanceOf(SettlementRolledBackError);
    expect(lock.held).toBe(true);
  });

  it.each([
    ['connection lost', new Error('Connection terminated unexpectedly')],
    ['client timeout', new Error('Query read timeout')],
    ['a fatal server error', dbError('57P01', 'FATAL')],
    ['08007 transaction_resolution_unknown', dbError('08007', 'ERROR')],
    ['40003 statement_completion_unknown', dbError('40003', 'ERROR')],
    ['an unlisted error (57014 query_canceled)', dbError('57014', 'ERROR')],
    ['an error without SQLSTATE', dbError('', 'ERROR')],
  ])(
    'COMMIT %s: outcome UNKNOWN, session destroyed, lock no longer held, COMMIT sent once',
    async (_name, reply) => {
      client.replies.set('COMMIT', reply);
      await expect(
        lock.transaction((exec) => exec(STATEMENT)),
      ).rejects.toBeInstanceOf(SettlementOutcomeUnknownError);
      expect(client.releases).toEqual([true]);
      expect(lock.held).toBe(false);
      expect(lock.signal.aborted).toBe(true);
      expect(client.queries.filter((q) => q === 'COMMIT')).toHaveLength(1);
    },
  );

  it('connection loss is propagated: held false, signal aborted, no further statement is sent', async () => {
    client.emit('error', new Error('socket hang up'));
    expect(lock.held).toBe(false);
    expect(lock.signal.aborted).toBe(true);
    await expect(
      lock.transaction((exec) => exec(STATEMENT)),
    ).rejects.toBeInstanceOf(AttemptLockLostError);
    expect(client.queries).toEqual([]);
  });

  it('lock lost in the middle of a transaction: no further statement and no COMMIT', async () => {
    await expect(
      lock.transaction(async (exec) => {
        client.emit('end');
        await exec(STATEMENT);
      }),
    ).rejects.toBeInstanceOf(AttemptLockLostError);
    expect(client.queries).not.toContain('UPDATE x');
    expect(client.queries).not.toContain('COMMIT');
  });

  it('hold limit: the session is destroyed and the attempt is aborted; a late release sends nothing', async () => {
    const short = new AttemptLock(client as unknown as PoolClient, 7, 20);
    await sleep(60);
    expect(short.held).toBe(false);
    expect(short.signal.aborted).toBe(true);
    expect(client.releases).toEqual([true]);
    await short.release();
    expect(client.queries).toEqual([]);
  });

  it('release: a confirmed unlock returns the connection; a failed unlock ends the session', async () => {
    await lock.release();
    expect(client.releases).toEqual([undefined]);
    const other = new FakeClient();
    other.replies.set('SELECT', { rows: [{ ok: false }] });
    const stale = new AttemptLock(other as unknown as PoolClient, 7, 60_000);
    await stale.release();
    expect(other.releases).toEqual([true]);
  });
});
