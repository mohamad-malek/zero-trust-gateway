/**
 * Append-only, hash-chained audit log.
 */
import { createHash, randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import {
  appConfig,
  failure,
  inRollback,
  loadTestEnv,
  migratorConfig,
  newPool,
  one,
  violation,
} from './db-test-env';

loadTestEnv();

const ZERO_HASH = '0'.repeat(64);

interface Entry {
  id: string;
  ts: Date;
  prev_hash: string;
  hash: string;
}

interface Verification {
  valid: boolean;
  checked_entries: string;
  first_invalid_id: string | null;
}

let app: Pool;
let migrator: Pool;
beforeAll(() => {
  app = newPool(appConfig(), 25);
  migrator = newPool(migratorConfig(), 1);
});
afterAll(async () => {
  await app.end();
  await migrator.end();
});

async function verify(client: Pool | PoolClient = app): Promise<Verification> {
  return one<Verification>(client, 'SELECT * FROM gateway.audit_log_verify()');
}

async function head(client: Pool | PoolClient = app): Promise<string> {
  const result = await client.query<{ hash: string }>(
    'SELECT hash FROM gateway.audit_log ORDER BY id DESC LIMIT 1',
  );
  return result.rows[0]?.hash ?? ZERO_HASH;
}

async function append(
  client: Pool | PoolClient,
  action = 'test.event',
): Promise<Entry> {
  return one<Entry>(
    client,
    `INSERT INTO gateway.audit_log (action, target, details)
     VALUES ($1, 'test', '{"k": "v"}') RETURNING id, ts, prev_hash, hash`,
    [action],
  );
}

describe('audit log hash chain', () => {
  it('assigns id, timestamp, version and hashes itself, ignoring supplied values', async () => {
    const before = await head();
    const entry = await one<Entry & { expected: string; hash_version: number }>(
      app,
      `WITH ins AS (
         INSERT INTO gateway.audit_log (id, ts, action, prev_hash, hash, hash_version)
         VALUES (999999999, '2000-01-01T00:00:00Z', 'test.forged', $1, $2, 1)
         RETURNING *)
       SELECT id, ts, prev_hash, hash, hash_version,
              gateway.audit_log_entry_hash_v2(prev_hash, id, ts, actor_id, action, target, details)
                AS expected
         FROM ins`,
      ['f'.repeat(64), 'e'.repeat(64)],
    );
    expect(entry.id).not.toBe('999999999');
    expect(entry.ts.getFullYear()).toBeGreaterThan(2000);
    expect(entry.prev_hash).toBe(before);
    expect(entry.hash_version).toBe(2);
    expect(entry.hash).toBe(entry.expected);
    expect(entry.hash).not.toBe('e'.repeat(64));
  });

  it('links the rows of one multi-row insert in id order', async () => {
    const before = await head();
    const rows = await app.query<Entry>(
      `INSERT INTO gateway.audit_log (action) VALUES ('test.multi'), ('test.multi'), ('test.multi')
       RETURNING id, ts, prev_hash, hash`,
    );
    const sorted = [...rows.rows].sort((a, b) => Number(a.id) - Number(b.id));
    expect(sorted[0]?.prev_hash).toBe(before);
    expect(sorted[1]?.prev_hash).toBe(sorted[0]?.hash);
    expect(sorted[2]?.prev_hash).toBe(sorted[1]?.hash);
  });

  it('stays valid with 20 concurrent writers', async () => {
    await Promise.all(
      Array.from({ length: 20 }, async (_, i) => {
        const client = await app.connect();
        try {
          await client.query('BEGIN');
          await append(client, 'test.concurrent');
          // Hold some transactions open so others queue on the chain lock.
          if (i % 3 === 0) {
            await client.query('SELECT pg_sleep(0.02)');
          }
          await client.query('COMMIT');
        } finally {
          client.release();
        }
      }),
    );
    const result = await verify();
    expect(result.valid).toBe(true);
    expect(result.first_invalid_id).toBeNull();
    const ids = await app.query<{ n: string }>(
      `SELECT count(*) AS n FROM gateway.audit_log WHERE action = 'test.concurrent'`,
    );
    expect(ids.rows[0]?.n).toBe('20');
  });

  it('stays valid when an append is rolled back while another waits', async () => {
    const before = await head();
    const first = await app.connect();
    const second = await app.connect();
    try {
      await first.query('BEGIN');
      await append(first, 'test.rolled-back');
      // The second append blocks on the chain lock until the first ends.
      await second.query('BEGIN');
      const waiting = append(second, 'test.after-rollback');
      await new Promise((resolve) => setTimeout(resolve, 100));
      await first.query('ROLLBACK');
      const entry = await waiting;
      await second.query('COMMIT');
      expect(entry.prev_hash).toBe(before);
    } finally {
      first.release();
      second.release();
    }
    expect((await verify()).valid).toBe(true);
  });

  it.each(['REPEATABLE READ', 'SERIALIZABLE'])(
    'rejects appends under %s isolation',
    async (level) => {
      await inRollback(app, async (c) => {
        await c.query(`SET TRANSACTION ISOLATION LEVEL ${level}`);
        const error = await failure(append(c));
        expect(error.code).toBe('25000');
      });
    },
  );

  it('rejects an unknown actor', async () => {
    const error = await failure(
      app.query(
        `INSERT INTO gateway.audit_log (actor_id, action) VALUES ($1, 'test')`,
        [randomUUID()],
      ),
    );
    expect(error.code).toBe('23503');
    expect(error.constraint).toBe('audit_log_actor_id_fkey');
  });
});

describe('audit log append-only protection', () => {
  it.each([
    ['UPDATE', "UPDATE gateway.audit_log SET action = 'x'"],
    ['DELETE', 'DELETE FROM gateway.audit_log'],
    ['TRUNCATE', 'TRUNCATE gateway.audit_log'],
  ])('blocks %s even for the table owner', async (op, sql) => {
    const error = await failure(migrator.query(sql));
    expect(error.code).toBe('42501');
    expect(error.message).toContain(`append-only: ${op} is not allowed`);
  });

  it('fails closed if the chain trigger is bypassed (placeholder defaults)', async () => {
    await inRollback(migrator, async (c) => {
      await c.query(
        'ALTER TABLE gateway.audit_log DISABLE TRIGGER audit_log_chain_before_insert',
      );
      const error = await failure(
        c.query(
          `INSERT INTO gateway.audit_log (action) VALUES ('test.bypass')`,
        ),
      );
      expect(error.code).toBe('23514');
    });
  });
});

describe('audit_log_verify()', () => {
  async function tamper(sql: (target: string) => string): Promise<{
    target: string;
    result: Verification;
  }> {
    return inRollback(migrator, async (c) => {
      await append(c, 'test.tamper-1');
      const target = (await append(c, 'test.tamper-2')).id;
      await append(c, 'test.tamper-3');
      await c.query(
        'ALTER TABLE gateway.audit_log DISABLE TRIGGER audit_log_reject_update_delete',
      );
      await c.query(sql(target));
      return { target, result: await verify(c) };
    });
  }

  it('reports a valid chain', async () => {
    const result = await verify();
    expect(result.valid).toBe(true);
    expect(Number(result.checked_entries)).toBeGreaterThan(0);
  });

  it('detects a modified entry', async () => {
    const { target, result } = await tamper(
      (id) =>
        `UPDATE gateway.audit_log SET action = 'tampered' WHERE id = ${id}`,
    );
    expect(result.valid).toBe(false);
    expect(result.first_invalid_id).toBe(target);
  });

  it('detects a deleted entry at the following entry', async () => {
    const { target, result } = await tamper(
      (id) => `DELETE FROM gateway.audit_log WHERE id = ${id}`,
    );
    expect(result.valid).toBe(false);
    expect(BigInt(result.first_invalid_id ?? '0')).toBeGreaterThan(
      BigInt(target),
    );
  });

  it('is valid again after the tampering transactions rolled back', async () => {
    expect((await verify()).valid).toBe(true);
  });
});

describe('audit hash version 2 encoding', () => {
  // Independent fixture: the canonical text is written out here and hashed
  // in Node, not by the database function under test.
  const FIXTURE_TS = '2026-12-05T19:00:00.123456Z';
  const FIXTURE_EPOCH_MICROS = '1796497200123456';
  const FIXTURE_CANONICAL =
    `["zt-audit-v2", "${ZERO_HASH}", "42", "${FIXTURE_EPOCH_MICROS}", ` +
    'null, "fixture.event", "target-1", {"k": "v"}]';
  const FIXTURE_HASH =
    'f7a16cf1a470e8966844668b4e35022bac408b8fcf14fb6ac37e6d8f5dcf7dc7';

  async function v2(ts: string, version = 'v2'): Promise<string> {
    const fn =
      version === 'v2'
        ? 'gateway.audit_log_entry_hash_v2'
        : 'gateway.audit_log_entry_hash';
    const row = await one<{ hash: string }>(
      app,
      `SELECT ${fn}($1, 42, $2::timestamptz, NULL, 'fixture.event', 'target-1',
                    '{"k": "v"}') AS hash`,
      [ZERO_HASH, ts],
    );
    return row.hash;
  }

  it('matches an independently computed expected hash', async () => {
    expect(
      (BigInt(Date.parse('2026-12-05T19:00:00Z')) * 1000n + 123456n).toString(),
    ).toBe(FIXTURE_EPOCH_MICROS);
    expect(createHash('sha256').update(FIXTURE_CANONICAL).digest('hex')).toBe(
      FIXTURE_HASH,
    );
    expect(await v2(FIXTURE_TS)).toBe(FIXTURE_HASH);
  });

  it('distinguishes AD from BC (version 1 did not)', async () => {
    const ad = '2026-12-05 19:00:00.123456+00';
    const bc = '2026-12-05 19:00:00.123456+00 BC';
    expect(await v2(ad, 'v1')).toBe(await v2(bc, 'v1'));
    expect(await v2(ad)).not.toBe(await v2(bc));
  });

  it.each(['infinity', '-infinity'])(
    'rejects a non-finite timestamp (%s)',
    async (ts) => {
      const error = await failure(v2(ts));
      expect(error.code).toBe('22008');
    },
  );
});

describe('audit timestamp tampering', () => {
  async function tamperedTs(
    update: (id: string) => string,
    dropFiniteCheck = false,
  ): Promise<{ target: string; result: Verification }> {
    return inRollback(migrator, async (c) => {
      const target = (await append(c, 'test.ts-tamper')).id;
      await append(c, 'test.ts-tamper-next');
      await c.query(
        'ALTER TABLE gateway.audit_log DISABLE TRIGGER audit_log_reject_update_delete',
      );
      if (dropFiniteCheck) {
        await c.query(
          'ALTER TABLE gateway.audit_log DROP CONSTRAINT audit_log_ts_finite',
        );
      }
      await c.query(update(target));
      return { target, result: await verify(c) };
    });
  }

  it.each([
    [
      'its BC twin',
      (id: string) =>
        `UPDATE gateway.audit_log
            SET ts = (to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US')
                      || '+00 BC')::timestamptz
          WHERE id = ${id}`,
    ],
    [
      'one microsecond later',
      (id: string) =>
        `UPDATE gateway.audit_log SET ts = ts + interval '1 microsecond' WHERE id = ${id}`,
    ],
  ])('detects a timestamp changed to %s', async (_case, update) => {
    const { target, result } = await tamperedTs(update);
    expect(result.valid).toBe(false);
    expect(result.first_invalid_id).toBe(target);
  });

  it('the table rejects a non-finite timestamp', async () => {
    await inRollback(migrator, async (c) => {
      const target = (await append(c, 'test.ts-infinite')).id;
      await c.query(
        'ALTER TABLE gateway.audit_log DISABLE TRIGGER audit_log_reject_update_delete',
      );
      const error = await violation(
        c,
        `UPDATE gateway.audit_log SET ts = 'infinity' WHERE id = ${target}`,
      );
      expect(error.code).toBe('23514');
      expect(error.constraint).toBe('audit_log_ts_finite');
    });
  });

  it('verify flags a non-finite timestamp even without the table check', async () => {
    const { target, result } = await tamperedTs(
      (id) => `UPDATE gateway.audit_log SET ts = '-infinity' WHERE id = ${id}`,
      true,
    );
    expect(result.valid).toBe(false);
    expect(result.first_invalid_id).toBe(target);
  });
});

describe('version 1 (legacy) entries', () => {
  /**
   * Rebuilds, inside a rolled-back transaction, a chain that starts with two
   * version-1 entries (as written before the version-2 migration) followed
   * by a normal version-2 append, then applies `change`.
   */
  async function legacyChain(
    change?: (c: PoolClient) => Promise<void>,
  ): Promise<Verification> {
    return inRollback(migrator, async (c) => {
      await c.query('ALTER TABLE gateway.audit_log DISABLE TRIGGER USER');
      await c.query('DELETE FROM gateway.audit_log');
      await c.query(
        `INSERT INTO gateway.audit_log (id, ts, action, details, prev_hash, hash, hash_version)
         SELECT 1, ts, 'legacy.one', '{}', $1,
                gateway.audit_log_entry_hash($1, 1, ts, NULL, 'legacy.one', NULL, '{}'), 1
           FROM (SELECT timestamptz '2026-12-01 10:00:00.5+00' AS ts) t`,
        [ZERO_HASH],
      );
      await c.query(
        `INSERT INTO gateway.audit_log (id, ts, action, details, prev_hash, hash, hash_version)
         SELECT 2, ts, 'legacy.two', '{}', p.hash,
                gateway.audit_log_entry_hash(p.hash, 2, ts, NULL, 'legacy.two', NULL, '{}'), 1
           FROM (SELECT timestamptz '2026-12-01 10:00:01+00' AS ts) t,
                (SELECT hash FROM gateway.audit_log WHERE id = 1) p`,
      );
      await c.query('ALTER TABLE gateway.audit_log ENABLE TRIGGER USER');
      const appended = await one<{ hash_version: number }>(
        c,
        `INSERT INTO gateway.audit_log (action) VALUES ('after.upgrade')
         RETURNING hash_version`,
      );
      expect(appended.hash_version).toBe(2);
      if (change) {
        await c.query('ALTER TABLE gateway.audit_log DISABLE TRIGGER USER');
        await change(c);
      }
      return verify(c);
    });
  }

  it('remain verifiable, and new entries continue the chain as version 2', async () => {
    const result = await legacyChain();
    expect(result).toEqual({
      valid: true,
      checked_entries: '3',
      first_invalid_id: null,
    });
  });

  it('a version-1 entry moved to its BC twin is invalid, although its v1 hash is unchanged', async () => {
    const result = await legacyChain(async (c) => {
      const same = await one<{ same: boolean }>(
        c,
        `SELECT gateway.audit_log_entry_hash(prev_hash, id, ts, actor_id, action, target, details)
              = gateway.audit_log_entry_hash(prev_hash, id,
                  (to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') || '+00 BC')::timestamptz,
                  actor_id, action, target, details) AS same
           FROM gateway.audit_log WHERE id = 1`,
      );
      expect(same.same).toBe(true);
      await c.query(
        `UPDATE gateway.audit_log
            SET ts = (to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US')
                      || '+00 BC')::timestamptz
          WHERE id = 1`,
      );
    });
    expect(result.valid).toBe(false);
    expect(result.first_invalid_id).toBe('1');
  });

  it('a version-1 entry after a version-2 entry is invalid (no downgrade)', async () => {
    const result = await legacyChain(async (c) => {
      await c.query(
        `INSERT INTO gateway.audit_log (id, ts, action, details, prev_hash, hash, hash_version)
         SELECT h.id + 1, now(), 'downgraded', '{}', h.hash,
                gateway.audit_log_entry_hash(h.hash, h.id + 1, now(), NULL, 'downgraded', NULL, '{}'), 1
           FROM (SELECT id, hash FROM gateway.audit_log ORDER BY id DESC LIMIT 1) h`,
      );
    });
    expect(result.valid).toBe(false);
  });
});
