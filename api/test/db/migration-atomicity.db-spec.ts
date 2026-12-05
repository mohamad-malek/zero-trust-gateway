/**
 * Migration 4 (audit outbox) is published atomically: one explicit
 * transaction, so its objects, the PUBLIC revocations and the final grants
 * become visible together, or not at all.
 *
 * The migration text from the repository is applied directly (as the
 * migration role, with the schema search_path Prisma uses), with a failure
 * or a lock wait injected at a chosen point. Before that, migration 4's
 * objects are removed from the disposable zt_test (fixture identity
 * checked on the same connection, in the same transaction). Afterwards the
 * fixture is restored with the normal guarded workflow: resetTestSchema()
 * and `prisma migrate deploy`.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { Client } from 'pg';
import { createPoolConfig } from '../../src/database/pg-connection';
import {
  API_DIR,
  appConfig,
  expectedFixture,
  failure,
  loadTestEnv,
  migratorConfig,
  resetTestSchema,
  runPrisma,
  setting,
  verifyFixtureIdentity,
} from './db-test-env';

loadTestEnv();

const MIGRATION = readFileSync(
  join(
    API_DIR,
    'prisma',
    'migrations',
    '20261206120000_audit_outbox',
    'migration.sql',
  ),
  'utf8',
);
const FUNCTIONS = [
  'audit_outbox_guard',
  'audit_outbox_deliver',
  'audit_outbox_pending_count',
  'audit_outbox_pending',
  'audit_event_evidence',
];
/** Test-only advisory key used to pause the migration mid-way. */
const GATE_KEY = 742_919_001;
const FIRST_REVOKE = '\nREVOKE ALL ON gateway.audit_outbox FROM PUBLIC;';

async function connect(config = migratorConfig()): Promise<Client> {
  const client = new Client(createPoolConfig(config));
  await client.connect();
  return client;
}

/** Guarded removal of migration 4's objects (zt_test only). */
async function removeMigration4(): Promise<void> {
  const client = await connect();
  try {
    await client.query('BEGIN');
    await verifyFixtureIdentity(client, expectedFixture());
    await client.query('DROP TABLE IF EXISTS gateway.audit_outbox CASCADE');
    for (const name of FUNCTIONS) {
      await client
        .query(
          `SELECT format('DROP FUNCTION %s', p.oid::regprocedure) AS stmt
           FROM pg_proc p WHERE p.pronamespace = 'gateway'::regnamespace
            AND p.proname = $1`,
          [name],
        )
        .then(async (r) => {
          for (const row of r.rows as { stmt: string }[]) {
            await client.query(row.stmt);
          }
        });
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    await client.end();
  }
}

interface Published {
  table: boolean;
  functions: number;
  columnGrants: number;
}

/** What OTHER sessions can see of migration 4. */
async function published(observer: Client): Promise<Published> {
  const r = await observer.query<{
    table: boolean;
    functions: string;
    column_grants: string;
  }>(
    `SELECT to_regclass('gateway.audit_outbox') IS NOT NULL AS table,
            (SELECT count(*) FROM pg_proc
              WHERE pronamespace = 'gateway'::regnamespace
                AND proname = ANY($1)) AS functions,
            (SELECT count(*) FROM information_schema.column_privileges
              WHERE table_schema = 'gateway' AND table_name = 'audit_outbox'
                AND grantee = 'sna12_app')
              AS column_grants`,
    [FUNCTIONS],
  );
  const row = r.rows[0];
  return {
    table: row?.table === true,
    functions: Number(row?.functions ?? -1),
    columnGrants: Number(row?.column_grants ?? -1),
  };
}

const NOTHING: Published = { table: false, functions: 0, columnGrants: 0 };

/** Applies migration text like Prisma: migration role, gateway schema. */
async function apply(sql: string, client: Client): Promise<void> {
  await client.query('SET search_path = gateway');
  await client.query(sql);
}

function injectBefore(marker: string, statement: string): string {
  expect(MIGRATION.split(marker)).toHaveLength(2);
  return MIGRATION.replace(marker, `\n${statement}${marker}`);
}

describe('migration 4 is published atomically (zt_test)', () => {
  let observer: Client;

  beforeAll(async () => {
    observer = await connect();
  });

  afterAll(async () => {
    await observer.end();
    // Restore the fixture with the normal guarded workflow.
    await resetTestSchema();
    const deploy = runPrisma(['migrate', 'deploy']);
    expect(deploy.status).toBe(0);
    expect(deploy.output).toContain('20261206120000_audit_outbox');
  });

  it('the migration is ONE explicit transaction: BEGIN first, COMMIT last, no other transaction control', () => {
    const statements = MIGRATION.split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('--'));
    expect(statements[0]).toBe('BEGIN;');
    expect(statements[statements.length - 1]).toBe('COMMIT;');
    const control = statements.filter((line) =>
      /^(?:(?:BEGIN|COMMIT|ROLLBACK|END|ABORT)(?:\s+(?:WORK|TRANSACTION))?\s*;|(?:START TRANSACTION|SAVEPOINT|RELEASE|PREPARE TRANSACTION|COMMIT PREPARED|ROLLBACK PREPARED)\b.*)$/i.test(
        line,
      ),
    );
    expect(control).toEqual(['BEGIN;', 'COMMIT;']);
  });

  it('control: removing the migration objects (guarded) leaves nothing published', async () => {
    await removeMigration4();
    expect(await published(observer)).toEqual(NOTHING);
  });

  it.each([
    ['in the middle (functions created, PUBLIC not yet revoked)', FIRST_REVOKE],
    ['at the very end (just before COMMIT)', '\nCOMMIT;'],
  ])(
    'a failure %s rolls everything back: no table, function or grant is ever visible',
    async (_name, marker) => {
      await removeMigration4();
      const client = await connect();
      try {
        const error = await failure(
          apply(injectBefore(marker, 'SELECT 1/0;'), client),
        );
        expect(error.code).toBe('22012');
        // The failed transaction is still open on its connection: other
        // sessions see nothing.
        expect(await published(observer)).toEqual(NOTHING);
      } finally {
        await client.end(); // closing the connection rolls it back
      }
      expect(await published(observer)).toEqual(NOTHING);
    },
  );

  it('no intermediate PUBLIC execution window: paused right after the functions were created (default PUBLIC EXECUTE inside the transaction), other sessions see no function at all; after COMMIT they see only the final ACL', async () => {
    await removeMigration4();
    const runtime = await connect(appConfig());
    const migrator = await connect();
    await observer.query('SELECT pg_advisory_lock($1)', [GATE_KEY]);
    let applying: Promise<void> | undefined;
    try {
      const pid = (
        await migrator.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')
      ).rows[0]?.pid;
      // Inside the migration's transaction: record the delivery function's
      // ACL as it is before the REVOKE (NULL = default, PUBLIC may EXECUTE),
      // then wait for the gate.
      const paused = injectBefore(
        FIRST_REVOKE,
        `SELECT set_config('zt.window_acl', coalesce(
           (SELECT proacl::text FROM pg_proc
             WHERE pronamespace = 'gateway'::regnamespace
               AND proname = 'audit_outbox_deliver'), 'default'), false);
         SELECT pg_advisory_xact_lock(${GATE_KEY});`,
      );
      applying = apply(paused, migrator);
      const deadline = Date.now() + 10_000;
      for (;;) {
        const waiting = await observer.query<{ n: string }>(
          `SELECT count(*) AS n FROM pg_locks
            WHERE locktype = 'advisory' AND NOT granted AND pid = $1`,
          [pid],
        );
        if (waiting.rows[0]?.n === '1') break;
        if (Date.now() > deadline) throw new Error('migration never paused');
        await sleep(20);
      }
      // Mid-migration: nothing is visible, and nobody can execute anything.
      expect(await published(observer)).toEqual(NOTHING);
      const call = await failure(
        runtime.query('SELECT gateway.audit_outbox_deliver(gen_random_uuid())'),
      );
      expect(call.code).toBe('42883'); // does not exist (for other sessions)
      const count = await failure(
        runtime.query('SELECT gateway.audit_outbox_pending_count()'),
      );
      expect(count.code).toBe('42883');
    } finally {
      await observer.query('SELECT pg_advisory_unlock($1)', [GATE_KEY]);
    }
    await applying;
    try {
      // Inside the transaction the window existed (default ACL)...
      const window = await migrator.query<{ acl: string }>(
        "SELECT current_setting('zt.window_acl') AS acl",
      );
      expect(window.rows[0]?.acl).toBe('default');
      // ...but the first state other sessions can see is the final one.
      expect(await published(observer)).toEqual({
        table: true,
        functions: 5,
        columnGrants: 6,
      });
      const owner = setting('DB_MIGRATION_USER');
      const acl = await observer.query<{ name: string; acl: string[] }>(
        `SELECT proname AS name, proacl::text[] AS acl FROM pg_proc
          WHERE pronamespace = 'gateway'::regnamespace AND proname = ANY($1)
          ORDER BY proname`,
        [FUNCTIONS],
      );
      for (const fn of acl.rows) {
        const grantees = fn.acl.map((entry) => entry.split('=')[0]);
        expect(grantees).not.toContain(''); // no PUBLIC entry
        expect(grantees.sort()).toEqual(
          fn.name === 'audit_outbox_deliver'
            ? [owner, 'sna12_app'].sort()
            : [owner],
        );
      }
      // The runtime can call the delivery function; not the operator ones.
      const delivered = await runtime.query<{ o: string }>(
        'SELECT gateway.audit_outbox_deliver(gen_random_uuid()) AS o',
      );
      expect(delivered.rows[0]?.o).toBe('not_found');
      expect(
        (
          await failure(
            runtime.query('SELECT gateway.audit_outbox_pending_count()'),
          )
        ).code,
      ).toBe('42501');
    } finally {
      await runtime.end();
      await migrator.end();
    }
  });
});
