/**
 * The destructive test reset may only reach the isolated zt_test fixture.
 * Every rejection case here is read-only: nothing is dropped or changed.
 */
import type { Client } from 'pg';
import {
  FixtureGuardError,
  TEST_DATABASE,
  TEST_MIGRATION_ROLE,
  appConfig,
  expectedFixture,
  failure,
  inRollback,
  loadTestEnv,
  migratorConfig,
  newPool,
  one,
  resetTestSchema,
  verifyFixtureIdentity,
  violation,
  withClient,
  type FixtureExpectation,
} from './db-test-env';

loadTestEnv();

const WRONG_ID = 'f'.repeat(32);

async function guard(
  client: Client,
  expected: FixtureExpectation,
  markerTable?: string,
): Promise<string> {
  try {
    await client.query('BEGIN');
    await verifyFixtureIdentity(client, expected, markerTable);
    return 'accepted';
  } catch (error) {
    if (error instanceof FixtureGuardError) {
      return error.message;
    }
    throw error;
  } finally {
    await client.query('ROLLBACK');
  }
}

/** Every object in the gateway schema plus the audit chain head. */
async function snapshot(client: Client): Promise<string> {
  const row = await one<{ objects: string; audit: string }>(
    client,
    `SELECT (SELECT string_agg(c.relkind::text || ':' || c.relname, ',' ORDER BY c.relname)
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'gateway') AS objects,
            (SELECT count(*) || ':' || coalesce(max(hash), '')
               FROM gateway.audit_log) AS audit`,
  );
  return `${row.objects}|${row.audit}`;
}

describe('destructive test reset guard', () => {
  it('accepts the real fixture on the test migration connection', async () => {
    await withClient(migratorConfig(), async (c) => {
      expect(await guard(c, expectedFixture())).toBe('accepted');
    });
  });

  it.each<[string, Partial<FixtureExpectation>, string]>([
    ['a wrong fixture id', { fixtureId: WRONG_ID }, 'does not match'],
    ['another database name', { database: 'zt_dev' }, 'not the expected'],
    ['another migration role', { role: 'sna12_migrator' }, 'not the expected'],
  ])('rejects %s', async (_case, override, message) => {
    await withClient(migratorConfig(), async (c) => {
      const result = await guard(c, { ...expectedFixture(), ...override });
      expect(result).toContain(message);
    });
  });

  it('rejects a missing marker', async () => {
    await withClient(migratorConfig(), async (c) => {
      const result = await guard(
        c,
        expectedFixture(),
        'zt_fixture.identity_missing',
      );
      expect(result).toContain('marker is missing');
    });
  });

  it('rejects a role that cannot read the marker (runtime role)', async () => {
    await withClient(appConfig(), async (c) => {
      const result = await guard(c, {
        ...expectedFixture(),
        role: 'sna12_app',
      });
      expect(result).toContain('marker is unreadable');
    });
  });

  it('rejects the runtime role when the migration role is expected', async () => {
    await withClient(appConfig(), async (c) => {
      expect(await guard(c, expectedFixture())).toContain('not the expected');
    });
  });

  it('refuses a reset with a wrong fixture id and leaves the database unchanged', async () => {
    await withClient(migratorConfig(), async (c) => {
      const before = await snapshot(c);
      const error = await failure(
        resetTestSchema({ ...expectedFixture(), fixtureId: WRONG_ID }),
      );
      expect(error).toBeInstanceOf(FixtureGuardError);
      expect(await snapshot(c)).toBe(before);
      expect(before).toContain('r:audit_log');
    });
  });

  it.each([
    ['INSERT', 'zt_fixture.identity_column_insert_probe'],
    ['UPDATE', 'zt_fixture.identity_column_update_probe'],
  ])(
    'refuses a reset when the role has a column-level %s privilege on the marker',
    async (privilege, probe) => {
      await withClient(migratorConfig(), async (c) => {
        // Precondition: only a COLUMN privilege; the table-level check alone
        // would accept this marker (same owner and contents as the real one).
        const rights = await one<{
          table_write: boolean;
          column_write: boolean;
          owner_super: boolean;
        }>(
          c,
          `SELECT has_table_privilege($1::regclass,
                    'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') AS table_write,
                  has_any_column_privilege($1::regclass, $2) AS column_write,
                  (SELECT o.rolsuper FROM pg_class t JOIN pg_roles o ON o.oid = t.relowner
                    WHERE t.oid = $1::regclass) AS owner_super`,
          [probe, privilege],
        );
        expect(rights).toEqual({
          table_write: false,
          column_write: true,
          owner_super: true,
        });
        const markers = `SELECT (SELECT row_to_json(m)::text FROM zt_fixture.identity m) AS real,
                                (SELECT row_to_json(p)::text FROM ${probe} p) AS probe`;
        const markersBefore = await one<{ real: string; probe: string }>(
          c,
          markers,
        );
        expect(markersBefore.probe).toBe(markersBefore.real);
        const before = await snapshot(c);

        const error = await failure(resetTestSchema(expectedFixture(), probe));
        expect(error).toBeInstanceOf(FixtureGuardError);
        expect(error.message).toContain('not admin-owned and read-only');

        expect(await snapshot(c)).toBe(before);
        expect(await one(c, markers)).toEqual(markersBefore);
      });
    },
  );

  it('the test migration role cannot change the marker', async () => {
    const pool = newPool(migratorConfig(), 1);
    try {
      await inRollback(pool, async (c) => {
        for (const sql of [
          "UPDATE zt_fixture.identity SET fixture_id = repeat('0', 32)",
          'DELETE FROM zt_fixture.identity',
          'TRUNCATE zt_fixture.identity',
          `INSERT INTO zt_fixture.identity (singleton, purpose, database_name,
             migration_role, fixture_id) VALUES (false, 'x', 'x', 'x', repeat('0', 32))`,
          'ALTER TABLE zt_fixture.identity ADD COLUMN x int',
          'CREATE TABLE zt_fixture.shadow (x int)',
        ]) {
          expect((await violation(c, sql)).code).toBe('42501');
        }
      });
    } finally {
      await pool.end();
    }
  });

  it('isolates the test and development migration roles by database', async () => {
    await withClient(migratorConfig(), async (c) => {
      const row = await one<{
        test_on_dev: boolean;
        dev_on_test: boolean;
        test_on_test: boolean;
      }>(
        c,
        `SELECT has_database_privilege($1, 'zt_dev', 'CONNECT') AS test_on_dev,
                has_database_privilege('sna12_migrator', $2, 'CONNECT') AS dev_on_test,
                has_database_privilege($1, $2, 'CONNECT') AS test_on_test`,
        [TEST_MIGRATION_ROLE, TEST_DATABASE],
      );
      expect(row).toEqual({
        test_on_dev: false,
        dev_on_test: false,
        test_on_test: true,
      });
    });
  });

  it('the server refuses the test migration credentials on zt_dev', async () => {
    const error = await failure(
      withClient(migratorConfig({ DB_NAME: 'zt_dev' }), () =>
        Promise.resolve(),
      ),
    );
    expect(error.code).toBe('28000');
  });
});
