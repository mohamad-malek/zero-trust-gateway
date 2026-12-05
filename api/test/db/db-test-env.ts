/**
 * Helpers for the real-database tests (`npm run test:db`).
 *
 * The tests run only against the isolated local test database created by
 * scripts/dev-db.sh (database zt_test on localhost). Settings come from the
 * file named by ZT_ENV_FILE, or by default from
 * ${XDG_DATA_HOME:-~/.local/share}/zt-gateway-dev/test.env.
 * Passwords are never printed: command output is redacted.
 *
 * Destructive setup (resetTestSchema) has two guards:
 *   1. the settings must name the local zt_test database and the dedicated
 *      test migration role, with a fixture id;
 *   2. on the SAME connection and in the SAME transaction as the DDL, the
 *      server must report that database and role, and an admin-owned
 *      fixture marker that this role cannot change must match them.
 */
import { spawn, spawnSync } from 'node:child_process';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { Client, Pool, type PoolClient, type QueryResultRow } from 'pg';
import { createPoolConfig } from '../../src/database/pg-connection';
import {
  loadDatabaseConfig,
  type DatabaseConfig,
} from '../../src/database/database-config';

export const API_DIR = join(__dirname, '..', '..');

const DEFAULT_ENV_FILE = join(
  process.env['XDG_DATA_HOME'] ?? join(homedir(), '.local', 'share'),
  'zt-gateway-dev',
  'test.env',
);

export function loadTestEnv(): void {
  const file = process.env['ZT_ENV_FILE'] || DEFAULT_ENV_FILE;
  try {
    process.loadEnvFile(file);
  } catch {
    throw new Error(
      'Test database settings not found. Start the local database on the ' +
        'host with scripts/dev-db.sh up, or set ZT_ENV_FILE.',
    );
  }
  // Safety guard: never run destructive test setup outside the isolated DB.
  if (
    process.env['DB_NAME'] !== TEST_DATABASE ||
    process.env['DB_HOST'] !== 'localhost'
  ) {
    throw new Error('Refusing to run: database is not the local zt_test.');
  }
  if (
    process.env['DB_MIGRATION_USER'] !== TEST_MIGRATION_ROLE ||
    !/^[0-9a-f]{32}$/.test(process.env['ZT_TEST_FIXTURE_ID'] ?? '')
  ) {
    throw new Error(
      'Refusing to run: the settings do not name the isolated test ' +
        'migration role and fixture (run scripts/dev-db.sh isolate-test).',
    );
  }
}

export const TEST_DATABASE = 'zt_test';
export const TEST_MIGRATION_ROLE = 'sna12_test_migrator';
export const FIXTURE_MARKER = 'zt_fixture.identity';
const FIXTURE_PURPOSE = 'zt-gateway-destructive-test-fixture';

export interface FixtureExpectation {
  readonly database: string;
  readonly role: string;
  readonly fixtureId: string;
}

export function expectedFixture(): FixtureExpectation {
  return {
    database: TEST_DATABASE,
    role: TEST_MIGRATION_ROLE,
    fixtureId: setting('ZT_TEST_FIXTURE_ID'),
  };
}

/** Raised when the connection is not the expected destructive-test fixture. */
export class FixtureGuardError extends Error {}

/**
 * Read-only check, on the given connection, that it is connected to the
 * expected database as the expected role (no SET ROLE, not a superuser),
 * and that the admin-owned fixture marker exists, cannot be changed by
 * this role, and names this database, role and fixture id.
 * `markerTable` exists only so tests can name a missing or unsafe marker.
 */
export async function verifyFixtureIdentity(
  client: Client | PoolClient,
  expected: FixtureExpectation,
  markerTable = FIXTURE_MARKER,
): Promise<void> {
  const [schema, table, extra] = markerTable.split('.');
  if (extra !== undefined || !schema || !table) {
    throw new FixtureGuardError('Invalid fixture marker name.');
  }
  const session = await one<{
    db: string;
    usr: string;
    session_usr: string;
    superuser: boolean;
  }>(
    client,
    `SELECT current_database() AS db, current_user AS usr,
            session_user AS session_usr, r.rolsuper AS superuser
       FROM pg_roles r WHERE r.rolname = current_user`,
  );
  if (
    session.db !== expected.database ||
    session.usr !== expected.role ||
    session.session_usr !== session.usr ||
    session.superuser
  ) {
    throw new FixtureGuardError(
      'Refusing: the connection is not the expected test database and role.',
    );
  }
  const markers = await client.query<{
    owner_super: boolean;
    owned_by_me: boolean;
    member_of_owner: boolean;
    writable: boolean;
    column_writable: boolean;
    schema_writable: boolean;
  }>(
    `SELECT o.rolsuper AS owner_super,
            c.relowner = r.oid AS owned_by_me,
            pg_has_role(r.oid, c.relowner, 'MEMBER') AS member_of_owner,
            has_table_privilege(r.oid, c.oid,
              'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') AS writable,
            has_any_column_privilege(r.oid, c.oid, 'INSERT, UPDATE')
              AS column_writable,
            n.nspowner = r.oid OR has_schema_privilege(r.oid, n.oid, 'CREATE')
              AS schema_writable
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_roles o ON o.oid = c.relowner
       JOIN pg_roles r ON r.rolname = current_user
      WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind = 'r'`,
    [schema, table],
  );
  const marker = markers.rows[0];
  if (markers.rows.length !== 1 || marker === undefined) {
    throw new FixtureGuardError('Refusing: the fixture marker is missing.');
  }
  if (
    !marker.owner_super ||
    marker.owned_by_me ||
    marker.member_of_owner ||
    marker.writable ||
    marker.column_writable ||
    marker.schema_writable
  ) {
    throw new FixtureGuardError(
      'Refusing: the fixture marker is not admin-owned and read-only for this role.',
    );
  }
  let rows: {
    purpose: string;
    database_name: string;
    migration_role: string;
    fixture_id: string;
  }[];
  try {
    const result = await client.query<(typeof rows)[number]>(
      `SELECT purpose, database_name, migration_role, fixture_id
         FROM ${quoteIdent(schema)}.${quoteIdent(table)}`,
    );
    rows = result.rows;
  } catch {
    throw new FixtureGuardError('Refusing: the fixture marker is unreadable.');
  }
  const row = rows[0];
  if (
    rows.length !== 1 ||
    row === undefined ||
    row.purpose !== FIXTURE_PURPOSE ||
    row.database_name !== session.db ||
    row.migration_role !== session.usr ||
    row.fixture_id !== expected.fixtureId
  ) {
    throw new FixtureGuardError(
      'Refusing: the fixture marker does not match this database, role and fixture id.',
    );
  }
}

function quoteIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}

export function setting(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') {
    throw new Error(`Test setting ${name} is missing`);
  }
  return value;
}

/** Runtime-role configuration, optionally with overridden settings. */
export function appConfig(
  overrides: Record<string, string> = {},
): DatabaseConfig {
  return loadDatabaseConfig({ ...process.env, ...overrides });
}

/** Migration-role configuration (schema owner). */
export function migratorConfig(
  overrides: Record<string, string> = {},
): DatabaseConfig {
  return loadDatabaseConfig({
    ...process.env,
    DB_USER: setting('DB_MIGRATION_USER'),
    DB_PASSWORD: setting('DB_MIGRATION_PASSWORD'),
    ...overrides,
  });
}

export function newPool(config: DatabaseConfig, max = 5): Pool {
  return new Pool({ ...createPoolConfig(config), max });
}

export async function withClient<T>(
  config: DatabaseConfig,
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const client = new Client(createPoolConfig(config));
  await client.connect();
  try {
    return await fn(client);
  } finally {
    await client.end();
  }
}

export interface DbError {
  readonly code?: string;
  readonly constraint?: string;
  readonly message: string;
}

/** Awaits a promise that must reject and returns the error. */
export async function failure(promise: Promise<unknown>): Promise<DbError> {
  try {
    await promise;
  } catch (error) {
    return error as DbError;
  }
  throw new Error('Expected the operation to fail, but it succeeded');
}

/** Runs fn inside a transaction that is always rolled back. */
export async function inRollback<T>(
  pool: Pool,
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    return await fn(client);
  } finally {
    await client.query('ROLLBACK').catch(() => undefined);
    client.release();
  }
}

/** Runs one statement inside a savepoint and returns the error it raised. */
export async function violation(
  client: PoolClient | Client,
  sql: string,
  params: unknown[] = [],
): Promise<DbError> {
  await client.query('SAVEPOINT probe');
  try {
    await client.query(sql, params);
  } catch (error) {
    await client.query('ROLLBACK TO SAVEPOINT probe');
    return error as DbError;
  }
  await client.query('RELEASE SAVEPOINT probe');
  throw new Error('Expected the statement to fail, but it succeeded');
}

export async function one<T extends QueryResultRow>(
  client: Pool | PoolClient | Client,
  sql: string,
  params: unknown[] = [],
): Promise<T> {
  const result = await client.query<T>(sql, params);
  const row = result.rows[0];
  if (result.rows.length !== 1 || row === undefined) {
    throw new Error(`Expected one row, got ${result.rows.length}`);
  }
  return row;
}

function redact(text: string): string {
  let out = text;
  for (const name of ['DB_PASSWORD', 'DB_MIGRATION_PASSWORD']) {
    const secret = process.env[name];
    if (secret) {
      out = out.split(secret).join('[REDACTED]');
      out = out.split(encodeURIComponent(secret)).join('[REDACTED]');
    }
  }
  return out;
}

export interface CommandResult {
  readonly status: number | null;
  readonly output: string;
}

function prismaEnv(overrides: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {
    PATH: setting('PATH'),
    HOME: setting('HOME'),
    CHECKPOINT_DISABLE: '1',
  };
  for (const name of [
    'DB_HOST',
    'DB_PORT',
    'DB_NAME',
    'DB_MIGRATION_USER',
    'DB_MIGRATION_PASSWORD',
    'DB_SSL_CA_FILE',
  ]) {
    env[name] = setting(name);
  }
  return Object.assign(env, overrides);
}

const PRISMA_CLI = join(API_DIR, 'node_modules', 'prisma', 'build', 'index.js');

/**
 * Runs the Prisma CLI asynchronously (the event loop keeps running, so an
 * in-process test server can answer it).
 */
export function runPrismaAsync(
  args: string[],
  overrides: Record<string, string> = {},
): Promise<CommandResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [PRISMA_CLI, ...args], {
      cwd: API_DIR,
      env: prismaEnv(overrides),
      timeout: 120_000,
    });
    let output = '';
    child.stdout.on('data', (chunk: Buffer) => (output += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (output += chunk.toString()));
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, output: redact(output) }));
  });
}

/** Runs the Prisma CLI with only the DB_* settings it needs. */
export function runPrisma(
  args: string[],
  overrides: Record<string, string> = {},
): CommandResult {
  const env = prismaEnv(overrides);
  const result = spawnSync(process.execPath, [PRISMA_CLI, ...args], {
    cwd: API_DIR,
    env,
    encoding: 'utf8',
    timeout: 120_000,
  });
  return {
    status: result.status,
    output: redact(`${result.stdout ?? ''}${result.stderr ?? ''}`),
  };
}

/**
 * Drops every object in the test schema (the schema itself is kept). The
 * fixture check and the DDL run in one transaction on one connection, so
 * the DDL can only reach the database the check accepted. `expected` and
 * `markerTable` are overridable only so tests can prove that a mismatch or
 * an unsafe marker refuses.
 */
export async function resetTestSchema(
  expected: FixtureExpectation = expectedFixture(),
  markerTable: string = FIXTURE_MARKER,
): Promise<void> {
  await withClient(migratorConfig(), async (client) => {
    await client.query('BEGIN');
    try {
      await verifyFixtureIdentity(client, expected, markerTable);
      await client.query(`
        DO $$
        DECLARE r record;
        BEGIN
          FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'gateway' LOOP
            EXECUTE format('DROP TABLE gateway.%I CASCADE', r.tablename);
          END LOOP;
          FOR r IN SELECT sequencename FROM pg_sequences WHERE schemaname = 'gateway' LOOP
            EXECUTE format('DROP SEQUENCE gateway.%I CASCADE', r.sequencename);
          END LOOP;
          FOR r IN SELECT p.oid::regprocedure AS fn FROM pg_proc p
                   JOIN pg_namespace n ON n.oid = p.pronamespace
                   WHERE n.nspname = 'gateway' LOOP
            EXECUTE format('DROP FUNCTION %s CASCADE', r.fn);
          END LOOP;
          FOR r IN SELECT t.typname FROM pg_type t
                   JOIN pg_namespace n ON n.oid = t.typnamespace
                   WHERE n.nspname = 'gateway' AND t.typtype = 'e' LOOP
            EXECUTE format('DROP TYPE gateway.%I CASCADE', r.typname);
          END LOOP;
        END $$`);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
  });
}
