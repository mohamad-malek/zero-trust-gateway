/**
 * Least privilege: role attributes, catalog privileges and live attempts.
 */
import type { Pool } from 'pg';
import {
  appConfig,
  failure,
  loadTestEnv,
  newPool,
  one,
  setting,
} from './db-test-env';

loadTestEnv();

const ROLES = ['sna12_app', 'sna12_migrator', 'sna12_test_migrator'];

let app: Pool;
beforeAll(() => {
  app = newPool(appConfig(), 2);
});
afterAll(async () => {
  await app.end();
});

describe('role attributes', () => {
  it('no application role has administrative attributes or memberships', async () => {
    const roles = await app.query<{
      rolname: string;
      rolsuper: boolean;
      rolcreatedb: boolean;
      rolcreaterole: boolean;
      rolreplication: boolean;
      rolbypassrls: boolean;
      rolinherit: boolean;
    }>(
      `SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication,
              rolbypassrls, rolinherit
         FROM pg_roles WHERE rolname = ANY($1)
        ORDER BY rolname`,
      [ROLES],
    );
    expect(roles.rows).toHaveLength(3);
    for (const role of roles.rows) {
      expect(role).toMatchObject({
        rolsuper: false,
        rolcreatedb: false,
        rolcreaterole: false,
        rolreplication: false,
        rolbypassrls: false,
        rolinherit: false,
      });
    }
    const memberships = await one<{ n: string }>(
      app,
      `SELECT count(*) AS n FROM pg_auth_members m
         JOIN pg_roles r ON r.oid = m.member
        WHERE r.rolname = ANY($1)`,
      [ROLES],
    );
    expect(memberships.n).toBe('0');
  });

  it('has no database CREATE/TEMP rights and only USAGE on the gateway schema', async () => {
    const row = await one<Record<string, boolean>>(
      app,
      `SELECT
         has_database_privilege('sna12_app', current_database(), 'CREATE') AS app_db_create,
         has_database_privilege('sna12_app', current_database(), 'TEMP') AS app_db_temp,
         has_database_privilege($1, current_database(), 'CREATE') AS mig_db_create,
         has_database_privilege($1, current_database(), 'TEMP') AS mig_db_temp,
         has_schema_privilege('sna12_app', 'gateway', 'USAGE') AS app_schema_usage,
         has_schema_privilege('sna12_app', 'gateway', 'CREATE') AS app_schema_create,
         has_schema_privilege('sna12_app', 'public', 'USAGE') AS app_public_usage,
         has_schema_privilege('sna12_app', 'public', 'CREATE') AS app_public_create`,
      [setting('DB_MIGRATION_USER')],
    );
    expect(row).toEqual({
      app_db_create: false,
      app_db_temp: false,
      mig_db_create: false,
      mig_db_temp: false,
      app_schema_usage: true,
      app_schema_create: false,
      app_public_usage: false,
      app_public_create: false,
    });
  });
});

describe('runtime table privileges', () => {
  it('match the reviewed grant matrix exactly', async () => {
    const grants = await app.query<{ table_name: string; privileges: string }>(
      `SELECT table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) AS privileges
         FROM information_schema.role_table_grants
        WHERE grantee = 'sna12_app' AND table_schema = 'gateway'
        GROUP BY table_name ORDER BY table_name`,
    );
    expect(
      Object.fromEntries(grants.rows.map((r) => [r.table_name, r.privileges])),
    ).toEqual({
      access_requests: 'INSERT,SELECT,UPDATE',
      audit_log: 'INSERT,SELECT',
      certificates: 'INSERT,SELECT,UPDATE',
      role_permissions: 'DELETE,INSERT,SELECT,UPDATE',
      roles: 'INSERT,SELECT,UPDATE',
      servers: 'INSERT,SELECT,UPDATE',
      sessions: 'INSERT,SELECT,UPDATE',
      user_roles: 'DELETE,INSERT,SELECT',
      users: 'INSERT,SELECT,UPDATE',
    });
  });

  it.each([
    ['create a table in gateway', 'CREATE TABLE gateway.zt_probe (id int)'],
    ['create a table in public', 'CREATE TABLE public.zt_probe (id int)'],
    ['create a temporary table', 'CREATE TEMP TABLE zt_probe (id int)'],
    ['create a schema', 'CREATE SCHEMA zt_probe'],
    [
      'create a function',
      "CREATE FUNCTION gateway.zt_probe() RETURNS int LANGUAGE sql AS 'SELECT 1'",
    ],
    ['alter a table', 'ALTER TABLE gateway.users ADD COLUMN zt_probe int'],
    ['drop a table', 'DROP TABLE gateway.sessions'],
    ['truncate users', 'TRUNCATE gateway.users'],
    ['delete users', 'DELETE FROM gateway.users'],
    ['delete servers', 'DELETE FROM gateway.servers'],
    ['delete roles', 'DELETE FROM gateway.roles'],
    ['delete access requests', 'DELETE FROM gateway.access_requests'],
    ['delete certificates', 'DELETE FROM gateway.certificates'],
    ['delete sessions', 'DELETE FROM gateway.sessions'],
    ['update the audit log', "UPDATE gateway.audit_log SET action = 'x'"],
    ['delete from the audit log', 'DELETE FROM gateway.audit_log'],
    ['truncate the audit log', 'TRUNCATE gateway.audit_log'],
    [
      'disable audit triggers',
      'ALTER TABLE gateway.audit_log DISABLE TRIGGER ALL',
    ],
    ['read migration history', 'SELECT * FROM gateway._prisma_migrations'],
    ['use the audit sequence', "SELECT nextval('gateway.audit_log_id_seq')"],
    [
      'switch to the migration role',
      `SET ROLE ${setting('DB_MIGRATION_USER')}`,
    ],
    ['switch to the development migration role', 'SET ROLE sna12_migrator'],
  ])('cannot %s', async (_label, sql) => {
    const error = await failure(app.query(sql));
    expect(error.code).toBe('42501');
  });
});
