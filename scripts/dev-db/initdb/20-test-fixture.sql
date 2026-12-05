-- Isolated test fixture for zt_test. Runs as the postgres superuser over the
-- container's local socket:
--   - once, when the data volume is first initialised (after 10-*.sql);
--   - from "scripts/dev-db.sh isolate-test" on an existing container.
-- It is idempotent and non-destructive: it changes owners and privileges,
-- never drops data, and does not touch zt_dev's contents.
--
-- Result:
--   sna12_test_migrator  separate credentials; CONNECT to zt_test only; owns
--                        the zt_test "gateway" schema and its objects
--   sna12_migrator       (development) loses all access to zt_test
--   zt_fixture.identity  admin-owned marker that names this database as the
--                        destructive-test fixture. The test migration role
--                        can read it but cannot change it. The test reset
--                        refuses to run unless the marker matches.
--   zt_fixture.identity_column_*_probe
--                        admin-owned copies of the marker on which the test
--                        migration role HAS a column-level INSERT or UPDATE
--                        privilege. Tests use them to prove that the reset
--                        refuses such a marker. The real marker never gets
--                        these privileges.
\set ON_ERROR_STOP on

-- Preflight, before any change. REASSIGN OWNED (below) also transfers
-- SHARED objects that the role owns anywhere in the cluster (databases,
-- tablespaces). Stop if the development migration role owns any.
DO $$
DECLARE
  v_role oid := to_regrole('sna12_migrator');
BEGIN
  IF EXISTS (SELECT 1 FROM pg_database WHERE datdba = v_role)
     OR EXISTS (SELECT 1 FROM pg_tablespace WHERE spcowner = v_role)
     OR EXISTS (SELECT 1 FROM pg_shdepend
                 WHERE dbid = 0 AND deptype = 'o' AND refobjid = v_role) THEN
    RAISE EXCEPTION 'sna12_migrator owns a database, tablespace or other shared object; ownership must be reviewed before isolate-test';
  END IF;
END
$$;
\set test_migrator_password `cat /var/lib/postgresql/zt/secrets/test_migrator_password`
\set fixture_id `cat /var/lib/postgresql/zt/secrets/test_fixture_id`

SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sna12_test_migrator')
  AS create_test_migrator \gset
\if :create_test_migrator
CREATE ROLE sna12_test_migrator WITH LOGIN;
\endif
ALTER ROLE sna12_test_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'test_migrator_password';
\unset test_migrator_password

-- Database-level isolation (pg_hba.conf enforces the same split).
REVOKE ALL ON DATABASE zt_test FROM PUBLIC, sna12_migrator;
REVOKE ALL ON DATABASE zt_dev FROM sna12_test_migrator;
GRANT CONNECT ON DATABASE zt_test TO sna12_test_migrator, sna12_app;

\connect zt_test
REVOKE ALL ON SCHEMA public FROM PUBLIC;

SELECT NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'gateway')
  AS create_gateway \gset
\if :create_gateway
CREATE SCHEMA gateway AUTHORIZATION sna12_test_migrator;
\endif
-- Move everything the development migration role owns IN THIS DATABASE
-- (schema, tables, sequences, functions, types) to the test migration role.
-- Grants made by the old owner are carried over to the new owner.
REASSIGN OWNED BY sna12_migrator TO sna12_test_migrator;
ALTER SCHEMA gateway OWNER TO sna12_test_migrator;
REVOKE ALL ON SCHEMA gateway FROM PUBLIC;
GRANT USAGE ON SCHEMA gateway TO sna12_app;

-- Fixture identity marker, owned by the superuser.
CREATE SCHEMA IF NOT EXISTS zt_fixture AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA zt_fixture FROM PUBLIC;
CREATE TABLE IF NOT EXISTS zt_fixture.identity (
  singleton      boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  purpose        text NOT NULL,
  database_name  text NOT NULL,
  migration_role text NOT NULL,
  fixture_id     text NOT NULL CHECK (fixture_id ~ '^[0-9a-f]{32}$'),
  created_at     timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON zt_fixture.identity FROM PUBLIC;
INSERT INTO zt_fixture.identity (purpose, database_name, migration_role, fixture_id)
VALUES ('zt-gateway-destructive-test-fixture', 'zt_test', 'sna12_test_migrator',
        :'fixture_id')
ON CONFLICT (singleton) DO UPDATE
  SET purpose = EXCLUDED.purpose,
      database_name = EXCLUDED.database_name,
      migration_role = EXCLUDED.migration_role,
      fixture_id = EXCLUDED.fixture_id;
GRANT USAGE ON SCHEMA zt_fixture TO sna12_test_migrator;
GRANT SELECT ON zt_fixture.identity TO sna12_test_migrator;

-- Probe markers for the guard's column-privilege check (see header).
CREATE TABLE IF NOT EXISTS zt_fixture.identity_column_insert_probe
  (LIKE zt_fixture.identity INCLUDING ALL);
CREATE TABLE IF NOT EXISTS zt_fixture.identity_column_update_probe
  (LIKE zt_fixture.identity INCLUDING ALL);
INSERT INTO zt_fixture.identity_column_insert_probe SELECT * FROM zt_fixture.identity
ON CONFLICT (singleton) DO UPDATE
  SET purpose = EXCLUDED.purpose, database_name = EXCLUDED.database_name,
      migration_role = EXCLUDED.migration_role, fixture_id = EXCLUDED.fixture_id;
INSERT INTO zt_fixture.identity_column_update_probe SELECT * FROM zt_fixture.identity
ON CONFLICT (singleton) DO UPDATE
  SET purpose = EXCLUDED.purpose, database_name = EXCLUDED.database_name,
      migration_role = EXCLUDED.migration_role, fixture_id = EXCLUDED.fixture_id;
REVOKE ALL ON zt_fixture.identity_column_insert_probe,
              zt_fixture.identity_column_update_probe FROM PUBLIC;
GRANT SELECT ON zt_fixture.identity_column_insert_probe,
                zt_fixture.identity_column_update_probe TO sna12_test_migrator;
GRANT INSERT (fixture_id) ON zt_fixture.identity_column_insert_probe TO sna12_test_migrator;
GRANT UPDATE (fixture_id) ON zt_fixture.identity_column_update_probe TO sna12_test_migrator;
