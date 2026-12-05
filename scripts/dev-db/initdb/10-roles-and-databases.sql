-- Runs ONCE, when the data volume is first initialised, as the postgres
-- superuser over the container's local socket.
--
-- Creates the same role split planned for the lab database:
--   sna12_migrator  owns the "gateway" schema in zt_dev and applies migrations
--   sna12_app       runtime role: CONNECT + schema USAGE only here; table
--                   rights are granted by the reviewed migration
-- The isolated test database (zt_test) and its own migration role are set
-- up by 20-test-fixture.sql. No role is a superuser or can create
-- databases, roles or temp tables.
\set ON_ERROR_STOP on
\set migrator_password `cat /var/lib/postgresql/zt/secrets/migrator_password`
\set app_password `cat /var/lib/postgresql/zt/secrets/app_password`

CREATE ROLE sna12_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'migrator_password';
CREATE ROLE sna12_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 40 PASSWORD :'app_password';
\unset migrator_password
\unset app_password

CREATE DATABASE zt_dev OWNER postgres;
CREATE DATABASE zt_test OWNER postgres;
REVOKE ALL ON DATABASE zt_dev, zt_test FROM PUBLIC;
GRANT CONNECT ON DATABASE zt_dev TO sna12_migrator, sna12_app;

\connect zt_dev
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA gateway AUTHORIZATION sna12_migrator;
REVOKE ALL ON SCHEMA gateway FROM PUBLIC;
GRANT USAGE ON SCHEMA gateway TO sna12_app;
