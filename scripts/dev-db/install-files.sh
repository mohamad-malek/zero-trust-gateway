#!/bin/sh
# Installs the TLS key and certificate, secrets and pg_hba.conf into a
# private directory owned by "postgres". Runs as root inside the container:
# from entrypoint.sh at every start, and from "dev-db.sh isolate-test".
#
# Host files are bind-mounted read-only and owned by the host user.
# PostgreSQL requires its TLS key to be owned by the server user with mode
# 0600, so the files are copied rather than used in place.
set -eu

dest=/var/lib/postgresql/zt
install -d -o postgres -g postgres -m 0700 "$dest" "$dest/tls" "$dest/secrets"
install -o postgres -g postgres -m 0600 /zt/tls-src/server.key "$dest/tls/server.key"
install -o postgres -g postgres -m 0644 /zt/tls-src/server.crt "$dest/tls/server.crt"
for name in postgres_password migrator_password app_password \
  test_migrator_password test_fixture_id; do
  install -o postgres -g postgres -m 0600 "/zt/secrets-src/$name" "$dest/secrets/$name"
done
install -o postgres -g postgres -m 0600 /zt/config/pg_hba.conf "$dest/pg_hba.conf"
