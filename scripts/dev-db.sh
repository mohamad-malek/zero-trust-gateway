#!/usr/bin/env bash
# Zero-Trust Gateway: isolated local PostgreSQL 16 for development and tests.
#
# Run this on the HOST, in a normal terminal (not inside a sandboxed editor).
# It needs Docker with a LOCAL endpoint (unix socket) and OpenSSL.
#
#   scripts/dev-db.sh up              create or start the container
#   scripts/dev-db.sh isolate-test    (existing container) give zt_test its own
#                                     migration role and fixture marker
#   scripts/dev-db.sh status          show container, TLS and role state
#   scripts/dev-db.sh down            remove the container, keep the data volume
#   scripts/dev-db.sh destroy --yes   remove container, data volume and local state
#
# Security properties:
#   - The image is pinned by digest; Docker verifies the content.
#   - The port is published on 127.0.0.1 only.
#   - The server accepts TLS connections only (TLS 1.3, SCRAM-SHA-256).
#     Non-TLS connections and remote superuser logins are rejected.
#   - A throwaway development CA signs a certificate for "localhost" only.
#     The CA private key is deleted after signing.
#   - zt_dev and zt_test have separate migration roles. Only zt_test carries
#     the admin-owned fixture marker that the destructive test reset checks.
#   - Random passwords and certificates are kept outside the repository in
#     ${XDG_DATA_HOME:-~/.local/share}/zt-gateway-dev (mode 0700). The script never
#     prints them.
#
# This database is for local development only. It is not the lab database
# on the IDP VM and it never connects to the lab.
set -euo pipefail
umask 077

readonly IMAGE='postgres:16.16-trixie@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a'
readonly CONTAINER='zt-gateway-dev-pg16'
readonly VOLUME='zt-gateway-dev-pg16-data'
readonly BIND_ADDR='127.0.0.1'
readonly HOST_PORT='55432'
readonly STATE_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/zt-gateway-dev"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly CONFIG_DIR="$SCRIPT_DIR/dev-db"
readonly PG_ARGS=(
  postgres
  -c ssl=on
  -c ssl_cert_file=/var/lib/postgresql/zt/tls/server.crt
  -c ssl_key_file=/var/lib/postgresql/zt/tls/server.key
  -c ssl_min_protocol_version=TLSv1.3
  -c password_encryption=scram-sha-256
  -c hba_file=/var/lib/postgresql/zt/pg_hba.conf
  -c log_connections=on
)

die() {
  printf 'dev-db: error: %s\n' "$*" >&2
  exit 1
}
info() { printf 'dev-db: %s\n' "$*"; }

require_tools() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed or not in PATH"
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed or not in PATH"
  [[ -f "$CONFIG_DIR/entrypoint.sh" && -f "$CONFIG_DIR/pg_hba.conf" ]] ||
    die "configuration files missing in $CONFIG_DIR"
}

# Refuse to run against a remote Docker daemon (tcp://, ssh://).
check_local_docker_endpoint() {
  if [[ -n "${DOCKER_HOST:-}" && "$DOCKER_HOST" != unix://* ]]; then
    die "DOCKER_HOST is set to a non-local endpoint; refusing to continue"
  fi
  local ctx endpoint
  ctx="$(docker context show)"
  endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$ctx")"
  [[ "$endpoint" == unix://* ]] ||
    die "Docker context '$ctx' does not use a local unix socket; refusing to continue"
  docker version --format '{{.Server.Version}}' >/dev/null ||
    die "cannot reach the local Docker daemon"
  info "Docker endpoint is local: ${DOCKER_HOST:-$endpoint} (context: $ctx)"
}

new_ec_key_cert() { # $1 key path, $2 cert path, $3 subject, $4 days
  openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$1" -out "$2" -days "$4" -subj "$3" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
}

generate_tls() {
  local tls="$STATE_DIR/tls"
  if [[ -f "$tls/server.crt" && -f "$tls/server.key" && -f "$tls/ca.crt" ]]; then
    return
  fi
  info "Generating development CA and server certificate (localhost only)"
  mkdir -p "$tls"
  chmod 700 "$tls"
  local tmp
  tmp="$(mktemp -d)"
  local subject='/CN=Zero-Trust Gateway Development Database CA'

  new_ec_key_cert "$tmp/ca.key" "$tls/ca.crt" "$subject" 365

  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$tls/server.key" -out "$tmp/server.csr" -subj '/CN=localhost' 2>/dev/null
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:localhost' >"$tmp/server.ext"
  openssl x509 -req -in "$tmp/server.csr" -CA "$tls/ca.crt" -CAkey "$tmp/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days 90 -sha256 \
    -extfile "$tmp/server.ext" -out "$tls/server.crt" 2>/dev/null

  # An unrelated CA with the SAME subject name. Tests use it to prove that
  # clients verify the CA key, not just its name.
  new_ec_key_cert "$tmp/wrong-ca.key" "$tls/wrong-ca.crt" "$subject" 365

  # The CA private keys are not needed after signing: delete them so no other
  # certificate can be issued from this development CA.
  rm -rf "$tmp"
  chmod 600 "$tls/server.key"
  chmod 644 "$tls/ca.crt" "$tls/server.crt" "$tls/wrong-ca.crt"
}

generate_secrets() {
  local dir="$STATE_DIR/secrets" name
  mkdir -p "$dir"
  chmod 700 "$dir"
  for name in postgres_password migrator_password app_password test_migrator_password; do
    if [[ ! -s "$dir/$name" ]]; then
      openssl rand -hex 32 | tr -d '\n' >"$dir/$name"
      chmod 600 "$dir/$name"
    fi
  done
  # Identifies this test fixture; the marker in zt_test must match it.
  if [[ ! -s "$dir/test_fixture_id" ]]; then
    openssl rand -hex 16 | tr -d '\n' >"$dir/test_fixture_id"
    chmod 600 "$dir/test_fixture_id"
  fi
}

write_env_file() { # $1 name (dev|test), $2 database
  local file="$STATE_DIR/$1.env" tmp="$STATE_DIR/.$1.env.tmp"
  local migration_role='sna12_migrator' migration_secret='migrator_password'
  if [[ "$1" == test ]]; then
    migration_role='sna12_test_migrator'
    migration_secret='test_migrator_password'
  fi
  {
    printf '# Generated by scripts/dev-db.sh for the LOCAL development database.\n'
    printf '# Contains local secrets. Never copy into the repository.\n'
    printf 'DB_HOST=localhost\n'
    printf 'DB_PORT=%s\n' "$HOST_PORT"
    printf 'DB_NAME=%s\n' "$2"
    printf 'DB_SSL_CA_FILE=%s\n' "$STATE_DIR/tls/ca.crt"
    printf 'DB_USER=sna12_app\n'
    printf 'DB_PASSWORD=%s\n' "$(cat "$STATE_DIR/secrets/app_password")"
    printf 'DB_MIGRATION_USER=%s\n' "$migration_role"
    printf 'DB_MIGRATION_PASSWORD=%s\n' "$(cat "$STATE_DIR/secrets/$migration_secret")"
    if [[ "$1" == test ]]; then
      printf 'ZT_TEST_FIXTURE_ID=%s\n' "$(cat "$STATE_DIR/secrets/test_fixture_id")"
      printf 'ZT_TEST_WRONG_CA_FILE=%s\n' "$STATE_DIR/tls/wrong-ca.crt"
    fi
  } >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$file"
}

container_exists() { docker container inspect "$CONTAINER" >/dev/null 2>&1; }
container_running() {
  [[ "$(docker container inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" == true ]]
}

wait_until_ready() {
  # The image first runs a temporary socket-only server for initialisation.
  # Probe TCP inside the container so only the final server counts as ready.
  local i
  for i in $(seq 1 60); do
    if docker exec "$CONTAINER" pg_isready -q -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then
      info "PostgreSQL is ready"
      return
    fi
    if [[ "$(docker container inspect -f '{{.State.Running}}' "$CONTAINER")" != true ]]; then
      docker logs --tail 40 "$CONTAINER" >&2 || true
      die "container stopped during startup (see log above)"
    fi
    sleep 1
  done
  die "PostgreSQL did not become ready within 60 seconds"
}

cmd_up() {
  require_tools
  check_local_docker_endpoint
  if container_exists; then
    if container_running; then
      info "container already running"
    else
      # The entrypoint installs every secret file at start, including ones
      # added by later versions of this script.
      generate_secrets
      info "starting existing container"
      docker start "$CONTAINER" >/dev/null
      wait_until_ready
    fi
    if ! grep -q '^ZT_TEST_FIXTURE_ID=' "$STATE_DIR/test.env" 2>/dev/null; then
      info "zt_test is not isolated yet: run 'scripts/dev-db.sh isolate-test'"
    fi
    cmd_status
    return
  fi
  if docker volume inspect "$VOLUME" >/dev/null 2>&1 &&
    [[ ! -s "$STATE_DIR/secrets/app_password" ]]; then
    die "data volume exists but local secrets are missing; run 'destroy --yes' first"
  fi
  if command -v ss >/dev/null 2>&1 &&
    [[ -n "$(ss -Hltn "sport = :$HOST_PORT")" ]]; then
    die "port $HOST_PORT already has a listener"
  fi

  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  generate_tls
  generate_secrets
  write_env_file dev zt_dev
  write_env_file test zt_test

  info "Pulling pinned image"
  docker pull --quiet "$IMAGE" >/dev/null

  info "Creating container $CONTAINER on $BIND_ADDR:$HOST_PORT"
  docker run --detach \
    --name "$CONTAINER" \
    --label org.zero-trust-gateway.purpose=development-database \
    --restart no \
    --security-opt no-new-privileges:true \
    --publish "$BIND_ADDR:$HOST_PORT:5432" \
    --volume "$VOLUME:/var/lib/postgresql/data" \
    --mount "type=bind,src=$STATE_DIR/tls,dst=/zt/tls-src,readonly" \
    --mount "type=bind,src=$STATE_DIR/secrets,dst=/zt/secrets-src,readonly" \
    --mount "type=bind,src=$CONFIG_DIR,dst=/zt/config,readonly" \
    --mount "type=bind,src=$CONFIG_DIR/initdb,dst=/docker-entrypoint-initdb.d,readonly" \
    --env POSTGRES_PASSWORD_FILE=/var/lib/postgresql/zt/secrets/postgres_password \
    --env 'POSTGRES_INITDB_ARGS=--auth-local=peer --auth-host=scram-sha-256' \
    --entrypoint /bin/sh \
    "$IMAGE" /zt/config/entrypoint.sh "${PG_ARGS[@]}" >/dev/null

  wait_until_ready
  cmd_status
  info "Environment files: $STATE_DIR/dev.env and $STATE_DIR/test.env (mode 0600)"
}

cmd_status() {
  require_tools
  if ! container_exists; then
    info "container $CONTAINER does not exist"
    return
  fi
  docker ps --all --filter "name=^/${CONTAINER}\$" \
    --format 'container: {{.Names}}  status: {{.Status}}'
  local published
  published="$(docker port "$CONTAINER" 5432/tcp || true)"
  info "published: ${published:-none}"
  if [[ -n "$published" && "$published" != "$BIND_ADDR:$HOST_PORT" ]]; then
    die "unexpected port publication (expected $BIND_ADDR:$HOST_PORT only)"
  fi
  if [[ -f "$STATE_DIR/tls/server.crt" ]]; then
    openssl x509 -in "$STATE_DIR/tls/server.crt" -noout -subject -enddate \
      -ext subjectAltName 2>/dev/null | sed 's/^/dev-db: certificate: /'
  fi
  if container_running; then
    docker exec -u postgres "$CONTAINER" psql -X -q -At -d postgres -c "
      SELECT 'server: ' || version();
      SELECT 'ssl=' || current_setting('ssl') || ' min_tls=' ||
             current_setting('ssl_min_protocol_version') || ' password_encryption=' ||
             current_setting('password_encryption');
      SELECT 'role ' || rolname || ': login=' || rolcanlogin || ' super=' || rolsuper ||
             ' createdb=' || rolcreatedb || ' createrole=' || rolcreaterole ||
             ' bypassrls=' || rolbypassrls
        FROM pg_roles
        WHERE rolname IN ('sna12_migrator', 'sna12_test_migrator', 'sna12_app')
        ORDER BY rolname;
      SELECT 'connect ' || d.datname || ': ' ||
             string_agg(r.rolname, ',' ORDER BY r.rolname)
               FILTER (WHERE has_database_privilege(r.oid, d.oid, 'CONNECT'))
        FROM pg_database d
        CROSS JOIN pg_roles r
        WHERE d.datname IN ('zt_dev', 'zt_test')
          AND r.rolname IN ('sna12_migrator', 'sna12_test_migrator', 'sna12_app')
        GROUP BY d.datname ORDER BY d.datname;
      SELECT 'pg_hba.conf errors: ' || count(*) FROM pg_hba_file_rules
        WHERE error IS NOT NULL;" |
      sed 's/^/dev-db: /'
    docker exec -u postgres "$CONTAINER" psql -X -q -At -d zt_test -c "
      SELECT 'zt_test fixture marker: ' || purpose || ' db=' || database_name ||
             ' role=' || migration_role || ' owner=' ||
             pg_get_userbyid((SELECT relowner FROM pg_class
                               WHERE oid = 'zt_fixture.identity'::regclass))
        FROM zt_fixture.identity;
      SELECT 'zt_test gateway schema owner: ' || pg_get_userbyid(nspowner)
        FROM pg_namespace WHERE nspname = 'gateway';" 2>/dev/null |
      sed 's/^/dev-db: /' || info "zt_test fixture marker: missing"
  fi
}

# Non-destructive, idempotent upgrade of an EXISTING container: gives zt_test
# its own migration role and the admin-owned fixture marker, and removes the
# development migration role's access to zt_test. zt_dev data is untouched;
# no database is dropped. A fresh 'up' does the same through initdb.
cmd_isolate_test() {
  require_tools
  check_local_docker_endpoint
  container_running || die "container $CONTAINER is not running; run 'up' first"
  [[ -s "$STATE_DIR/secrets/app_password" ]] || die "local secrets are missing"
  generate_secrets
  info "Installing pg_hba.conf and secrets into the container"
  docker exec -u root "$CONTAINER" /bin/sh /zt/config/install-files.sh
  local hba_errors
  hba_errors="$(docker exec -u postgres "$CONTAINER" psql -X -q -At -d postgres -c \
    'SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL')"
  [[ "$hba_errors" == 0 ]] || die "new pg_hba.conf has errors; it was NOT loaded"
  info "Creating the test migration role and the zt_test fixture marker"
  docker exec -u postgres "$CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -d postgres \
    -f /docker-entrypoint-initdb.d/20-test-fixture.sql >/dev/null
  info "Reloading the server configuration (pg_hba.conf)"
  docker exec -u postgres "$CONTAINER" psql -X -q -At -d postgres \
    -c 'SELECT pg_reload_conf()' >/dev/null
  write_env_file test zt_test
  info "Rewrote $STATE_DIR/test.env (mode 0600); dev.env is unchanged"
  cmd_status
}

cmd_down() {
  require_tools
  check_local_docker_endpoint
  if container_exists; then
    docker rm --force "$CONTAINER" >/dev/null
    info "container removed (data volume $VOLUME kept)"
  else
    info "container $CONTAINER does not exist"
  fi
}

cmd_destroy() {
  [[ "${1:-}" == "--yes" ]] || die "destroy deletes all local development data; run 'destroy --yes'"
  require_tools
  check_local_docker_endpoint
  if container_exists; then docker rm --force "$CONTAINER" >/dev/null; fi
  if docker volume inspect "$VOLUME" >/dev/null 2>&1; then docker volume rm "$VOLUME" >/dev/null; fi
  case "$STATE_DIR" in
    */zt-gateway-dev) rm -rf -- "$STATE_DIR" ;;
    *) die "unexpected state directory path" ;;
  esac
  info "container, data volume and local state removed"
}

case "${1:-}" in
  up) cmd_up ;;
  isolate-test) cmd_isolate_test ;;
  status) cmd_status ;;
  down) cmd_down ;;
  destroy) cmd_destroy "${2:-}" ;;
  *)
    printf 'usage: %s up | isolate-test | status | down | destroy --yes\n' "$0" >&2
    exit 2
    ;;
esac
