/**
 * Prisma CLI configuration (migrations only; the running API does not use it).
 *
 * The CLI connects as the MIGRATION role over verified TLS. The connection
 * URL is built from separate DB_* variables, so there is no option to turn
 * TLS off. Without any DB_* variables the datasource is omitted, which is
 * enough for `prisma validate` and `prisma generate` (as in CI).
 *
 * Set ZT_ENV_FILE to load variables from a file (for example the file
 * written by scripts/dev-db.sh). Variables already in the environment win.
 */
import { mkdtempSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { defineConfig } from 'prisma/config';

const DATABASE_SCHEMA = 'gateway';
const REQUIRED = [
  'DB_HOST',
  'DB_PORT',
  'DB_NAME',
  'DB_MIGRATION_USER',
  'DB_MIGRATION_PASSWORD',
  'DB_SSL_CA_FILE',
] as const;

const envFile = process.env['ZT_ENV_FILE'];
if (envFile !== undefined && envFile !== '') {
  process.loadEnvFile(envFile);
}

function migrationUrl(): string | undefined {
  const values = REQUIRED.map((name) => process.env[name]);
  if (values.every((value) => value === undefined)) {
    return undefined;
  }
  const missing = REQUIRED.filter((name) => !process.env[name]);
  if (missing.length > 0) {
    throw new Error(`Missing database settings: ${missing.join(', ')}`);
  }
  const [host, port, database, user, password, caFile] = values as string[];
  if (!isAbsolute(caFile as string)) {
    throw new Error('DB_SSL_CA_FILE must be an absolute path');
  }
  const url = new URL('postgresql://placeholder');
  url.hostname = host as string;
  url.port = port as string;
  url.pathname = `/${encodeURIComponent(database as string)}`;
  url.username = encodeURIComponent(user as string);
  url.password = encodeURIComponent(password as string);
  url.searchParams.set('schema', DATABASE_SCHEMA);
  // Require TLS, trust only the given CA file and verify the certificate
  // strictly (chain and host name).
  url.searchParams.set('sslmode', 'require');
  url.searchParams.set('sslcert', caFile as string);
  url.searchParams.set('sslaccept', 'strict');
  url.searchParams.set('application_name', 'zero-trust-gateway-migrate');
  return url.toString();
}

/**
 * A new, private (mode 0700), empty directory for SSL_CERT_DIR. It does not
 * depend on DB_SSL_CA_FILE. SSL_CERT_DIR is a colon-separated LIST, so the
 * path must contain no colon. The directory is removed when this process
 * exits (rmdir only removes it while it is still empty).
 */
function emptyCertDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'zt-prisma-no-ca-'));
  const remove = (): void => {
    try {
      rmdirSync(dir);
    } catch {
      // Already removed, or not empty: leave it for inspection.
    }
  };
  if (dir.includes(':')) {
    remove();
    throw new Error(
      'The temporary directory path contains ":"; set TMPDIR to a path without ":"',
    );
  }
  process.once('exit', remove);
  return dir;
}

const url = migrationUrl();

if (url !== undefined) {
  // Trust ONLY the approved CA. The schema engine (tokio-postgres with
  // native-tls on the system OpenSSL) ADDS `sslcert` to OpenSSL's default
  // trust store, so a certificate from any system root would also be
  // accepted. OpenSSL builds that default store from SSL_CERT_FILE and
  // SSL_CERT_DIR, which the engine inherits from this process:
  //   - SSL_CERT_FILE: the approved CA only (a single file, not a list);
  //   - SSL_CERT_DIR: a private empty directory, so no directory
  //     certificate (for example /etc/ssl/certs) is trusted. It is never
  //     derived from the CA path: a CA path with ":" would be split into
  //     several directories.
  // Only this CLI process and its engine are affected; system trust is not
  // changed. Verification stays strict (sslaccept=strict above).
  process.env['SSL_CERT_FILE'] = process.env['DB_SSL_CA_FILE'];
  process.env['SSL_CERT_DIR'] = emptyCertDir();
}

export default defineConfig({
  schema: 'prisma/schema.prisma',
  migrations: { path: 'prisma/migrations' },
  ...(url === undefined ? {} : { datasource: { url } }),
});
