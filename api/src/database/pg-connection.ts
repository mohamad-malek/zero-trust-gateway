/**
 * Verified-TLS connection settings for the `pg` driver (no Prisma import,
 * so scripts and test setup can use it directly).
 */
import { readFileSync } from 'node:fs';
import type { ConnectionOptions } from 'node:tls';
import type { PoolConfig } from 'pg';
import { DatabaseConfigError, type DatabaseConfig } from './database-config';

/**
 * TLS options: trust only the configured CA, always verify the chain and
 * the host name, TLS 1.3 only. `pg` checks the certificate against the
 * configured host (including IP addresses).
 */
export function createTlsOptions(config: DatabaseConfig): ConnectionOptions {
  let ca: string;
  try {
    ca = readFileSync(config.sslCaFile, 'utf8');
  } catch {
    throw new DatabaseConfigError('DB_SSL_CA_FILE');
  }
  return { ca, rejectUnauthorized: true, minVersion: 'TLSv1.3' };
}

export function createPoolConfig(config: DatabaseConfig): PoolConfig {
  return {
    host: config.host,
    port: config.port,
    database: config.database,
    user: config.user,
    password: config.password,
    ssl: createTlsOptions(config),
    application_name: 'zero-trust-gateway-api',
    max: 10,
    connectionTimeoutMillis: 5_000,
    idleTimeoutMillis: 30_000,
  };
}
