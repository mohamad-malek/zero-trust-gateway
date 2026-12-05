/**
 * Runtime database configuration for the Zero-Trust Gateway API.
 *
 * The API connects as the restricted runtime role over TLS. TLS cannot be
 * switched off: there is no setting for it. The server certificate must
 * chain to the CA file given in DB_SSL_CA_FILE and match DB_HOST.
 *
 * Validation errors use fixed messages that never contain the supplied
 * value (passwords and paths are not echoed).
 */
import { isAbsolute } from 'node:path';

/** All application tables live in this PostgreSQL schema. */
export const DATABASE_SCHEMA = 'gateway';

export interface DatabaseConfig {
  readonly host: string;
  readonly port: number;
  readonly database: string;
  readonly user: string;
  readonly password: string;
  readonly sslCaFile: string;
}

export type DatabaseSetting =
  | 'DB_HOST'
  | 'DB_PORT'
  | 'DB_NAME'
  | 'DB_USER'
  | 'DB_PASSWORD'
  | 'DB_SSL_CA_FILE';

export const DATABASE_CONFIG_ERROR_MESSAGES: Readonly<
  Record<DatabaseSetting, string>
> = Object.freeze({
  DB_HOST: 'DB_HOST must be a host name or IPv4 address',
  DB_PORT: 'DB_PORT must be a whole number from 1 to 65535',
  DB_NAME: 'DB_NAME must be a lowercase PostgreSQL identifier',
  DB_USER: 'DB_USER must be a lowercase PostgreSQL identifier',
  DB_PASSWORD: 'DB_PASSWORD must be set',
  DB_SSL_CA_FILE: 'DB_SSL_CA_FILE must be an absolute path to a CA certificate',
});

export class DatabaseConfigError extends Error {
  readonly setting: DatabaseSetting;

  constructor(setting: DatabaseSetting) {
    super(DATABASE_CONFIG_ERROR_MESSAGES[setting]);
    this.name = 'DatabaseConfigError';
    this.setting = setting;
  }
}

const HOSTNAME_PATTERN =
  /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const IPV4_PATTERN =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const PORT_PATTERN = /^[1-9][0-9]{0,4}$/;
const IDENTIFIER_PATTERN = /^[a-z_][a-z0-9_]{0,62}$/;

type EnvSource = Readonly<Record<string, string | undefined>>;

function required(env: EnvSource, setting: DatabaseSetting): string {
  const value = env[setting];
  if (value === undefined || value === '') {
    throw new DatabaseConfigError(setting);
  }
  return value;
}

function parseHost(raw: string): string {
  if (IPV4_PATTERN.test(raw)) {
    return raw;
  }
  // A host name's last label is never all digits (RFC 3696), so
  // malformed addresses such as 999.1.1.1 are not accepted as names.
  if (HOSTNAME_PATTERN.test(raw) && !/(^|\.)\d+$/.test(raw)) {
    return raw;
  }
  throw new DatabaseConfigError('DB_HOST');
}

function parsePort(raw: string): number {
  const port = Number(raw);
  if (!PORT_PATTERN.test(raw) || port > 65535) {
    throw new DatabaseConfigError('DB_PORT');
  }
  return port;
}

function parseIdentifier(raw: string, setting: 'DB_NAME' | 'DB_USER'): string {
  if (!IDENTIFIER_PATTERN.test(raw)) {
    throw new DatabaseConfigError(setting);
  }
  return raw;
}

/**
 * Validates the environment and returns an immutable configuration.
 * @throws DatabaseConfigError if any value is missing or invalid.
 */
export function loadDatabaseConfig(env: EnvSource): DatabaseConfig {
  const sslCaFile = required(env, 'DB_SSL_CA_FILE');
  if (!isAbsolute(sslCaFile)) {
    throw new DatabaseConfigError('DB_SSL_CA_FILE');
  }
  return Object.freeze({
    host: parseHost(required(env, 'DB_HOST')),
    port: parsePort(required(env, 'DB_PORT')),
    database: parseIdentifier(required(env, 'DB_NAME'), 'DB_NAME'),
    user: parseIdentifier(required(env, 'DB_USER'), 'DB_USER'),
    password: required(env, 'DB_PASSWORD'),
    sslCaFile,
  });
}
