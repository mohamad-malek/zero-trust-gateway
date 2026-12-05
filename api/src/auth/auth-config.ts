/**
 * Authentication configuration: LDAPS directory, JWT signing key and MFA
 * secret encryption key.
 *
 * Every value is validated before the application is created. A missing or
 * invalid value stops startup with a fixed message that never contains the
 * supplied value. There is no setting to disable TLS, certificate checks or
 * MFA: plain ldap:// URLs are refused.
 */
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';

export interface LdapConfig {
  /** ldaps://host[:port] only. */
  readonly url: string;
  /** Host name from the URL; the server certificate must match it. */
  readonly host: string;
  /** PEM text of the trusted CA certificate(s). */
  readonly caPem: string;
  /** Service account used only to look up a user's entry (search). */
  readonly bindDn: string;
  readonly bindPassword: string;
  /** Container of user entries, e.g. cn=users,cn=accounts,dc=aegis,dc=test. */
  readonly userBaseDn: string;
  /** Connection and per-operation timeout in milliseconds. */
  readonly timeoutMs: number;
}

export interface AuthConfig {
  readonly ldap: LdapConfig;
  /** HS256 master key (at least 256 bits); purpose keys are derived from it. */
  readonly jwtSigningKey: Buffer;
  /** AES-256-GCM key for TOTP secrets (exactly 256 bits). */
  readonly mfaEncryptionKey: Buffer;
  /** Version byte written into every MFA envelope (1-255). */
  readonly mfaKeyId: number;
}

export type AuthSetting =
  | 'LDAP_URL'
  | 'LDAP_CA_FILE'
  | 'LDAP_BIND_DN'
  | 'LDAP_BIND_PASSWORD'
  | 'LDAP_USER_BASE_DN'
  | 'LDAP_TIMEOUT_MS'
  | 'AUTH_JWT_SIGNING_KEY'
  | 'AUTH_MFA_ENCRYPTION_KEY'
  | 'AUTH_MFA_KEY_ID'
  | 'AUTH_KEYS_DISTINCT';

export const AUTH_CONFIG_ERROR_MESSAGES: Readonly<Record<AuthSetting, string>> =
  Object.freeze({
    LDAP_URL:
      'LDAP_URL must be ldaps://<host name>[:port]; plain LDAP is not allowed',
    LDAP_CA_FILE:
      'LDAP_CA_FILE must be an absolute path to a readable PEM CA certificate',
    LDAP_BIND_DN: 'LDAP_BIND_DN must be a distinguished name',
    LDAP_BIND_PASSWORD: 'LDAP_BIND_PASSWORD must be set',
    LDAP_USER_BASE_DN: 'LDAP_USER_BASE_DN must be a distinguished name',
    LDAP_TIMEOUT_MS:
      'LDAP_TIMEOUT_MS must be a whole number from 1000 to 30000',
    AUTH_JWT_SIGNING_KEY:
      'AUTH_JWT_SIGNING_KEY must be base64 for at least 32 random bytes',
    AUTH_MFA_ENCRYPTION_KEY:
      'AUTH_MFA_ENCRYPTION_KEY must be base64 for exactly 32 random bytes',
    AUTH_MFA_KEY_ID: 'AUTH_MFA_KEY_ID must be a whole number from 1 to 255',
    AUTH_KEYS_DISTINCT:
      'AUTH_JWT_SIGNING_KEY and AUTH_MFA_ENCRYPTION_KEY must be different keys',
  });

export class AuthConfigError extends Error {
  readonly setting: AuthSetting;

  constructor(setting: AuthSetting) {
    super(AUTH_CONFIG_ERROR_MESSAGES[setting]);
    this.name = 'AuthConfigError';
    this.setting = setting;
  }
}

type EnvSource = Readonly<Record<string, string | undefined>>;

const DEFAULT_LDAP_TIMEOUT_MS = 5_000;
const HOST_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
/** Host names only (no IP literals): the certificate must name the host. */
const LDAPS_URL_PATTERN = new RegExp(
  `^ldaps://(?<host>${HOST_LABEL}(?:\\.${HOST_LABEL})*)(?::(?<port>[1-9][0-9]{0,4}))?$`,
);
/** Simple attr=value RDNs, comma separated; no escapes or multi-valued RDNs. */
const DN_PATTERN =
  /^[a-zA-Z][a-zA-Z0-9-]*=[^,=+<>#;\\"\s][^,=+<>#;\\"]*(,[a-zA-Z][a-zA-Z0-9-]*=[^,=+<>#;\\"\s][^,=+<>#;\\"]*)*$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;
const KEY_ID_PATTERN = /^[1-9][0-9]{0,2}$/;
const TIMEOUT_PATTERN = /^[1-9][0-9]{3,4}$/;

function required(env: EnvSource, setting: AuthSetting): string {
  const value = env[setting];
  if (value === undefined || value === '') {
    throw new AuthConfigError(setting);
  }
  return value;
}

function parseLdapUrl(raw: string): { url: string; host: string } {
  const match = LDAPS_URL_PATTERN.exec(raw);
  const host = match?.groups?.['host'];
  const rawPort = match?.groups?.['port'];
  if (match === null || host === undefined || host.length > 253) {
    throw new AuthConfigError('LDAP_URL');
  }
  // The last label of a host name is never all digits (rejects IPv4 forms).
  if (/(^|\.)\d+$/.test(host)) {
    throw new AuthConfigError('LDAP_URL');
  }
  const port = rawPort === undefined ? 636 : Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new AuthConfigError('LDAP_URL');
  }
  return { url: `ldaps://${host}:${port}`, host };
}

function readCaPem(path: string): string {
  if (!isAbsolute(path)) {
    throw new AuthConfigError('LDAP_CA_FILE');
  }
  let pem: string;
  try {
    pem = readFileSync(path, 'utf8');
    // Must parse as a real X.509 certificate (the first one in the file).
    new X509Certificate(pem);
  } catch {
    throw new AuthConfigError('LDAP_CA_FILE');
  }
  return pem;
}

function parseDn(raw: string, setting: AuthSetting): string {
  if (raw.length > 512 || !DN_PATTERN.test(raw)) {
    throw new AuthConfigError(setting);
  }
  return raw;
}

function parseTimeout(raw: string | undefined): number {
  if (raw === undefined) {
    return DEFAULT_LDAP_TIMEOUT_MS;
  }
  const value = Number(raw);
  if (!TIMEOUT_PATTERN.test(raw) || value < 1000 || value > 30000) {
    throw new AuthConfigError('LDAP_TIMEOUT_MS');
  }
  return value;
}

function parseKey(
  raw: string,
  setting: 'AUTH_JWT_SIGNING_KEY' | 'AUTH_MFA_ENCRYPTION_KEY',
): Buffer {
  if (!BASE64_PATTERN.test(raw)) {
    throw new AuthConfigError(setting);
  }
  const key = Buffer.from(raw.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const exact = setting === 'AUTH_MFA_ENCRYPTION_KEY';
  if (exact ? key.length !== 32 : key.length < 32 || key.length > 128) {
    throw new AuthConfigError(setting);
  }
  // Reject trivially weak keys such as all zero bytes or one repeated byte.
  if (new Set(key).size < 8) {
    throw new AuthConfigError(setting);
  }
  return key;
}

function parseKeyId(raw: string | undefined): number {
  if (raw === undefined) {
    return 1;
  }
  const value = Number(raw);
  if (!KEY_ID_PATTERN.test(raw) || value > 255) {
    throw new AuthConfigError('AUTH_MFA_KEY_ID');
  }
  return value;
}

/**
 * Validates the environment and returns an immutable configuration.
 * @throws AuthConfigError if any value is missing or invalid.
 */
export function loadAuthConfig(env: EnvSource): AuthConfig {
  const { url, host } = parseLdapUrl(required(env, 'LDAP_URL'));
  const ldap: LdapConfig = Object.freeze({
    url,
    host,
    caPem: readCaPem(required(env, 'LDAP_CA_FILE')),
    bindDn: parseDn(required(env, 'LDAP_BIND_DN'), 'LDAP_BIND_DN'),
    bindPassword: required(env, 'LDAP_BIND_PASSWORD'),
    userBaseDn: parseDn(
      required(env, 'LDAP_USER_BASE_DN'),
      'LDAP_USER_BASE_DN',
    ),
    timeoutMs: parseTimeout(env['LDAP_TIMEOUT_MS']),
  });
  const jwtSigningKey = parseKey(
    required(env, 'AUTH_JWT_SIGNING_KEY'),
    'AUTH_JWT_SIGNING_KEY',
  );
  const mfaEncryptionKey = parseKey(
    required(env, 'AUTH_MFA_ENCRYPTION_KEY'),
    'AUTH_MFA_ENCRYPTION_KEY',
  );
  if (
    jwtSigningKey.subarray(0, 32).equals(mfaEncryptionKey) ||
    jwtSigningKey.equals(mfaEncryptionKey)
  ) {
    throw new AuthConfigError('AUTH_KEYS_DISTINCT');
  }
  return Object.freeze({
    ldap,
    jwtSigningKey,
    mfaEncryptionKey,
    mfaKeyId: parseKeyId(env['AUTH_MFA_KEY_ID']),
  });
}
