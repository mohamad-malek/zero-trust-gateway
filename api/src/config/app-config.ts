/**
 * Application configuration for the Zero-Trust Gateway API.
 *
 * Values come from environment variables and are validated before the
 * application is created. Invalid values stop startup; they are never
 * silently replaced with defaults.
 */

/** The only bind address allowed (IPv4 loopback). */
export const LOOPBACK_HOST = '127.0.0.1';

/** Port used when PORT is not set. */
export const DEFAULT_PORT = 3000;

const MIN_PORT = 1;
const MAX_PORT = 65535;

/** Decimal digits only, no sign, no leading zero, at most 5 digits. */
const PORT_PATTERN = /^[1-9][0-9]{0,4}$/;

export interface AppConfig {
  readonly host: typeof LOOPBACK_HOST;
  readonly port: number;
}

/** Configuration settings that can fail validation. */
export type ConfigSetting = 'PORT' | 'HOST' | 'GW_PROXY_TOKEN_SHA256';

/**
 * Fixed, safe descriptions of each validation rule. They never contain
 * the value that was supplied.
 */
export const CONFIG_ERROR_MESSAGES: Readonly<Record<ConfigSetting, string>> =
  Object.freeze({
    PORT: `PORT must be a whole number from ${MIN_PORT} to ${MAX_PORT}`,
    HOST: `HOST must be ${LOOPBACK_HOST}; non-loopback binding is not allowed`,
    GW_PROXY_TOKEN_SHA256:
      'GW_PROXY_TOKEN_SHA256 must be a SHA-256 digest of 64 hexadecimal characters',
  });

/** Raised when a configuration value is invalid. */
export class ConfigValidationError extends Error {
  readonly setting: ConfigSetting;

  constructor(setting: ConfigSetting) {
    super(CONFIG_ERROR_MESSAGES[setting]);
    this.name = 'ConfigValidationError';
    this.setting = setting;
  }
}

type EnvSource = Readonly<Record<string, string | undefined>>;

function parsePort(raw: string | undefined): number {
  if (raw === undefined) {
    return DEFAULT_PORT;
  }
  if (!PORT_PATTERN.test(raw)) {
    throw new ConfigValidationError('PORT');
  }
  const port = Number(raw);
  if (port < MIN_PORT || port > MAX_PORT) {
    throw new ConfigValidationError('PORT');
  }
  return port;
}

function parseHost(raw: string | undefined): typeof LOOPBACK_HOST {
  if (raw === undefined || raw === LOOPBACK_HOST) {
    return LOOPBACK_HOST;
  }
  throw new ConfigValidationError('HOST');
}

/**
 * Validates the environment and returns an immutable configuration.
 * @throws ConfigValidationError if any value is invalid.
 */
export function loadAppConfig(env: EnvSource): AppConfig {
  return Object.freeze({
    host: parseHost(env['HOST']),
    port: parsePort(env['PORT']),
  });
}

export interface TrustedProxyConfig {
  /** SHA-256 digest of the token that the local reverse proxy sends. */
  readonly tokenDigest: Buffer;
}

/**
 * Optional trusted reverse proxy (nginx on this host). GW_PROXY_TOKEN_SHA256
 * is the SHA-256 (64 hex characters) of the secret that nginx sends in
 * X-GW-Proxy-Token; the API never holds the secret itself. Unset means "no
 * trusted proxy" (optional direct mode): every forwarding header is ignored
 * and the TCP peer is the client address. A variable that is set, even to
 * an empty string, must be a digest: an empty value is a mistake that must
 * not silently switch the proxy off.
 * @throws ConfigValidationError if the value is set but not a digest.
 */
export function loadTrustedProxyConfig(
  env: EnvSource,
): TrustedProxyConfig | null {
  const raw = env['GW_PROXY_TOKEN_SHA256'];
  if (raw === undefined) {
    return null;
  }
  if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
    throw new ConfigValidationError('GW_PROXY_TOKEN_SHA256');
  }
  return Object.freeze({ tokenDigest: Buffer.from(raw, 'hex') });
}
