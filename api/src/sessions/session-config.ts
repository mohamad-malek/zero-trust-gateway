/**
 * Configuration of the internal gateway-shell endpoints (validated at
 * startup, like the certificate settings).
 *
 *   GW_INTERNAL_TOKEN_SHA256   SHA-256 (64 hex characters) of the secret that
 *                              the gateway shell's service account presents.
 *                              The API stores only the digest; the secret
 *                              itself lives in a file that only that service
 *                              account can read.
 *   GW_SESSION_SOURCE_ADDRESS  The Gateway's own IPv4 address on the target
 *                              network. It goes into the second-hop
 *                              certificate (source-address) so a stolen
 *                              certificate is useless anywhere else.
 *
 * Both settings are all-or-none. With neither, /internal/* is DISABLED and
 * fails closed (503). A partial or invalid set stops startup. Messages never
 * contain the supplied values.
 */
export const SESSION_CONFIG = Symbol('SESSION_CONFIG');

export interface SessionConfig {
  /** SHA-256 digest of the internal service token. */
  readonly tokenDigest: Buffer;
  readonly sourceAddress: string;
}

export type SessionSetting =
  | 'GW_SESSION_SETTINGS'
  | 'GW_INTERNAL_TOKEN_SHA256'
  | 'GW_SESSION_SOURCE_ADDRESS';

export const SESSION_CONFIG_ERROR_MESSAGES: Readonly<
  Record<SessionSetting, string>
> = Object.freeze({
  GW_SESSION_SETTINGS:
    'GW_INTERNAL_TOKEN_SHA256 and GW_SESSION_SOURCE_ADDRESS must be set together or not at all',
  GW_INTERNAL_TOKEN_SHA256:
    'GW_INTERNAL_TOKEN_SHA256 must be a SHA-256 digest of 64 hexadecimal characters',
  GW_SESSION_SOURCE_ADDRESS:
    'GW_SESSION_SOURCE_ADDRESS must be one unicast IPv4 address',
});

export class SessionConfigError extends Error {
  readonly setting: SessionSetting;

  constructor(setting: SessionSetting) {
    super(SESSION_CONFIG_ERROR_MESSAGES[setting]);
    this.name = 'SessionConfigError';
    this.setting = setting;
  }
}

const IPV4 =
  /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/;

/** One dotted-quad IPv4 unicast address (not 0.x, loopback or multicast+). */
export function isUnicastIpv4(value: unknown): value is string {
  if (typeof value !== 'string' || !IPV4.test(value)) {
    return false;
  }
  const first = Number(value.split('.')[0]);
  return first !== 0 && first !== 127 && first < 224;
}

type EnvSource = Readonly<Record<string, string | undefined>>;

/**
 * Validates the settings. Returns null when the feature is not configured.
 * @throws SessionConfigError for a partial or invalid configuration.
 */
export function loadSessionConfig(env: EnvSource): SessionConfig | null {
  const token = env['GW_INTERNAL_TOKEN_SHA256'];
  const address = env['GW_SESSION_SOURCE_ADDRESS'];
  const tokenSet = token !== undefined && token !== '';
  const addressSet = address !== undefined && address !== '';
  if (!tokenSet && !addressSet) {
    return null;
  }
  if (!tokenSet || !addressSet) {
    throw new SessionConfigError('GW_SESSION_SETTINGS');
  }
  if (!/^[0-9a-f]{64}$/i.test(token)) {
    throw new SessionConfigError('GW_INTERNAL_TOKEN_SHA256');
  }
  if (!isUnicastIpv4(address)) {
    throw new SessionConfigError('GW_SESSION_SOURCE_ADDRESS');
  }
  return Object.freeze({
    tokenDigest: Buffer.from(token, 'hex'),
    sourceAddress: address,
  });
}
