/**
 * SSH certificate configuration (validated at startup).
 *
 * CA custody (approved design): the CA private key stays passphrase
 * protected and is never read by the API. An operator unlocks it once into
 * a dedicated ssh-agent; the API signs through that agent's socket with
 * `ssh-keygen -s <CA public key> -U`. The API therefore needs only:
 *
 *   SSH_CA_PUBLIC_KEY_FILE  absolute path of the CA PUBLIC key (Ed25519)
 *   SSH_CA_AGENT_SOCKET     absolute path of the dedicated agent's socket
 *   SSH_KRL_FILE            absolute path of the OpenSSH KRL that the
 *                           Gateway sshd reads (RevokedKeys). It must exist:
 *                           it is created at deployment, never by the API.
 *   SSH_KEYGEN_PATH         optional; absolute path of ssh-keygen
 *                           (default /usr/bin/ssh-keygen; no PATH lookup)
 *
 * The three main settings are all-or-none. With none of them, certificate
 * issuance and revocation are DISABLED: a request that includes a public
 * key, and every revocation, fails closed (503) before anything is written.
 * A partial set stops startup. Messages never contain the supplied values.
 */
import { readFileSync } from 'node:fs';
import { isAbsolute, normalize } from 'node:path';
import { parseEd25519PublicKey, type SshPublicKey } from './ssh-public-key';

export const CERTIFICATE_CONFIG = Symbol('CERTIFICATE_CONFIG');

export const DEFAULT_SSH_KEYGEN_PATH = '/usr/bin/ssh-keygen';

export interface CertificateConfig {
  readonly ca: SshPublicKey;
  readonly agentSocket: string;
  readonly krlFile: string;
  readonly sshKeygenPath: string;
}

export type CertificateSetting =
  | 'SSH_CERTIFICATE_SETTINGS'
  | 'SSH_CA_PUBLIC_KEY_FILE'
  | 'SSH_CA_AGENT_SOCKET'
  | 'SSH_KRL_FILE'
  | 'SSH_KEYGEN_PATH';

export const CERTIFICATE_CONFIG_ERROR_MESSAGES: Readonly<
  Record<CertificateSetting, string>
> = Object.freeze({
  SSH_CERTIFICATE_SETTINGS:
    'SSH_CA_PUBLIC_KEY_FILE, SSH_CA_AGENT_SOCKET and SSH_KRL_FILE must be set together or not at all',
  SSH_CA_PUBLIC_KEY_FILE:
    'SSH_CA_PUBLIC_KEY_FILE must be an absolute path to a readable Ed25519 OpenSSH public key',
  SSH_CA_AGENT_SOCKET:
    'SSH_CA_AGENT_SOCKET must be an absolute path of at most 100 characters',
  SSH_KRL_FILE: 'SSH_KRL_FILE must be an absolute path',
  SSH_KEYGEN_PATH: 'SSH_KEYGEN_PATH must be an absolute path',
});

export class CertificateConfigError extends Error {
  readonly setting: CertificateSetting;

  constructor(setting: CertificateSetting) {
    super(CERTIFICATE_CONFIG_ERROR_MESSAGES[setting]);
    this.name = 'CertificateConfigError';
    this.setting = setting;
  }
}

type EnvSource = Readonly<Record<string, string | undefined>>;

/** Absolute, already-normalized path without control characters. */
function isCleanAbsolutePath(value: string): boolean {
  return (
    value.length > 1 &&
    value.length <= 4_096 &&
    isAbsolute(value) &&
    normalize(value) === value &&
    !value.endsWith('/') &&
    // eslint-disable-next-line no-control-regex
    !/[\u0000-\u001f\u007f]/.test(value)
  );
}

function path(env: EnvSource, setting: CertificateSetting): string {
  const value = env[setting];
  if (value === undefined || !isCleanAbsolutePath(value)) {
    throw new CertificateConfigError(setting);
  }
  return value;
}

/** Reads the CA public key: "ssh-ed25519 <base64> [any comment]". */
function readCaPublicKey(file: string): SshPublicKey {
  let text: string;
  try {
    text = readFileSync(file, { encoding: 'utf8', flag: 'r' });
  } catch {
    throw new CertificateConfigError('SSH_CA_PUBLIC_KEY_FILE');
  }
  const [type, data] = text.trim().split(/[ \t]+/, 3);
  try {
    return parseEd25519PublicKey(`${type ?? ''} ${data ?? ''}`);
  } catch {
    throw new CertificateConfigError('SSH_CA_PUBLIC_KEY_FILE');
  }
}

/**
 * Validates the certificate settings. Returns null when certificates are
 * not configured at all (feature disabled, fail closed).
 * @throws CertificateConfigError for a partial or invalid configuration.
 */
export function loadCertificateConfig(
  env: EnvSource,
): CertificateConfig | null {
  const present = (
    ['SSH_CA_PUBLIC_KEY_FILE', 'SSH_CA_AGENT_SOCKET', 'SSH_KRL_FILE'] as const
  ).filter((key) => env[key] !== undefined && env[key] !== '');
  if (present.length === 0) {
    return null;
  }
  if (present.length !== 3) {
    throw new CertificateConfigError('SSH_CERTIFICATE_SETTINGS');
  }
  const caFile = path(env, 'SSH_CA_PUBLIC_KEY_FILE');
  const agentSocket = path(env, 'SSH_CA_AGENT_SOCKET');
  // Unix socket paths are limited to about 108 bytes.
  if (Buffer.byteLength(agentSocket) > 100) {
    throw new CertificateConfigError('SSH_CA_AGENT_SOCKET');
  }
  const krlFile = path(env, 'SSH_KRL_FILE');
  const sshKeygenPath =
    env['SSH_KEYGEN_PATH'] === undefined || env['SSH_KEYGEN_PATH'] === ''
      ? DEFAULT_SSH_KEYGEN_PATH
      : path(env, 'SSH_KEYGEN_PATH');
  return Object.freeze({
    ca: readCaPublicKey(caFile),
    agentSocket,
    krlFile,
    sshKeygenPath,
  });
}
