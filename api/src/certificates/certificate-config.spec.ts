import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  CertificateConfigError,
  DEFAULT_SSH_KEYGEN_PATH,
  loadCertificateConfig,
} from './certificate-config';

function caLine(): string {
  const { publicKey } = generateKeyPairSync('ed25519');
  const raw = Buffer.from(
    publicKey.export({ format: 'jwk' }).x ?? '',
    'base64url',
  );
  const s = (b: Buffer | string): Buffer => {
    const d = typeof b === 'string' ? Buffer.from(b) : b;
    const l = Buffer.alloc(4);
    l.writeUInt32BE(d.length);
    return Buffer.concat([l, d]);
  };
  return `ssh-ed25519 ${Buffer.concat([s('ssh-ed25519'), s(raw)]).toString('base64')}`;
}

describe('loadCertificateConfig', () => {
  let dir: string;
  let caFile: string;
  let ca: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'zt-cfg-'));
    caFile = join(dir, 'user_ca.pub');
    ca = caLine();
    // Any comment after the key is allowed in the CA file.
    writeFileSync(caFile, `${ca} sna12 user CA (lab)\n`);
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const full = (): Record<string, string> => ({
    SSH_CA_PUBLIC_KEY_FILE: caFile,
    SSH_CA_AGENT_SOCKET: '/run/zt-gateway/ca-agent.sock',
    SSH_KRL_FILE: '/etc/gw/krl/revoked_keys',
  });

  function settingOf(env: Record<string, string>): string {
    try {
      loadCertificateConfig(env);
    } catch (error: unknown) {
      if (error instanceof CertificateConfigError) return error.setting;
      throw error;
    }
    return 'none';
  }

  it('is disabled (null) when nothing is configured', () => {
    expect(loadCertificateConfig({})).toBeNull();
    expect(
      loadCertificateConfig({ SSH_KEYGEN_PATH: '/usr/bin/ssh-keygen' }),
    ).toBeNull();
  });

  it('loads a complete configuration with the default ssh-keygen path', () => {
    const config = loadCertificateConfig(full());
    expect(config?.ca.line).toBe(ca);
    expect(config?.ca.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
    expect(config?.sshKeygenPath).toBe(DEFAULT_SSH_KEYGEN_PATH);
    expect(Object.isFrozen(config)).toBe(true);
  });

  it('refuses a partial configuration', () => {
    const env = full();
    delete env['SSH_KRL_FILE'];
    expect(settingOf(env)).toBe('SSH_CERTIFICATE_SETTINGS');
  });

  it.each([
    ['SSH_CA_PUBLIC_KEY_FILE', 'relative/ca.pub'],
    ['SSH_CA_PUBLIC_KEY_FILE', '/nonexistent/ca.pub'],
    ['SSH_CA_AGENT_SOCKET', 'agent.sock'],
    ['SSH_CA_AGENT_SOCKET', `/${'a'.repeat(120)}`],
    ['SSH_KRL_FILE', '/etc/gw/../gw/krl/revoked_keys'],
    ['SSH_KRL_FILE', '/etc/gw/krl/\nrevoked'],
    ['SSH_KEYGEN_PATH', 'ssh-keygen'],
  ])('refuses %s = %p without echoing it', (setting, value) => {
    const env = { ...full(), [setting]: value };
    expect(settingOf(env)).toBe(setting);
    try {
      loadCertificateConfig(env);
    } catch (error: unknown) {
      expect(String(error)).not.toContain(value);
    }
  });

  it('refuses a CA file that is not an Ed25519 public key', () => {
    const rsa = join(dir, 'rsa.pub');
    writeFileSync(rsa, `ssh-rsa ${'A'.repeat(372)} x\n`);
    expect(settingOf({ ...full(), SSH_CA_PUBLIC_KEY_FILE: rsa })).toBe(
      'SSH_CA_PUBLIC_KEY_FILE',
    );
    const priv = join(dir, 'private');
    writeFileSync(priv, '-----BEGIN OPENSSH PRIVATE KEY-----\n');
    expect(settingOf({ ...full(), SSH_CA_PUBLIC_KEY_FILE: priv })).toBe(
      'SSH_CA_PUBLIC_KEY_FILE',
    );
  });
});
