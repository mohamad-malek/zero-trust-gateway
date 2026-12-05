import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sharedTestPki } from '../../test/support/auth-test-env';
import {
  AUTH_CONFIG_ERROR_MESSAGES,
  AuthConfigError,
  loadAuthConfig,
  type AuthSetting,
} from './auth-config';

const SENTINEL = 'SENTINEL_CFG_91c2';

describe('loadAuthConfig', () => {
  let caFile: string;
  let scratch: string;

  beforeAll(() => {
    caFile = sharedTestPki().caFile;
    scratch = mkdtempSync(join(tmpdir(), 'zt-auth-cfg-'));
  });
  afterAll(() => rmSync(scratch, { recursive: true, force: true }));

  function env(
    overrides: Record<string, string | undefined> = {},
  ): Record<string, string | undefined> {
    return {
      LDAP_URL: 'ldaps://idp.aegis.test',
      LDAP_CA_FILE: caFile,
      LDAP_BIND_DN: 'uid=zt-gateway,cn=sysaccounts,cn=etc,dc=aegis,dc=test',
      LDAP_BIND_PASSWORD: `pw-${SENTINEL}`,
      LDAP_USER_BASE_DN: 'cn=users,cn=accounts,dc=aegis,dc=test',
      AUTH_JWT_SIGNING_KEY: randomBytes(32).toString('base64'),
      AUTH_MFA_ENCRYPTION_KEY: randomBytes(32).toString('base64url'),
      ...overrides,
    };
  }

  function expectError(
    overrides: Record<string, string | undefined>,
    setting: AuthSetting,
  ): void {
    try {
      loadAuthConfig(env(overrides));
    } catch (error) {
      expect(error).toBeInstanceOf(AuthConfigError);
      expect((error as AuthConfigError).setting).toBe(setting);
      expect((error as Error).message).toBe(
        AUTH_CONFIG_ERROR_MESSAGES[setting],
      );
      expect((error as Error).message).not.toContain(SENTINEL);
      return;
    }
    throw new Error('expected an AuthConfigError');
  }

  it('accepts a valid configuration with defaults (port 636, 5 s timeout, key id 1)', () => {
    const config = loadAuthConfig(env());
    expect(config.ldap.url).toBe('ldaps://idp.aegis.test:636');
    expect(config.ldap.host).toBe('idp.aegis.test');
    expect(config.ldap.caPem).toContain('BEGIN CERTIFICATE');
    expect(config.ldap.timeoutMs).toBe(5000);
    expect(config.jwtSigningKey.length).toBe(32);
    expect(config.mfaEncryptionKey.length).toBe(32);
    expect(config.mfaKeyId).toBe(1);
    expect(Object.isFrozen(config)).toBe(true);
    expect(Object.isFrozen(config.ldap)).toBe(true);
  });

  it('accepts an explicit port, timeout and key id', () => {
    const config = loadAuthConfig(
      env({
        LDAP_URL: 'ldaps://idp.aegis.test:10636',
        LDAP_TIMEOUT_MS: '3000',
        AUTH_MFA_KEY_ID: '7',
      }),
    );
    expect(config.ldap.url).toBe('ldaps://idp.aegis.test:10636');
    expect(config.ldap.timeoutMs).toBe(3000);
    expect(config.mfaKeyId).toBe(7);
  });

  it.each([
    'ldap://idp.aegis.test',
    'ldap://idp.aegis.test:389',
    'LDAPS://idp.aegis.test',
    'ldaps://10.10.10.30',
    'ldaps://idp.aegis.test:0',
    'ldaps://idp.aegis.test:70000',
    'ldaps://idp.aegis.test/dc=aegis',
    'ldaps://user:pw@idp.aegis.test',
    'ldaps://',
    `ldaps://${SENTINEL}..test`,
    'https://idp.aegis.test',
  ])(
    'rejects LDAP_URL %j (no plain LDAP, no IP literals, host name only)',
    (url) => {
      expectError({ LDAP_URL: url }, 'LDAP_URL');
    },
  );

  it('rejects a missing, relative, unreadable or non-certificate CA file', () => {
    expectError({ LDAP_CA_FILE: undefined }, 'LDAP_CA_FILE');
    expectError({ LDAP_CA_FILE: 'ca.crt' }, 'LDAP_CA_FILE');
    expectError({ LDAP_CA_FILE: join(scratch, 'missing.crt') }, 'LDAP_CA_FILE');
    const garbage = join(scratch, 'garbage.crt');
    writeFileSync(
      garbage,
      `-----BEGIN CERTIFICATE-----\n${SENTINEL}\n-----END CERTIFICATE-----\n`,
    );
    expectError({ LDAP_CA_FILE: garbage }, 'LDAP_CA_FILE');
  });

  it.each(['LDAP_BIND_DN', 'LDAP_USER_BASE_DN'] as const)(
    'rejects malformed %s',
    (name) => {
      for (const value of [
        '',
        'not a dn',
        'cn=a,,dc=b',
        'cn=a)(uid=*',
        `cn=${SENTINEL}\\,x`,
      ]) {
        expectError({ [name]: value }, name);
      }
    },
  );

  it('requires the service bind password', () => {
    expectError({ LDAP_BIND_PASSWORD: undefined }, 'LDAP_BIND_PASSWORD');
    expectError({ LDAP_BIND_PASSWORD: '' }, 'LDAP_BIND_PASSWORD');
  });

  it.each(['999', '30001', '5000.5', '-5000', 'abc', '05000'])(
    'rejects LDAP_TIMEOUT_MS=%j',
    (value) => {
      expectError({ LDAP_TIMEOUT_MS: value }, 'LDAP_TIMEOUT_MS');
    },
  );

  it('rejects short, weak or malformed keys', () => {
    expectError({ AUTH_JWT_SIGNING_KEY: undefined }, 'AUTH_JWT_SIGNING_KEY');
    expectError(
      { AUTH_JWT_SIGNING_KEY: randomBytes(16).toString('base64') },
      'AUTH_JWT_SIGNING_KEY',
    );
    expectError(
      { AUTH_JWT_SIGNING_KEY: Buffer.alloc(32).toString('base64') },
      'AUTH_JWT_SIGNING_KEY',
    );
    expectError(
      { AUTH_JWT_SIGNING_KEY: `${SENTINEL}!!` },
      'AUTH_JWT_SIGNING_KEY',
    );
    expectError(
      { AUTH_MFA_ENCRYPTION_KEY: undefined },
      'AUTH_MFA_ENCRYPTION_KEY',
    );
    expectError(
      { AUTH_MFA_ENCRYPTION_KEY: randomBytes(31).toString('base64') },
      'AUTH_MFA_ENCRYPTION_KEY',
    );
    expectError(
      { AUTH_MFA_ENCRYPTION_KEY: randomBytes(33).toString('base64') },
      'AUTH_MFA_ENCRYPTION_KEY',
    );
    expectError(
      { AUTH_MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64') },
      'AUTH_MFA_ENCRYPTION_KEY',
    );
  });

  it('requires two different keys', () => {
    const key = randomBytes(32).toString('base64');
    expectError(
      { AUTH_JWT_SIGNING_KEY: key, AUTH_MFA_ENCRYPTION_KEY: key },
      'AUTH_KEYS_DISTINCT',
    );
  });

  it.each(['0', '256', '1.5', 'x', '01'])(
    'rejects AUTH_MFA_KEY_ID=%j',
    (value) => {
      expectError({ AUTH_MFA_KEY_ID: value }, 'AUTH_MFA_KEY_ID');
    },
  );
});
