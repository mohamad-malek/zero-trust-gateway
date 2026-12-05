/**
 * Synthetic configuration for tests that start the application.
 *
 * Every value is generated for the test run: random keys, a random service
 * password, and a throwaway CA. The LDAP host name is never resolvable
 * (".invalid" is reserved), so these settings cannot reach a real
 * directory. DB_* values point at a closed local port unless a test
 * supplies real local test-database settings.
 */
import { randomBytes } from 'node:crypto';
import { createTestPki, type TestPki } from './test-pki';

let shared: TestPki | undefined;

/** One PKI per test process, removed when the process exits. */
export function sharedTestPki(): TestPki {
  if (shared === undefined) {
    const pki = createTestPki();
    shared = pki;
    process.once('exit', () => pki.remove());
  }
  return shared;
}

export const TEST_LDAP_BIND_DN =
  'uid=zt-gateway-svc,cn=sysaccounts,cn=etc,dc=zt,dc=test';
export const TEST_LDAP_USER_BASE_DN = 'cn=users,cn=accounts,dc=zt,dc=test';

export function randomKey(): string {
  return randomBytes(32).toString('base64');
}

/** Authentication settings only. */
export function authTestEnv(
  overrides: Record<string, string> = {},
): Record<string, string> {
  return {
    LDAP_URL: 'ldaps://ldap.zt-gateway.invalid:636',
    LDAP_CA_FILE: sharedTestPki().caFile,
    LDAP_BIND_DN: TEST_LDAP_BIND_DN,
    LDAP_BIND_PASSWORD: randomBytes(18).toString('base64url'),
    LDAP_USER_BASE_DN: TEST_LDAP_USER_BASE_DN,
    LDAP_TIMEOUT_MS: '2000',
    AUTH_JWT_SIGNING_KEY: randomKey(),
    AUTH_MFA_ENCRYPTION_KEY: randomKey(),
    ...overrides,
  };
}

/**
 * Full startup settings for tests that do not use a database: valid
 * values pointing at a closed loopback port (nothing connects at startup;
 * the database pool connects lazily).
 */
export function appTestEnv(
  overrides: Record<string, string> = {},
): Record<string, string> {
  return {
    DB_HOST: 'localhost',
    DB_PORT: '1',
    DB_NAME: 'zt_unused',
    DB_USER: 'sna12_app',
    DB_PASSWORD: randomBytes(18).toString('base64url'),
    DB_SSL_CA_FILE: sharedTestPki().caFile,
    ...authTestEnv(),
    ...overrides,
  };
}
