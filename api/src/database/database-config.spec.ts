import {
  DATABASE_CONFIG_ERROR_MESSAGES,
  DatabaseConfigError,
  loadDatabaseConfig,
} from './database-config';
import { createPoolConfig, createTlsOptions } from './pg-connection';

const VALID = Object.freeze({
  DB_HOST: 'localhost',
  DB_PORT: '55432',
  DB_NAME: 'zt_test',
  DB_USER: 'sna12_app',
  DB_PASSWORD: 'sentinel-password-value',
  DB_SSL_CA_FILE: '/nonexistent/zt-test/ca.crt',
});

function expectSetting(
  env: Record<string, string | undefined>,
  setting: string,
): void {
  try {
    loadDatabaseConfig(env);
  } catch (error) {
    expect(error).toBeInstanceOf(DatabaseConfigError);
    expect((error as DatabaseConfigError).setting).toBe(setting);
    return;
  }
  throw new Error('expected DatabaseConfigError');
}

describe('loadDatabaseConfig', () => {
  it('accepts a complete configuration', () => {
    expect(loadDatabaseConfig(VALID)).toEqual({
      host: 'localhost',
      port: 55432,
      database: 'zt_test',
      user: 'sna12_app',
      password: 'sentinel-password-value',
      sslCaFile: '/nonexistent/zt-test/ca.crt',
    });
  });

  it('accepts the lab host name and an IPv4 address', () => {
    expect(
      loadDatabaseConfig({ ...VALID, DB_HOST: 'idp.aegis.test' }).host,
    ).toBe('idp.aegis.test');
    expect(loadDatabaseConfig({ ...VALID, DB_HOST: '10.10.10.30' }).host).toBe(
      '10.10.10.30',
    );
  });

  it.each([
    'DB_HOST',
    'DB_PORT',
    'DB_NAME',
    'DB_USER',
    'DB_PASSWORD',
    'DB_SSL_CA_FILE',
  ])('rejects a missing or empty %s', (setting) => {
    expectSetting({ ...VALID, [setting]: undefined }, setting);
    expectSetting({ ...VALID, [setting]: '' }, setting);
  });

  it.each([
    ['DB_HOST', 'bad host'],
    ['DB_HOST', 'UPPER.example'],
    ['DB_HOST', '999.1.1.1'],
    ['DB_PORT', '0'],
    ['DB_PORT', '65536'],
    ['DB_PORT', '05432'],
    ['DB_PORT', '5432 '],
    ['DB_NAME', 'zt-test'],
    ['DB_NAME', 'ZT_TEST'],
    ['DB_USER', 'app;drop'],
    ['DB_SSL_CA_FILE', 'relative/ca.crt'],
  ])('rejects %s=%j', (setting, value) => {
    expectSetting({ ...VALID, [setting]: value }, setting);
  });

  it('never includes the supplied value in error messages', () => {
    for (const message of Object.values(DATABASE_CONFIG_ERROR_MESSAGES)) {
      expect(message).not.toContain('sentinel');
    }
    try {
      loadDatabaseConfig({ ...VALID, DB_PORT: 'sentinel-port' });
    } catch (error) {
      expect((error as Error).message).not.toContain('sentinel');
    }
  });
});

describe('TLS options', () => {
  it('fails closed with a generic error when the CA file cannot be read', () => {
    const config = loadDatabaseConfig(VALID);
    expect(() => createTlsOptions(config)).toThrow(
      DATABASE_CONFIG_ERROR_MESSAGES.DB_SSL_CA_FILE,
    );
    expect(() => createPoolConfig(config)).toThrow(DatabaseConfigError);
  });
});
