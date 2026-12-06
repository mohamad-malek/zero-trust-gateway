import {
  CERTIFICATE_CONFIG_ERROR_MESSAGES,
  CertificateConfigError,
  type CertificateSetting,
} from '../certificates/certificate-config';
import {
  AUTH_CONFIG_ERROR_MESSAGES,
  AuthConfigError,
  type AuthSetting,
} from '../auth/auth-config';
import { ConfigValidationError } from '../config/app-config';
import {
  DATABASE_CONFIG_ERROR_MESSAGES,
  DatabaseConfigError,
  type DatabaseSetting,
} from '../database/database-config';
import { GENERIC_STARTUP_FAILURE, describeStartupError } from './startup-error';

const SENTINEL = 'SENTINEL_STARTUP_5d1a';

/** Every string describeStartupError() may return. */
const ALLOWED_OUTPUTS = new Set([
  'Invalid configuration: PORT must be a whole number from 1 to 65535',
  'Invalid configuration: HOST must be 127.0.0.1; non-loopback binding is not allowed',
  'Startup failed: port is already in use',
  'Startup failed: permission denied when binding the port',
  'Startup failed: bind address is not available on this host',
  GENERIC_STARTUP_FAILURE,
]);

function expectSafe(output: string): void {
  expect(ALLOWED_OUTPUTS.has(output)).toBe(true);
  expect(output).not.toContain(SENTINEL);
}

describe('describeStartupError', () => {
  describe('allowlisted errors', () => {
    it.each([
      [
        'PORT',
        'Invalid configuration: PORT must be a whole number from 1 to 65535',
      ],
      [
        'HOST',
        'Invalid configuration: HOST must be 127.0.0.1; non-loopback binding is not allowed',
      ],
    ] as const)('configuration error for %s', (setting, expected) => {
      expect(describeStartupError(new ConfigValidationError(setting))).toBe(
        expected,
      );
    });

    it.each([
      ['EADDRINUSE', 'Startup failed: port is already in use'],
      ['EACCES', 'Startup failed: permission denied when binding the port'],
      [
        'EADDRNOTAVAIL',
        'Startup failed: bind address is not available on this host',
      ],
    ])('system error %s', (code, expected) => {
      const error = Object.assign(
        new Error(`listen ${code}: ${SENTINEL} 127.0.0.1:3000 /home/x`),
        { code, syscall: 'listen', address: SENTINEL },
      );
      expect(describeStartupError(error)).toBe(expected);
    });
  });

  describe('everything else is generic', () => {
    it.each([
      ['code not on the allowlist', { code: 'ENOENT' }],
      ['code that looks like a system code', { code: 'ESENTINEL' }],
      ['code holding sensitive text', { code: SENTINEL }],
      ['prototype key "constructor"', { code: 'constructor' }],
      ['prototype key "__proto__"', { code: '__proto__' }],
      ['prototype key "toString"', { code: 'toString' }],
      ['prototype key "hasOwnProperty"', { code: 'hasOwnProperty' }],
      ['non-string code', { code: 98 }],
      ['code as an object', { code: { toString: () => SENTINEL } }],
    ])('%s', (_label, props) => {
      const error = Object.assign(new Error(SENTINEL), props);
      expect(describeStartupError(error)).toBe(GENERIC_STARTUP_FAILURE);
    });

    it('does not copy name, message or stack', () => {
      const error = new TypeError(`${SENTINEL} /home/user/secret/path`);
      error.name = `${SENTINEL}Error`;
      error.stack = `${SENTINEL}\n    at secret (/home/user/x.ts:1:1)`;

      const output = describeStartupError(error);
      expect(output).toBe(GENERIC_STARTUP_FAILURE);
      expectSafe(output);
    });

    it('ignores a ConfigValidationError whose setting was tampered with', () => {
      const error = new ConfigValidationError('PORT');
      Object.defineProperty(error, 'setting', { value: SENTINEL });
      Object.defineProperty(error, 'message', { value: SENTINEL });

      expect(describeStartupError(error)).toBe(GENERIC_STARTUP_FAILURE);
    });

    it('uses the fixed text, not the message, of a ConfigValidationError', () => {
      const error = new ConfigValidationError('HOST');
      Object.defineProperty(error, 'message', { value: SENTINEL });

      expectSafe(describeStartupError(error));
    });

    it('survives a code getter that throws', () => {
      const error = new Error(SENTINEL);
      Object.defineProperty(error, 'code', {
        get(): never {
          throw new Error(SENTINEL);
        },
      });
      expect(describeStartupError(error)).toBe(GENERIC_STARTUP_FAILURE);
    });

    it('survives a proxy whose traps all throw', () => {
      const hostile = new Proxy(
        {},
        {
          get(): never {
            throw new Error(SENTINEL);
          },
          getPrototypeOf(): never {
            throw new Error(SENTINEL);
          },
        },
      );
      expect(describeStartupError(hostile)).toBe(GENERIC_STARTUP_FAILURE);
    });

    it.each([
      ['string', SENTINEL],
      ['undefined', undefined],
      ['null', null],
      ['number', 42],
      ['symbol', Symbol(SENTINEL)],
    ])('non-object value: %s', (_label, value) => {
      expect(describeStartupError(value)).toBe(GENERIC_STARTUP_FAILURE);
    });
  });
});

describe('describeStartupError: database and authentication settings', () => {
  it.each(Object.keys(DATABASE_CONFIG_ERROR_MESSAGES) as DatabaseSetting[])(
    'database setting %s maps to its fixed message',
    (setting) => {
      expect(describeStartupError(new DatabaseConfigError(setting))).toBe(
        `Invalid configuration: ${DATABASE_CONFIG_ERROR_MESSAGES[setting]}`,
      );
    },
  );

  it.each(Object.keys(AUTH_CONFIG_ERROR_MESSAGES) as AuthSetting[])(
    'authentication setting %s maps to its fixed message',
    (setting) => {
      expect(describeStartupError(new AuthConfigError(setting))).toBe(
        `Invalid configuration: ${AUTH_CONFIG_ERROR_MESSAGES[setting]}`,
      );
    },
  );

  it.each(
    Object.keys(CERTIFICATE_CONFIG_ERROR_MESSAGES) as CertificateSetting[],
  )('certificate setting %s maps to its fixed message', (setting) => {
    expect(describeStartupError(new CertificateConfigError(setting))).toBe(
      `Invalid configuration: ${CERTIFICATE_CONFIG_ERROR_MESSAGES[setting]}`,
    );
  });

  it('ignores a tampered setting or message', () => {
    const error = new AuthConfigError('LDAP_URL');
    error.message = SENTINEL;
    (error as { setting: string }).setting = SENTINEL;
    expect(describeStartupError(error)).toBe(GENERIC_STARTUP_FAILURE);
  });
});
