import {
  ConfigValidationError,
  DEFAULT_PORT,
  LOOPBACK_HOST,
  loadAppConfig,
  loadTrustedProxyConfig,
} from './app-config';

describe('loadAppConfig', () => {
  describe('valid configuration', () => {
    it('uses port 3000 and 127.0.0.1 when nothing is set', () => {
      expect(loadAppConfig({})).toStrictEqual({
        host: LOOPBACK_HOST,
        port: DEFAULT_PORT,
      });
      expect(DEFAULT_PORT).toBe(3000);
      expect(LOOPBACK_HOST).toBe('127.0.0.1');
    });

    it.each([
      ['1', 1],
      ['3000', 3000],
      ['8080', 8080],
      ['65535', 65535],
    ])('accepts PORT=%s', (raw, expected) => {
      expect(loadAppConfig({ PORT: raw }).port).toBe(expected);
    });

    it('accepts HOST=127.0.0.1 explicitly', () => {
      expect(loadAppConfig({ HOST: '127.0.0.1' }).host).toBe('127.0.0.1');
    });

    it('returns a frozen object', () => {
      expect(Object.isFrozen(loadAppConfig({}))).toBe(true);
    });

    it('ignores unrelated environment variables', () => {
      expect(loadAppConfig({ PATH: '/usr/bin', OTHER: 'x' })).toStrictEqual({
        host: '127.0.0.1',
        port: 3000,
      });
    });
  });

  describe('invalid PORT', () => {
    it.each([
      ['empty string', ''],
      ['zero', '0'],
      ['above range', '65536'],
      ['far above range', '99999'],
      ['too many digits', '100000'],
      ['negative', '-1'],
      ['decimal', '3000.5'],
      ['exponent', '3e3'],
      ['hexadecimal', '0x0BB8'],
      ['leading zero', '03000'],
      ['leading plus sign', '+3000'],
      ['surrounding whitespace', ' 3000 '],
      ['trailing text', '3000abc'],
      ['text', 'abc'],
      ['non-ASCII digits', '٣٠٠٠'],
    ])('rejects %s', (_label, raw) => {
      expect(() => loadAppConfig({ PORT: raw })).toThrow(ConfigValidationError);
    });

    it('does not echo the rejected value in the error message', () => {
      const secretLooking = 'not-a-port-s3cr3t';
      try {
        loadAppConfig({ PORT: secretLooking });
        throw new Error('expected loadAppConfig to throw');
      } catch (error: unknown) {
        expect(error).toBeInstanceOf(ConfigValidationError);
        expect((error as Error).message).not.toContain(secretLooking);
        expect((error as Error).message).toContain('PORT');
      }
    });
  });

  describe('non-loopback HOST', () => {
    it.each([
      '0.0.0.0',
      '::',
      '::1',
      'localhost',
      '10.10.10.20',
      '127.0.0.2',
      '',
      ' 127.0.0.1',
    ])('rejects HOST=%j', (host) => {
      expect(() => loadAppConfig({ HOST: host })).toThrow(
        ConfigValidationError,
      );
    });

    it('rejects a bad HOST even when PORT is valid', () => {
      expect(() => loadAppConfig({ HOST: '0.0.0.0', PORT: '3000' })).toThrow(
        /non-loopback/,
      );
    });
  });
});

describe('loadTrustedProxyConfig', () => {
  const DIGEST = 'a'.repeat(64);

  it('is null (optional direct mode) only when GW_PROXY_TOKEN_SHA256 is unset', () => {
    expect(loadTrustedProxyConfig({})).toBeNull();
    expect(
      loadTrustedProxyConfig({ GW_PROXY_TOKEN_SHA256: undefined }),
    ).toBeNull();
  });

  it('refuses an explicitly empty GW_PROXY_TOKEN_SHA256 (invalid, not unset)', () => {
    expect(() => loadTrustedProxyConfig({ GW_PROXY_TOKEN_SHA256: '' })).toThrow(
      ConfigValidationError,
    );
  });

  it('returns a frozen 32-byte digest for 64 hex characters', () => {
    for (const value of [DIGEST, DIGEST.toUpperCase()]) {
      const config = loadTrustedProxyConfig({ GW_PROXY_TOKEN_SHA256: value });
      expect(config?.tokenDigest).toHaveLength(32);
      expect(Object.isFrozen(config)).toBe(true);
    }
  });

  it.each([
    ['too short', 'a'.repeat(63)],
    ['too long', 'a'.repeat(65)],
    ['not hex', 'g'.repeat(64)],
    ['whitespace', ` ${DIGEST}`],
    ['trailing newline', `${DIGEST}\n`],
    ['the secret itself', 'x'.repeat(40)],
    ['0x prefix', `0x${'a'.repeat(62)}`],
  ])(
    'refuses %s with a fixed message that never echoes the value',
    (_n, value) => {
      let caught: unknown;
      try {
        loadTrustedProxyConfig({ GW_PROXY_TOKEN_SHA256: value });
      } catch (error: unknown) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ConfigValidationError);
      expect((caught as ConfigValidationError).setting).toBe(
        'GW_PROXY_TOKEN_SHA256',
      );
      expect((caught as Error).message).not.toContain(value.trim());
    },
  );
});
