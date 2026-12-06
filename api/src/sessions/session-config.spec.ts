import {
  isUnicastIpv4,
  loadSessionConfig,
  SESSION_CONFIG_ERROR_MESSAGES,
  SessionConfigError,
} from './session-config';

const DIGEST = 'a'.repeat(64);

describe('session configuration', () => {
  it('is disabled (null) when nothing is set', () => {
    expect(loadSessionConfig({})).toBeNull();
    expect(
      loadSessionConfig({
        GW_INTERNAL_TOKEN_SHA256: '',
        GW_SESSION_SOURCE_ADDRESS: '',
      }),
    ).toBeNull();
  });

  it('accepts a digest and a unicast IPv4 address', () => {
    const config = loadSessionConfig({
      GW_INTERNAL_TOKEN_SHA256: DIGEST.toUpperCase(),
      GW_SESSION_SOURCE_ADDRESS: '10.10.10.20',
    });
    expect(config?.sourceAddress).toBe('10.10.10.20');
    expect(config?.tokenDigest.equals(Buffer.alloc(32, 0xaa))).toBe(true);
  });

  it('a partial set stops startup', () => {
    for (const env of [
      { GW_INTERNAL_TOKEN_SHA256: DIGEST },
      { GW_SESSION_SOURCE_ADDRESS: '10.10.10.20' },
    ]) {
      expect(() => loadSessionConfig(env)).toThrow(SessionConfigError);
    }
  });

  it.each([
    ['not hex', 'z'.repeat(64)],
    ['short', 'a'.repeat(63)],
    ['long', 'a'.repeat(65)],
    ['padded', ` ${DIGEST}`],
  ])('refuses a %s digest without echoing it', (_name, value) => {
    try {
      loadSessionConfig({
        GW_INTERNAL_TOKEN_SHA256: value,
        GW_SESSION_SOURCE_ADDRESS: '10.10.10.20',
      });
      throw new Error('expected an error');
    } catch (error: unknown) {
      expect(error).toBeInstanceOf(SessionConfigError);
      expect((error as SessionConfigError).setting).toBe(
        'GW_INTERNAL_TOKEN_SHA256',
      );
      expect((error as Error).message).toBe(
        SESSION_CONFIG_ERROR_MESSAGES.GW_INTERNAL_TOKEN_SHA256,
      );
      expect((error as Error).message).not.toContain(value.trim());
    }
  });

  it.each([
    '0.0.0.0',
    '127.0.0.1',
    '224.0.0.1',
    '255.255.255.255',
    '10.10.10',
    '10.10.10.256',
    '010.10.10.20',
    '10.10.10.20/24',
    '10.10.10.20,10.10.10.21',
    '::1',
    'localhost',
    ' 10.10.10.20',
  ])('refuses the address %p', (address) => {
    expect(isUnicastIpv4(address)).toBe(false);
    expect(() =>
      loadSessionConfig({
        GW_INTERNAL_TOKEN_SHA256: DIGEST,
        GW_SESSION_SOURCE_ADDRESS: address,
      }),
    ).toThrow(SessionConfigError);
  });

  it.each(['10.10.10.20', '192.168.56.20', '172.16.0.1'])(
    'accepts %s',
    (address) => expect(isUnicastIpv4(address)).toBe(true),
  );
});
