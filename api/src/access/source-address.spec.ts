import type { Request } from 'express';
import {
  trustedSourceAddress,
  UntrustedSourceAddressError,
  validatedSourceAddress,
} from './source-address';

function req(
  remoteAddress: string | undefined,
  headers: Record<string, string> = {},
): Request {
  return { socket: { remoteAddress }, headers } as unknown as Request;
}

describe('trusted source address', () => {
  it('uses the TCP peer address, normalised (IPv4-mapped IPv6 → IPv4)', () => {
    expect(trustedSourceAddress(req('127.0.0.1'))).toBe('127.0.0.1');
    expect(trustedSourceAddress(req('::ffff:10.10.10.5'))).toBe('10.10.10.5');
    expect(trustedSourceAddress(req('::1'))).toBe('::1');
    expect(trustedSourceAddress(req('FE80::ABCD'))).toBe('fe80::abcd');
  });

  it('ignores forwarding headers completely', () => {
    expect(
      trustedSourceAddress(
        req('127.0.0.1', {
          'x-forwarded-for': '203.0.113.7',
          'x-real-ip': '203.0.113.8',
          forwarded: 'for=203.0.113.9',
        }),
      ),
    ).toBe('127.0.0.1');
  });

  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['zone index', 'fe80::1%eth0'],
    ['hostname', 'localhost'],
    ['CIDR', '10.0.0.0/8'],
    ['garbage', "1.2.3.4'; DROP TABLE x"],
  ])('refuses an untrusted value (%s): fail closed', (_label, address) => {
    expect(() => trustedSourceAddress(req(address))).toThrow(
      UntrustedSourceAddressError,
    );
  });

  it('accepts only single host addresses', () => {
    expect(validatedSourceAddress('10.10.10.20')).toBe('10.10.10.20');
    expect(validatedSourceAddress('2001:db8::1')).toBe('2001:db8::1');
    expect(() => validatedSourceAddress('999.1.1.1')).toThrow(
      UntrustedSourceAddressError,
    );
  });
});
