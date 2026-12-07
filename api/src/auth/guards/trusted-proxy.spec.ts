import { createHash } from 'node:crypto';
import type { Request, Response } from 'express';
import type { TrustedProxyConfig } from '../../config/app-config';
import { requestSource } from './request-context';
import {
  createTrustedProxyMiddleware,
  parseClientAddress,
  proxiedClientAddress,
} from './trusted-proxy';

const TOKEN = 'ab12'.repeat(16);
const config: TrustedProxyConfig = {
  tokenDigest: createHash('sha256').update(TOKEN).digest(),
};
const middleware = createTrustedProxyMiddleware(config);

interface Outcome {
  readonly request: Request;
  readonly status: number | undefined;
  readonly body: unknown;
  readonly nextCalled: boolean;
}

/** Raw header pairs, as Node keeps them (duplicates stay separate). */
function run(
  headers: ReadonlyArray<readonly [string, string]>,
  peer: string | null = '127.0.0.1',
): Outcome {
  const request = {
    rawHeaders: headers.flatMap(([name, value]) => [name, value]),
    headers: Object.fromEntries(
      headers.map(([name, value]) => [name.toLowerCase(), value]),
    ),
    socket: { remoteAddress: peer ?? undefined },
  } as unknown as Request;
  let status: number | undefined;
  let body: unknown;
  const response = {
    status(code: number) {
      status = code;
      return response;
    },
    setHeader() {
      return response;
    },
    json(value: unknown) {
      body = value;
      return response;
    },
  } as unknown as Response;
  let nextCalled = false;
  middleware(request, response, () => {
    nextCalled = true;
  });
  return { request, status, body, nextCalled };
}

const proxied = (ip: string, peer?: string | null): Outcome =>
  run(
    [
      ['X-GW-Proxy-Token', TOKEN],
      ['X-GW-Client-IP', ip],
    ],
    peer,
  );

describe('trusted proxy middleware', () => {
  it('direct caller without a token: peer address, headers ignored', () => {
    const out = run([
      ['X-GW-Client-IP', '203.0.113.9'],
      ['X-Forwarded-For', '203.0.113.9'],
      ['X-Real-IP', '203.0.113.9'],
      ['Forwarded', 'for=203.0.113.9'],
    ]);
    expect(out.nextCalled).toBe(true);
    expect(proxiedClientAddress(out.request)).toBeUndefined();
    expect(requestSource(out.request)).toBe('127.0.0.1');
  });

  it('valid token and address: that address becomes the source', () => {
    const out = proxied('10.10.10.1');
    expect(out.nextCalled).toBe(true);
    expect(proxiedClientAddress(out.request)).toBe('10.10.10.1');
    expect(requestSource(out.request)).toBe('10.10.10.1');
  });

  it('removes both proxy headers from the request afterwards', () => {
    const out = proxied('10.10.10.1');
    expect(out.request.headers['x-gw-proxy-token']).toBeUndefined();
    expect(out.request.headers['x-gw-client-ip']).toBeUndefined();
  });

  it('header names are matched in any case', () => {
    const out = run([
      ['x-gw-PROXY-token', TOKEN],
      ['X-Gw-Client-Ip', '10.10.10.1'],
    ]);
    expect(requestSource(out.request)).toBe('10.10.10.1');
  });

  it.each([
    ['IPv6', '2001:db8::7', '2001:db8::7'],
    ['IPv6 upper case', '2001:DB8::7', '2001:db8::7'],
    ['IPv4-mapped IPv6', '::ffff:10.10.10.1', '10.10.10.1'],
  ])('accepts %s and normalises it', (_name, value, expected) => {
    expect(requestSource(proxied(value).request)).toBe(expected);
  });

  it('refuses a wrong token (401, generic body, no next)', () => {
    for (const token of [
      'cd34'.repeat(16),
      TOKEN.toUpperCase(),
      TOKEN.slice(1),
      `${TOKEN}0`,
      '',
      ' ',
    ]) {
      const out = run([
        ['X-GW-Proxy-Token', token],
        ['X-GW-Client-IP', '10.10.10.1'],
      ]);
      expect(out.status).toBe(401);
      expect(out.body).toStrictEqual({
        statusCode: 401,
        message: 'Authentication required',
        error: 'Unauthorized',
      });
      expect(out.nextCalled).toBe(false);
    }
  });

  it('refuses a right token from a non-loopback or unknown peer (401)', () => {
    for (const peer of ['10.10.10.20', '192.168.1.5', '::2', null]) {
      const out = proxied('10.10.10.1', peer);
      expect(out.status).toBe(401);
      expect(out.nextCalled).toBe(false);
    }
  });

  it('accepts the right token from each loopback form', () => {
    for (const peer of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) {
      expect(requestSource(proxied('10.10.10.1', peer).request)).toBe(
        '10.10.10.1',
      );
    }
  });

  it('refuses a duplicated token header (400), even two right ones', () => {
    const out = run([
      ['X-GW-Proxy-Token', TOKEN],
      ['x-gw-proxy-token', TOKEN],
      ['X-GW-Client-IP', '10.10.10.1'],
    ]);
    expect(out.status).toBe(400);
    expect(out.body).toStrictEqual({
      statusCode: 400,
      message: 'Invalid request',
      error: 'Bad Request',
    });
    expect(out.nextCalled).toBe(false);
  });

  it('refuses a duplicated, missing or malformed client address (400)', () => {
    const cases: ReadonlyArray<ReadonlyArray<readonly [string, string]>> = [
      [['X-GW-Proxy-Token', TOKEN]],
      [
        ['X-GW-Proxy-Token', TOKEN],
        ['X-GW-Client-IP', '10.10.10.1'],
        ['x-gw-client-ip', '10.10.10.2'],
      ],
      [
        ['X-GW-Proxy-Token', TOKEN],
        ['X-GW-Client-IP', '10.10.10.1, 10.10.10.2'],
      ],
    ];
    for (const headers of cases) {
      const out = run(headers);
      expect(out.status).toBe(400);
      expect(out.nextCalled).toBe(false);
    }
    for (const bad of [
      '',
      ' ',
      '10.10.10.1 ',
      'localhost',
      '999.1.1.1',
      '010.10.10.1',
      '10.10.10',
      '10.10.10.1/32',
      '10.10.10.1:443',
      'fe80::1%eth0',
      '0.0.0.0',
      '255.255.255.255',
      '224.0.0.1',
      '::',
      '0:0:0:0:0:0:0:0',
      'ff02::1',
      `2001:db8::${'1'.repeat(40)}`,
    ]) {
      const out = proxied(bad);
      expect([bad, out.status]).toStrictEqual([bad, 400]);
      expect(out.nextCalled).toBe(false);
    }
  });

  it('never echoes a header value in a refusal', () => {
    const out = run([
      ['X-GW-Proxy-Token', 'SENTINEL_TOKEN_VALUE'],
      ['X-GW-Client-IP', 'SENTINEL_IP_VALUE'],
    ]);
    expect(JSON.stringify(out.body)).not.toMatch(/SENTINEL/);
    const bad = proxied('SENTINEL_IP_VALUE');
    expect(JSON.stringify(bad.body)).not.toMatch(/SENTINEL/);
  });

  it('a client cannot plant the context through request properties', () => {
    const out = run([['X-GW-Client-IP', '203.0.113.9']]);
    (out.request as unknown as Record<string, unknown>)['proxiedClient'] =
      '203.0.113.9';
    expect(requestSource(out.request)).toBe('127.0.0.1');
  });
});

describe('parseClientAddress', () => {
  it('rejects non-strings', () => {
    for (const value of [undefined, null, 1, ['10.10.10.1'], {}]) {
      expect(parseClientAddress(value)).toBeUndefined();
    }
  });
});
