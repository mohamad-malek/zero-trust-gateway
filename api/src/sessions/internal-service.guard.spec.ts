import { createHash } from 'node:crypto';
import type { ExecutionContext } from '@nestjs/common';
import { InternalServiceGuard, tokenMatches } from './internal-service.guard';
import { createTrustedProxyMiddleware } from '../auth/guards/trusted-proxy';
import type { SessionConfig } from './session-config';

const TOKEN = 'T'.repeat(40);
const config: SessionConfig = {
  tokenDigest: createHash('sha256').update(TOKEN).digest(),
  sourceAddress: '10.10.10.20',
  recordingDir: '/var/lib/gw/recordings',
};

function context(
  peer: string | undefined,
  authorization?: string,
): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => ({
        socket: { remoteAddress: peer },
        headers: authorization === undefined ? {} : { authorization },
      }),
    }),
  } as unknown as ExecutionContext;
}

function statusOf(run: () => unknown): number {
  try {
    run();
  } catch (error: unknown) {
    return (error as { getStatus(): number }).getStatus();
  }
  return 200;
}

describe('internal service guard', () => {
  it('accepts a loopback peer with the right token', () => {
    const guard = new InternalServiceGuard(config);
    for (const peer of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) {
      expect(guard.canActivate(context(peer, `Bearer ${TOKEN}`))).toBe(true);
    }
  });

  it('refuses a missing, wrong, malformed or non-bearer credential (401)', () => {
    const guard = new InternalServiceGuard(config);
    for (const header of [
      undefined,
      '',
      'Bearer',
      `Bearer ${'X'.repeat(40)}`,
      `Bearer ${TOKEN} `,
      `bearer ${TOKEN}`,
      `Basic ${TOKEN}`,
      `Bearer ${TOKEN.slice(0, 31)}`,
      `Bearer ${TOKEN}${TOKEN}${TOKEN}${TOKEN}${TOKEN}${TOKEN}${TOKEN}`,
    ]) {
      expect(
        statusOf(() => guard.canActivate(context('127.0.0.1', header))),
      ).toBe(401);
    }
  });

  it('refuses a non-loopback peer even with the right token (401)', () => {
    const guard = new InternalServiceGuard(config);
    for (const peer of ['10.10.10.20', '192.168.1.5', '::2', undefined]) {
      expect(
        statusOf(() => guard.canActivate(context(peer, `Bearer ${TOKEN}`))),
      ).toBe(401);
    }
  });

  it('refuses a request that came through the proxy, even with the right token and a loopback peer (401)', () => {
    const proxyToken = 'ab12'.repeat(16);
    const request = {
      rawHeaders: [
        'X-GW-Proxy-Token',
        proxyToken,
        'X-GW-Client-IP',
        '10.10.10.1',
      ],
      headers: {
        'x-gw-proxy-token': proxyToken,
        'x-gw-client-ip': '10.10.10.1',
        authorization: `Bearer ${TOKEN}`,
      },
      socket: { remoteAddress: '127.0.0.1' },
    };
    let passed = false;
    createTrustedProxyMiddleware({
      tokenDigest: createHash('sha256').update(proxyToken).digest(),
    })(request as never, {} as never, () => {
      passed = true;
    });
    expect(passed).toBe(true);
    const proxiedContext = {
      switchToHttp: () => ({ getRequest: () => request }),
    } as unknown as ExecutionContext;
    expect(
      statusOf(() =>
        new InternalServiceGuard(config).canActivate(proxiedContext),
      ),
    ).toBe(401);
  });

  it('a direct caller with forged proxy headers is still a plain loopback caller', () => {
    const guard = new InternalServiceGuard(config);
    const forged = {
      switchToHttp: () => ({
        getRequest: () => ({
          rawHeaders: ['X-GW-Client-IP', '10.10.10.1'],
          socket: { remoteAddress: '127.0.0.1' },
          headers: {
            'x-gw-client-ip': '10.10.10.1',
            authorization: `Bearer ${TOKEN}`,
          },
        }),
      }),
    } as unknown as ExecutionContext;
    expect(guard.canActivate(forged)).toBe(true);
  });

  it('fails closed (503) when the feature is not configured', () => {
    const guard = new InternalServiceGuard(null);
    expect(
      statusOf(() =>
        guard.canActivate(context('127.0.0.1', `Bearer ${TOKEN}`)),
      ),
    ).toBe(503);
  });

  it('tokenMatches compares digests, never the token text', () => {
    expect(tokenMatches(`Bearer ${TOKEN}`, config.tokenDigest)).toBe(true);
    expect(tokenMatches(`Bearer ${TOKEN}x`, config.tokenDigest)).toBe(false);
    expect(tokenMatches(undefined, config.tokenDigest)).toBe(false);
    expect(tokenMatches(['Bearer x'], config.tokenDigest)).toBe(false);
  });
});
