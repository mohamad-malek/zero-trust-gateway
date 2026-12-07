/**
 * Trusted reverse proxy boundary over real HTTP (no database or directory).
 *
 * The app is built with the shared createApp() and a proxy token digest,
 * exactly as main.ts does. "Proxied" requests send the headers nginx sends;
 * "direct" requests are plain loopback callers. Login is posted with an
 * invalid body on purpose: the per-source throttle runs first, so the
 * answer is 400 (allowed) or 429 (throttled) without touching any backend.
 */
import { createHash } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { ConsoleLogger } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { createApp } from '../src/bootstrap';
import { LOOPBACK_HOST } from '../src/config/app-config';
import { DEFAULT_SOURCE_THROTTLE } from '../src/auth/throttle/source-throttle';
import { appTestEnv } from './support/auth-test-env';

const PROXY_TOKEN = 'ab12'.repeat(16);
const INTERNAL_TOKEN = 'I'.repeat(48);
const LIMIT = DEFAULT_SOURCE_THROTTLE.maxAttempts;

/** The status of an attempt within the throttle budget (invalid body). */
const allowed = (count: number): number[] =>
  Array.from({ length: count }, () => 400);

class CapturingLogger extends ConsoleLogger {
  readonly lines: string[] = [];
  override log(message: unknown, ...rest: unknown[]): void {
    this.lines.push(JSON.stringify([message, ...rest]));
  }
  override error(message: unknown, ...rest: unknown[]): void {
    this.lines.push(JSON.stringify([message, ...rest]));
  }
  override warn(message: unknown, ...rest: unknown[]): void {
    this.lines.push(JSON.stringify([message, ...rest]));
  }
  override debug(): void {}
  override verbose(): void {}
}

interface Reply {
  readonly status: number;
  readonly text: string;
}

type Headers = Record<string, string | string[]>;

/** Raw HTTP: an array value is sent as repeated header lines. */
function send(
  port: number,
  method: string,
  path: string,
  headers: Headers = {},
  body = '',
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: LOOPBACK_HOST,
        port,
        method,
        path,
        headers: { ...headers, 'content-length': Buffer.byteLength(body) },
      },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => (text += chunk));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, text }));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

const viaProxy = (ip: string, extra: Headers = {}): Headers => ({
  'x-gw-proxy-token': PROXY_TOKEN,
  'x-gw-client-ip': ip,
  ...extra,
});

const login = (port: number, headers: Headers): Promise<Reply> =>
  send(
    port,
    'POST',
    '/api/v1/auth/login',
    { 'content-type': 'application/json', ...headers },
    '{}',
  );

async function statuses(
  count: number,
  one: (i: number) => Promise<Reply>,
): Promise<number[]> {
  const out: number[] = [];
  for (let i = 0; i < count; i += 1) {
    out.push((await one(i)).status);
  }
  return out;
}

async function start(
  withProxy: boolean,
  logger: CapturingLogger,
): Promise<{ app: NestExpressApplication; port: number }> {
  Object.assign(
    process.env,
    appTestEnv({
      GW_INTERNAL_TOKEN_SHA256: createHash('sha256')
        .update(INTERNAL_TOKEN)
        .digest('hex'),
      GW_SESSION_SOURCE_ADDRESS: '10.10.10.20',
    }),
  );
  const app = await createApp({
    logger,
    trustedProxy: withProxy
      ? { tokenDigest: createHash('sha256').update(PROXY_TOKEN).digest() }
      : null,
  });
  await app.listen(0, LOOPBACK_HOST);
  return { app, port: (app.getHttpServer().address() as AddressInfo).port };
}

describe('Trusted reverse proxy (e2e)', () => {
  describe('with GW_PROXY_TOKEN_SHA256 configured', () => {
    const logger = new CapturingLogger();
    let app: NestExpressApplication;
    let port: number;

    beforeAll(async () => {
      ({ app, port } = await start(true, logger));
    });
    afterAll(async () => {
      await app.close();
    });

    it('keeps the health contract for proxied and direct callers', async () => {
      for (const headers of [viaProxy('10.10.10.1'), {}]) {
        const reply = await send(port, 'GET', '/api/v1/health', headers);
        expect(reply.status).toBe(200);
        expect(reply.text).toBe('{"status":"ok"}');
      }
    });

    it('throttles each real client independently behind the same peer', async () => {
      // Client A uses its whole budget, and changing forwarding headers
      // does not give it a new one.
      const a = await statuses(LIMIT + 3, (i) =>
        login(
          port,
          viaProxy('10.10.10.1', {
            'x-forwarded-for': `203.0.113.${i + 1}`,
            'x-real-ip': `203.0.113.${i + 1}`,
            forwarded: `for=203.0.113.${i + 1}`,
          }),
        ),
      );
      expect(a).toEqual([...allowed(LIMIT), 429, 429, 429]);

      // Client B behind the same loopback peer is not affected.
      expect(await login(port, viaProxy('10.10.10.7'))).toMatchObject({
        status: 400,
      });
      // Neither is a direct local caller (its own 127.0.0.1 bucket).
      expect(await login(port, {})).toMatchObject({ status: 400 });
    });

    it('does not let a direct caller pick its bucket with forged headers', async () => {
      const direct = await statuses(LIMIT + 2, (i) =>
        login(port, {
          'x-gw-client-ip': `198.51.100.${i + 1}`,
          'x-forwarded-for': `198.51.100.${i + 1}`,
        }),
      );
      // The earlier direct login above already used one attempt.
      expect(direct.filter((s) => s === 400)).toHaveLength(LIMIT - 1);
      expect(direct.slice(-2)).toEqual([429, 429]);
      // A forged address of an unrelated real client is not throttled.
      expect(await login(port, viaProxy('198.51.100.1'))).toMatchObject({
        status: 400,
      });
    });

    it('refuses a wrong or non-hex token (401, generic body)', async () => {
      for (const token of ['cd34'.repeat(16), PROXY_TOKEN.toUpperCase(), 'x']) {
        const reply = await send(
          port,
          'GET',
          '/api/v1/health',
          viaProxy('10.10.10.1', { 'x-gw-proxy-token': token }),
        );
        expect(reply.status).toBe(401);
        expect(JSON.parse(reply.text)).toStrictEqual({
          statusCode: 401,
          message: 'Authentication required',
          error: 'Unauthorized',
        });
      }
    });

    it('refuses duplicate proxy headers and malformed addresses (400)', async () => {
      const duplicateToken = viaProxy('10.10.10.1', {
        'x-gw-proxy-token': [PROXY_TOKEN, PROXY_TOKEN],
      });
      const duplicateIp = viaProxy('10.10.10.1', {
        'x-gw-client-ip': ['10.10.10.1', '10.10.10.2'],
      });
      const missingIp: Headers = { 'x-gw-proxy-token': PROXY_TOKEN };
      const cases = [duplicateToken, duplicateIp, missingIp].concat(
        ['', 'host', '999.1.1.1', '10.10.10.1, 10.10.10.2', 'fe80::1%eth0'].map(
          (ip) => viaProxy(ip),
        ),
      );
      for (const headers of cases) {
        const reply = await send(port, 'GET', '/api/v1/health', headers);
        expect(reply.status).toBe(400);
        expect(JSON.parse(reply.text)).toStrictEqual({
          statusCode: 400,
          message: 'Invalid request',
          error: 'Bad Request',
        });
      }
    });

    describe('internal route isolation', () => {
      const internal = (headers: Headers): Promise<Reply> =>
        send(
          port,
          'POST',
          '/api/v1/internal/grants/check',
          { 'content-type': 'application/json', ...headers },
          '{}',
        );
      const bearer = { authorization: `Bearer ${INTERNAL_TOKEN}` };

      it('a direct local caller with the service token passes the guard', async () => {
        // The guard accepted it: the invalid body is what is refused.
        expect((await internal(bearer)).status).toBe(400);
        expect(
          (
            await internal({
              ...bearer,
              'x-gw-client-ip': '10.10.10.1',
              'x-forwarded-for': '10.10.10.1',
            })
          ).status,
        ).toBe(400);
      });

      it('a proxied request is refused even with the service token (401)', async () => {
        expect((await internal(viaProxy('10.10.10.1', bearer))).status).toBe(
          401,
        );
        expect((await internal(viaProxy('10.10.10.1'))).status).toBe(401);
      });

      it('a direct caller without the service token is refused (401)', async () => {
        expect((await internal({})).status).toBe(401);
      });
    });

    it('never writes proxy credentials or client headers to the log', () => {
      const logged = logger.lines.join('\n');
      expect(logged).not.toContain(PROXY_TOKEN);
      expect(logged).not.toContain(
        createHash('sha256').update(PROXY_TOKEN).digest('hex'),
      );
      expect(logged).not.toContain(INTERNAL_TOKEN);
      expect(logged).not.toMatch(/10\.10\.10\.\d|203\.0\.113|198\.51\.100/);
    });
  });

  describe('without GW_PROXY_TOKEN_SHA256', () => {
    let app: NestExpressApplication;
    let port: number;

    beforeAll(async () => {
      ({ app, port } = await start(false, new CapturingLogger()));
    });
    afterAll(async () => {
      await app.close();
    });

    it('ignores every proxy header: one shared 127.0.0.1 bucket', async () => {
      const results = await statuses(LIMIT + 2, (i) =>
        login(port, viaProxy(`203.0.113.${i + 1}`)),
      );
      expect(results).toEqual([...allowed(LIMIT), 429, 429]);
    });

    it('does not refuse a request that carries a proxy token', async () => {
      const reply = await send(port, 'GET', '/api/v1/health', viaProxy('x'));
      expect(reply.status).toBe(200);
    });
  });
});
