/**
 * Authentication HTTP behaviour WITHOUT a database or directory.
 *
 * The app is built with the shared createApp() and synthetic settings: the
 * directory host is unresolvable and the database port is closed. These
 * tests therefore cover request validation, token rejection before any
 * database access, fail-closed dependency outages, throttling, response
 * headers and log hygiene. Full flows against a real PostgreSQL database
 * are in test/db/auth/.
 */
import { hkdfSync, randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { ConsoleLogger } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { sign } from 'jsonwebtoken';
import request from 'supertest';
import { createApp } from '../src/bootstrap';
import { LOOPBACK_HOST } from '../src/config/app-config';
import {
  ACCESS_AUDIENCE,
  ENROLLMENT_AUDIENCE,
  TOKEN_ISSUER,
} from '../src/auth/tokens/token.service';
import { COMPILED_MAIN, spawnApi, waitForExit } from './helpers';
import { appTestEnv } from './support/auth-test-env';

const SENTINEL = 'SENTINEL_AUTH_E2E_4b7f';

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

interface TestApp {
  readonly app: NestExpressApplication;
  readonly baseUrl: string;
  readonly logger: CapturingLogger;
  readonly signingKey: Buffer;
}

async function startApp(): Promise<TestApp> {
  const env = appTestEnv();
  Object.assign(process.env, env);
  const logger = new CapturingLogger();
  const app = await createApp({ logger });
  await app.listen(0, LOOPBACK_HOST);
  const { port } = app.getHttpServer().address() as AddressInfo;
  return {
    app,
    baseUrl: `http://${LOOPBACK_HOST}:${port}`,
    logger,
    signingKey: Buffer.from(env['AUTH_JWT_SIGNING_KEY'] ?? '', 'base64'),
  };
}

function derivedKey(master: Buffer, label: string): Buffer {
  return Buffer.from(
    hkdfSync(
      'sha256',
      master,
      Buffer.alloc(0),
      `zt-gateway/jwt/${label}/v1`,
      32,
    ),
  );
}

function token(
  master: Buffer,
  overrides: Record<string, unknown> = {},
  label = 'access',
): string {
  const iat = Math.floor(Date.now() / 1000);
  return sign(
    {
      sub: randomUUID(),
      typ: 'access',
      jti: randomUUID(),
      iss: TOKEN_ISSUER,
      aud: ACCESS_AUDIENCE,
      iat,
      exp: iat + 1800,
      ...overrides,
    },
    derivedKey(master, label),
    { algorithm: 'HS256' },
  );
}

const GENERIC_400 = {
  statusCode: 400,
  message: 'Invalid request',
  error: 'Bad Request',
};
const GENERIC_401_REQUIRED = {
  statusCode: 401,
  message: 'Authentication required',
  error: 'Unauthorized',
};
const GENERIC_503 = {
  statusCode: 503,
  message: 'Authentication service unavailable',
  error: 'Service Unavailable',
};

describe('Authentication HTTP (e2e, no database or directory)', () => {
  describe('routes, validation and fail-closed outages', () => {
    let t: TestApp;
    beforeAll(async () => {
      t = await startApp();
    });
    afterAll(async () => {
      await t.app.close();
    });

    it('serves the documented routes under /api/v1 and nothing else', async () => {
      expect((await request(t.baseUrl).get('/api/v1/auth/login')).status).toBe(
        404,
      );
      expect((await request(t.baseUrl).get('/api/v1/me')).status).toBe(401);
      expect((await request(t.baseUrl).get('/me')).status).toBe(404);
      expect((await request(t.baseUrl).get('/api/v1/health')).body).toEqual({
        status: 'ok',
      });
    });

    it.each([
      ['empty JSON object', {}],
      [
        'extra field',
        { username: 'alice', password: 'pw', totp: '123456', admin: true },
      ],
      ['empty password', { username: 'alice', password: '', totp: '123456' }],
      [
        'filter injection username',
        { username: '*)(uid=*', password: SENTINEL, totp: '123456' },
      ],
      ['short code', { username: 'alice', password: SENTINEL, totp: '1234' }],
    ])('login: %s → generic 400, nothing echoed', async (_name, body) => {
      const response = await request(t.baseUrl)
        .post('/api/v1/auth/login')
        .send(body);
      expect(response.status).toBe(400);
      expect(response.body).toEqual(GENERIC_400);
      expect(response.text).not.toContain(SENTINEL);
      expect(response.headers['cache-control']).toBe('no-store');
    });

    it('login: form-encoded body is refused (JSON only)', async () => {
      const response = await request(t.baseUrl)
        .post('/api/v1/auth/login')
        .type('form')
        .send({ username: 'alice', password: SENTINEL, totp: '123456' });
      expect(response.status).toBe(400);
      expect(response.body).toEqual(GENERIC_400);
    });

    it('login with the directory unreachable → generic 503 (fail closed)', async () => {
      const response = await request(t.baseUrl)
        .post('/api/v1/auth/login')
        .send({ username: 'alice', password: SENTINEL, totp: '123456' });
      expect(response.status).toBe(503);
      expect(response.body).toEqual(GENERIC_503);
      expect(response.headers['cache-control']).toBe('no-store');
    });

    it('enrollment with the directory unreachable → generic 503', async () => {
      const response = await request(t.baseUrl)
        .post('/api/v1/auth/mfa/enroll')
        .send({
          username: 'alice',
          password: SENTINEL,
          activationCode: 'A'.repeat(43),
        });
      expect(response.status).toBe(503);
      expect(response.body).toEqual(GENERIC_503);
    });
  });

  describe('log hygiene (self-contained: own app, own sentinels)', () => {
    const sentinels = {
      password: 'SENTINEL-E2E-PASSWORD-1d8c',
      activationCode: 'SENTINELACTIVATIONCODE'.padEnd(43, 'A'),
      mfaSecret: 'SENTINELMFASECRETE2EQQQQQQQQQQQQ',
      bearer: 'SENTINEL.BEARER.e2e7c0',
    };
    let t: TestApp;
    let output: string[];
    let restore: (() => void)[];

    beforeAll(async () => {
      output = [];
      restore = (['stdout', 'stderr'] as const).map((name) => {
        const stream = process[name];
        const original = stream.write.bind(stream);
        stream.write = (chunk: unknown, ...rest: unknown[]): boolean => {
          output.push(String(chunk));
          return original(chunk as string, ...(rest as []));
        };
        return (): void => {
          stream.write = original;
        };
      });
      t = await startApp();
    });

    afterAll(async () => {
      await t.app.close();
      for (const undo of restore) undo();
    });

    it('credential-bearing requests on every route: nothing echoed, nothing logged', async () => {
      const access = token(t.signingKey);
      const enrollment = token(
        t.signingKey,
        {
          typ: 'mfa_enrollment',
          aud: ENROLLMENT_AUDIENCE,
          exp: Math.floor(Date.now() / 1000) + 600,
          sfp: 'A'.repeat(43),
        },
        'mfa-enrollment',
      );
      const api = request(t.baseUrl);
      const responses = [
        // Directory unreachable: 503 after receiving the credentials.
        await api.post('/api/v1/auth/login').send({
          username: 'alice',
          password: sentinels.password,
          totp: '123456',
        }),
        await api.post('/api/v1/auth/mfa/enroll').send({
          username: 'alice',
          password: sentinels.password,
          activationCode: sentinels.activationCode,
        }),
        // Malformed bodies carrying secrets in unexpected places: 400.
        await api.post('/api/v1/auth/login').send({
          username: 'alice',
          password: sentinels.password,
          totp: '123456',
          secret: sentinels.mfaSecret,
        }),
        await api.post('/api/v1/auth/mfa/enroll').send({
          username: 'alice',
          password: sentinels.password,
          activationCode: `${sentinels.activationCode}=`,
        }),
        // Bearer tokens: invalid and valid ones. With the database down,
        // /me and /activations refuse an invalid token (401) before any
        // database access; /verify audits the refusal and so fails closed
        // (503); valid tokens need the database (503).
        await api
          .get('/api/v1/me')
          .set('Authorization', `Bearer ${sentinels.bearer}`),
        await api.get('/api/v1/me').set('Authorization', `Bearer ${access}`),
        await api
          .post('/api/v1/auth/mfa/verify')
          .set('Authorization', `Bearer ${sentinels.bearer}`)
          .send({ totp: '123456' }),
        await api
          .post('/api/v1/auth/mfa/verify')
          .set('Authorization', `Bearer ${enrollment}`)
          .send({ totp: '123456' }),
        await api
          .post('/api/v1/auth/mfa/activations')
          .set('Authorization', `Bearer ${sentinels.bearer}`)
          .send({ userId: randomUUID() }),
        await api
          .post('/api/v1/auth/mfa/activations')
          .set('Authorization', `Bearer ${access}`)
          .send({ userId: randomUUID() }),
      ];
      expect(responses.map((r) => r.status)).toEqual([
        503, 503, 400, 400, 401, 503, 503, 503, 401, 503,
      ]);
      const secrets = [...Object.values(sentinels), access, enrollment];
      const logs = [...t.logger.lines, ...output].join('\n');
      for (const secret of secrets) {
        expect(logs).not.toContain(secret);
        for (const response of responses) {
          expect(response.text).not.toContain(secret);
          expect(JSON.stringify(response.headers)).not.toContain(secret);
        }
      }
    });
  });

  describe('token checks before any database access', () => {
    let t: TestApp;
    beforeAll(async () => {
      t = await startApp();
    });
    afterAll(async () => {
      await t.app.close();
    });

    async function me(authorization?: string): Promise<request.Response> {
      const call = request(t.baseUrl).get('/api/v1/me');
      return authorization === undefined
        ? call
        : call.set('Authorization', authorization);
    }

    it('missing token → 401 with WWW-Authenticate and no-store', async () => {
      const response = await me();
      expect(response.status).toBe(401);
      expect(response.body).toEqual(GENERIC_401_REQUIRED);
      expect(response.headers['www-authenticate']).toBe('Bearer');
      expect(response.headers['cache-control']).toBe('no-store');
    });

    it.each([
      ['wrong scheme', () => 'Basic YWxpY2U6cHc='],
      ['empty bearer', () => 'Bearer '],
      ['garbage', () => 'Bearer not.a.jwt!'],
      ['lowercase scheme', (k: Buffer) => `bearer ${token(k)}`],
      ['two spaces', (k: Buffer) => `Bearer  ${token(k)}`],
      [
        'expired',
        (k: Buffer) => `Bearer ${token(k, { iat: 1000, exp: 2800 })}`,
      ],
      ['wrong issuer', (k: Buffer) => `Bearer ${token(k, { iss: 'x' })}`],
      ['wrong audience', (k: Buffer) => `Bearer ${token(k, { aud: 'x' })}`],
      [
        'wrong purpose',
        (k: Buffer) => `Bearer ${token(k, { typ: 'refresh' })}`,
      ],
      [
        'enrollment token',
        (k: Buffer) =>
          `Bearer ${token(
            k,
            {
              typ: 'mfa_enrollment',
              aud: ENROLLMENT_AUDIENCE,
              sfp: 'A'.repeat(43),
              exp: Math.floor(Date.now() / 1000) + 600,
            },
            'mfa-enrollment',
          )}`,
      ],
      [
        'signed with the master key',
        (k: Buffer) => `Bearer ${sign({ sub: randomUUID() }, k)}`,
      ],
      [
        'tampered signature',
        (k: Buffer) => `Bearer ${token(k).slice(0, -2)}xx`,
      ],
    ])('%s → 401', async (_name, header) => {
      const response = await me(header(t.signingKey));
      expect(response.status).toBe(401);
      expect(response.body).toEqual(GENERIC_401_REQUIRED);
    });

    it('a valid access token while the database is unreachable → 503 (fail closed)', async () => {
      const response = await me(`Bearer ${token(t.signingKey)}`);
      expect(response.status).toBe(503);
      expect(response.body).toEqual(GENERIC_503);
    });

    it('MFA verify with an access token instead of an enrollment token is refused (fails closed)', async () => {
      const response = await request(t.baseUrl)
        .post('/api/v1/auth/mfa/verify')
        .set('Authorization', `Bearer ${token(t.signingKey)}`)
        .send({ totp: '123456' });
      // The token is rejected first; recording that refusal in the audit
      // log needs the database, which is down here, so the answer is the
      // generic 503 (never success). With a database it is 401 (see
      // test/db/auth).
      expect(response.status).toBe(503);
      expect(response.body).toEqual(GENERIC_503);
    });

    it('activation issuance requires an access token', async () => {
      const response = await request(t.baseUrl)
        .post('/api/v1/auth/mfa/activations')
        .send({ userId: randomUUID() });
      expect(response.status).toBe(401);
    });
  });

  describe('source throttling', () => {
    let t: TestApp;
    beforeAll(async () => {
      t = await startApp();
    });
    afterAll(async () => {
      await t.app.close();
    });

    it('allows 10 credential attempts per minute per source, then 429 (generic)', async () => {
      const statuses: number[] = [];
      for (let i = 0; i < 12; i += 1) {
        const response = await request(t.baseUrl)
          .post('/api/v1/auth/login')
          .send({});
        statuses.push(response.status);
      }
      expect(statuses.slice(0, 10).every((s) => s === 400)).toBe(true);
      expect(statuses.slice(10)).toEqual([429, 429]);
      const limited = await request(t.baseUrl)
        .post('/api/v1/auth/mfa/enroll')
        .set('X-Forwarded-For', '203.0.113.9')
        .send({});
      // The forwarding header is ignored: same socket source, still limited.
      expect(limited.status).toBe(429);
      expect(limited.body).toEqual({
        statusCode: 429,
        message: 'Too many requests',
        error: 'Too Many Requests',
      });
      // Protected routes are not affected by the credential throttle.
      expect((await request(t.baseUrl).get('/api/v1/health')).status).toBe(200);
    });
  });

  describe('startup validation of database and authentication settings (compiled app)', () => {
    async function expectExit(
      env: Record<string, string>,
      message: RegExp,
    ): Promise<void> {
      const proc = spawnApi({ PORT: '1', ...env });
      const result = await waitForExit(proc);
      expect(result).toEqual({ code: 1, signal: null });
      expect(proc.output()).toMatch(message);
      expect(proc.output()).not.toContain(SENTINEL);
      expect(proc.output()).not.toContain('Listening on');
      expect(proc.output()).not.toMatch(/\n\s+at /);
    }

    beforeAll(() => {
      expect(COMPILED_MAIN).toMatch(/main\.js$/);
    });

    it('plain ldap:// is refused', async () => {
      await expectExit(
        { LDAP_URL: `ldap://${SENTINEL.toLowerCase()}.test` },
        /Invalid configuration: LDAP_URL must be ldaps:\/\/<host name>\[:port\]; plain LDAP is not allowed/,
      );
    });

    it('missing MFA encryption key is refused', async () => {
      await expectExit(
        { AUTH_MFA_ENCRYPTION_KEY: '' },
        /Invalid configuration: AUTH_MFA_ENCRYPTION_KEY must be/,
      );
    });

    it('weak JWT signing key is refused without echoing it', async () => {
      await expectExit(
        { AUTH_JWT_SIGNING_KEY: Buffer.from(SENTINEL).toString('base64') },
        /Invalid configuration: AUTH_JWT_SIGNING_KEY must be base64 for at least 32 random bytes/,
      );
    });

    it('missing database password is refused', async () => {
      await expectExit(
        { DB_PASSWORD: '' },
        /Invalid configuration: DB_PASSWORD must be set/,
      );
    });
  });
});
