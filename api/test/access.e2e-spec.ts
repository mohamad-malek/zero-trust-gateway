/**
 * RBAC and access-request HTTP behaviour WITHOUT a database.
 *
 * Part 1 uses the shared createApp() with synthetic settings (the database
 * port is closed): every route requires a valid access token, and a valid
 * token with the database down fails closed (503).
 *
 * Part 2 builds the real AppModule with two repositories replaced by
 * in-memory fakes (the guard's account lookup and the access repository),
 * so HTTP-level validation, response shapes, source-address handling and
 * log hygiene can be checked without PostgreSQL. These are NOT evidence of
 * the SQL policy: the real-database tests are in test/db/access/.
 *
 * Part 3 keeps the REAL AccessRepository and the production SafeConsoleLogger
 * and replaces only the Prisma client: it checks what an operator actually
 * sees for an unknown COMMIT (after the safe logger's filtering) and the
 * write admission limit at the HTTP level.
 */
import { hkdfSync, randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { ConsoleLogger } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import { sign } from 'jsonwebtoken';
import request from 'supertest';
import { AppModule } from '../src/app.module';
import { configureApp, createApp } from '../src/bootstrap';
import { LOOPBACK_HOST } from '../src/config/app-config';
import {
  AccountStateRepository,
  type CurrentUser,
} from '../src/auth/account-state.repository';
import {
  ACCESS_AUDIENCE,
  ENROLLMENT_AUDIENCE,
  TOKEN_ISSUER,
} from '../src/auth/tokens/token.service';
import {
  AccessRepository,
  DecisionOutcomeUnknownError,
  type AccessRequestRecord,
  type DecisionResult,
  type NewAccessRequest,
  type ServerListing,
} from '../src/access/access.repository';
import { AccessWriteAdmission } from '../src/access/access-write-admission';
import { SafeConsoleLogger } from '../src/common/safe-console-logger';
import { PrismaService } from '../src/database/prisma.service';
import { appTestEnv } from './support/auth-test-env';

const SENTINEL_REASON = 'SENTINEL_ACCESS_REASON_71ad';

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
const GENERIC_401 = {
  statusCode: 401,
  message: 'Authentication required',
  error: 'Unauthorized',
};
const GENERIC_404 = {
  statusCode: 404,
  message: 'Not found',
  error: 'Not Found',
};
const ACCESS_503 = {
  statusCode: 503,
  message: 'Service unavailable',
  error: 'Service Unavailable',
};

const ROUTES: readonly [string, string, () => object | undefined][] = [
  ['GET', '/api/v1/servers', () => undefined],
  [
    'POST',
    '/api/v1/access/requests',
    () => ({ serverId: randomUUID(), reason: 'r' }),
  ],
  ['GET', `/api/v1/access/requests/${randomUUID()}`, () => undefined],
];

function call(
  baseUrl: string,
  method: string,
  path: string,
  body: object | undefined,
  authorization?: string,
): request.Test {
  let req =
    method === 'GET'
      ? request(baseUrl).get(path)
      : request(baseUrl).post(path).send(body);
  if (authorization !== undefined) {
    req = req.set('Authorization', authorization);
  }
  return req;
}

describe('RBAC and access requests HTTP (e2e, no database)', () => {
  describe('token checks and database outage', () => {
    let app: NestExpressApplication;
    let baseUrl: string;
    let key: Buffer;

    beforeAll(async () => {
      const env = appTestEnv();
      Object.assign(process.env, env);
      key = Buffer.from(env['AUTH_JWT_SIGNING_KEY'] ?? '', 'base64');
      app = await createApp({ logger: false });
      await app.listen(0, LOOPBACK_HOST);
      const { port } = app.getHttpServer().address() as AddressInfo;
      baseUrl = `http://${LOOPBACK_HOST}:${port}`;
    });
    afterAll(async () => {
      await app.close();
    });

    const headers: [string, (k: Buffer) => string | undefined][] = [
      ['missing token', () => undefined],
      ['wrong scheme', () => 'Basic YWxpY2U6cHc='],
      ['garbage', () => 'Bearer not.a.jwt!'],
      ['expired', (k) => `Bearer ${token(k, { iat: 1000, exp: 2800 })}`],
      ['wrong audience', (k) => `Bearer ${token(k, { aud: 'x' })}`],
      [
        'enrollment token',
        (k) =>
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
      ['tampered', (k) => `Bearer ${token(k).slice(0, -2)}xx`],
    ];

    for (const [method, path, body] of ROUTES) {
      it.each(headers)(
        `${method} ${path.replace(/[0-9a-f-]{36}$/, ':id')}: %s → 401`,
        async (_name, header) => {
          const response = await call(
            baseUrl,
            method,
            path,
            body(),
            header(key),
          );
          expect(response.status).toBe(401);
          expect(response.body).toEqual(GENERIC_401);
          expect(response.headers['www-authenticate']).toBe('Bearer');
          expect(response.headers['cache-control']).toBe('no-store');
        },
      );

      it(`${method} ${path.replace(/[0-9a-f-]{36}$/, ':id')}: valid token, database unreachable → 503`, async () => {
        const response = await call(
          baseUrl,
          method,
          path,
          body(),
          `Bearer ${token(key)}`,
        );
        expect(response.status).toBe(503);
        expect(response.body).toEqual({
          statusCode: 503,
          message: 'Authentication service unavailable',
          error: 'Service Unavailable',
        });
      });
    }

    it('an unauthenticated malformed body is still 401 (guard first)', async () => {
      const response = await request(baseUrl)
        .post('/api/v1/access/requests')
        .send({ nonsense: true });
      expect(response.status).toBe(401);
    });

    it('unsupported methods and paths are 404', async () => {
      expect((await request(baseUrl).delete('/api/v1/servers')).status).toBe(
        404,
      );
      expect(
        (await request(baseUrl).get('/api/v1/access/requests')).status,
      ).toBe(404);
      expect(
        (await request(baseUrl).put(`/api/v1/access/requests/${randomUUID()}`))
          .status,
      ).toBe(404);
    });
  });

  describe('validation, responses and log hygiene (fake repositories)', () => {
    const USER: CurrentUser = {
      id: randomUUID(),
      username: 'alice',
      fullName: null,
      email: null,
      status: 'ACTIVE',
      mfaEnabled: true,
      temporarilyLocked: false,
      roles: ['junior'],
    };
    const SERVER = randomUUID();

    class FakeAccounts {
      current: CurrentUser | null = USER;
      findCurrentUser(): Promise<CurrentUser | null> {
        return Promise.resolve(this.current);
      }
    }

    class FakeAccess {
      decisions: NewAccessRequest[] = [];
      result: DecisionResult | Error | undefined;
      listing: ServerListing = { kind: 'listed', servers: [] };
      owned = new Map<string, AccessRequestRecord>();
      lookups: [string, string][] = [];

      decideAndRecord(input: NewAccessRequest): Promise<DecisionResult> {
        this.decisions.push(input);
        if (this.result instanceof Error) {
          return Promise.reject(this.result);
        }
        return Promise.resolve(
          this.result ?? {
            kind: 'recorded',
            record: {
              id: input.requestId,
              serverId: input.serverId,
              hostname: 'web01',
              reason: input.reason,
              decision: 'APPROVED',
              decisionMethod: 'RBAC',
              decisionReason: 'ssh_grant',
              maxSessionMinutes: 15,
              riskScore: null,
              factorScores: null,
              requestedAt: new Date('2026-12-06T12:00:00.000Z'),
              decidedAt: new Date('2026-12-06T12:00:00.005Z'),
            },
          },
        );
      }
      listAuthorizedServers(): Promise<ServerListing> {
        return Promise.resolve(this.listing);
      }
      findOwnRequest(
        userId: string,
        requestId: string,
      ): Promise<AccessRequestRecord | null> {
        this.lookups.push([userId, requestId]);
        const found = this.owned.get(requestId);
        return Promise.resolve(
          found !== undefined && userId === USER.id ? found : null,
        );
      }
    }

    let app: NestExpressApplication;
    let baseUrl: string;
    let bearer: string;
    let accounts: FakeAccounts;
    let access: FakeAccess;
    let logger: CapturingLogger;

    beforeAll(async () => {
      const env = appTestEnv();
      Object.assign(process.env, env);
      const key = Buffer.from(env['AUTH_JWT_SIGNING_KEY'] ?? '', 'base64');
      bearer = `Bearer ${token(key, { sub: USER.id })}`;
      accounts = new FakeAccounts();
      access = new FakeAccess();
      logger = new CapturingLogger();
      const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
        .overrideProvider(AccountStateRepository)
        .useValue(accounts)
        .overrideProvider(AccessRepository)
        .useValue(access)
        .compile();
      app = moduleRef.createNestApplication<NestExpressApplication>({
        bodyParser: false,
        logger,
        abortOnError: false,
      });
      configureApp(app);
      await app.listen(0, LOOPBACK_HOST);
      const { port } = app.getHttpServer().address() as AddressInfo;
      baseUrl = `http://${LOOPBACK_HOST}:${port}`;
    });
    afterAll(async () => {
      await app.close();
    });
    beforeEach(() => {
      access.decisions = [];
      access.result = undefined;
      accounts.current = USER;
    });

    function post(body: unknown): request.Test {
      return request(baseUrl)
        .post('/api/v1/access/requests')
        .set('Authorization', bearer)
        .send(body as object);
    }

    it('201: the decision is in the body; risk fields and certificate are null', async () => {
      const response = await post({
        serverId: SERVER,
        reason: '  deploy fix  ',
      });
      expect(response.status).toBe(201);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.body).toEqual({
        requestId: access.decisions[0]?.requestId,
        serverId: SERVER,
        hostname: 'web01',
        reason: 'deploy fix',
        decision: 'APPROVED',
        decisionMethod: 'RBAC',
        decisionReason: 'ssh_grant',
        maxSessionMinutes: 15,
        riskScore: null,
        factorScores: null,
        requestedAt: '2026-12-06T12:00:00.000Z',
        decidedAt: '2026-12-06T12:00:00.005Z',
        certificate: null,
      });
      expect(access.decisions[0]).toMatchObject({
        userId: USER.id,
        serverId: SERVER,
        reason: 'deploy fix',
        sourceAddress: '127.0.0.1',
      });
    });

    it('certificates not configured: a request WITH a public key is 503 and nothing is decided', async () => {
      const blob = Buffer.concat([
        Buffer.from([0, 0, 0, 11]),
        Buffer.from('ssh-ed25519'),
        Buffer.from([0, 0, 0, 32]),
        Buffer.alloc(32, 9),
      ]).toString('base64');
      const response = await post({
        serverId: SERVER,
        reason: 'r',
        publicKey: `ssh-ed25519 ${blob}`,
      });
      expect(response.status).toBe(503);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(access.decisions).toEqual([]);
    });

    it('a DENIED decision is also 201 (HTTP success ≠ access granted)', async () => {
      access.result = {
        kind: 'recorded',
        record: {
          id: randomUUID(),
          serverId: SERVER,
          hostname: 'db01',
          reason: 'r',
          decision: 'DENIED',
          decisionMethod: 'RBAC',
          decisionReason: 'no_ssh_grant',
          maxSessionMinutes: null,
          riskScore: null,
          factorScores: null,
          requestedAt: new Date(),
          decidedAt: new Date(),
        },
      };
      const response = await post({ serverId: SERVER, reason: 'r' });
      expect(response.status).toBe(201);
      expect(response.body).toMatchObject({
        decision: 'DENIED',
        decisionReason: 'no_ssh_grant',
        maxSessionMinutes: null,
        certificate: null,
      });
    });

    it.each([
      ['empty object', {}],
      ['missing reason', { serverId: randomUUID() }],
      ['malformed UUID', { serverId: 'web01', reason: 'r' }],
      ['uppercase UUID', { serverId: randomUUID().toUpperCase(), reason: 'r' }],
      ['blank reason', { serverId: randomUUID(), reason: '   ' }],
      ['oversized reason', { serverId: randomUUID(), reason: 'x'.repeat(501) }],
      ['multi-line reason', { serverId: randomUUID(), reason: 'a\nb' }],
      ['userId', { serverId: randomUUID(), reason: 'r', userId: randomUUID() }],
      ['roles', { serverId: randomUUID(), reason: 'r', roles: ['senior'] }],
      [
        'decision',
        { serverId: randomUUID(), reason: 'r', decision: 'APPROVED' },
      ],
      [
        'duration',
        { serverId: randomUUID(), reason: 'r', maxSessionMinutes: 60 },
      ],
      [
        'source ip',
        { serverId: randomUUID(), reason: 'r', sourceIp: '10.10.10.20' },
      ],
      ['risk score', { serverId: randomUUID(), reason: 'r', riskScore: 0 }],
      ['array body', [randomUUID(), 'r']],
    ])('400 for %s; nothing is decided', async (_name, body) => {
      const response = await post(body);
      expect(response.status).toBe(400);
      expect(response.body).toEqual(GENERIC_400);
      expect(access.decisions).toEqual([]);
    });

    it('form-encoded bodies are refused (JSON only)', async () => {
      const response = await request(baseUrl)
        .post('/api/v1/access/requests')
        .set('Authorization', bearer)
        .type('form')
        .send(`serverId=${SERVER}&reason=r`);
      expect(response.status).toBe(400);
      expect(access.decisions).toEqual([]);
    });

    it('forwarding headers cannot choose the recorded source address', async () => {
      const response = await post({ serverId: SERVER, reason: 'r' })
        .set('X-Forwarded-For', '203.0.113.7')
        .set('X-Real-IP', '203.0.113.8')
        .set('Forwarded', 'for=203.0.113.9');
      expect(response.status).toBe(201);
      expect(access.decisions[0]?.sourceAddress).toBe('127.0.0.1');
    });

    it('an account that became unusable at decision time → 401; unknown server → 404', async () => {
      access.result = { kind: 'account_ineligible' };
      expect((await post({ serverId: SERVER, reason: 'r' })).body).toEqual(
        GENERIC_401,
      );
      access.result = { kind: 'unknown_server' };
      const response = await post({ serverId: SERVER, reason: 'r' });
      expect(response.status).toBe(404);
      expect(response.body).toEqual(GENERIC_404);
    });

    it('a guard-time ineligible account never reaches the repository', async () => {
      accounts.current = { ...USER, status: 'LOCKED' };
      expect((await post({ serverId: SERVER, reason: 'r' })).status).toBe(401);
      accounts.current = { ...USER, mfaEnabled: false };
      expect((await post({ serverId: SERVER, reason: 'r' })).status).toBe(401);
      accounts.current = { ...USER, temporarilyLocked: true };
      expect((await post({ serverId: SERVER, reason: 'r' })).status).toBe(401);
      accounts.current = null;
      expect((await post({ serverId: SERVER, reason: 'r' })).status).toBe(401);
      expect(access.decisions).toEqual([]);
    });

    it('database failure and unknown COMMIT → generic 503; the reason is never logged', async () => {
      logger.lines.length = 0;
      access.result = Object.assign(new Error(`db ${SENTINEL_REASON}`), {
        code: '57P01',
      });
      let response = await post({ serverId: SERVER, reason: SENTINEL_REASON });
      expect(response.status).toBe(503);
      expect(response.body).toEqual(ACCESS_503);
      access.result = new DecisionOutcomeUnknownError(randomUUID());
      response = await post({ serverId: SERVER, reason: SENTINEL_REASON });
      expect(response.status).toBe(503);
      expect(response.body).toEqual(ACCESS_503);
      const output = logger.lines.join('\n');
      expect(output).toContain('ACCESS UNAVAILABLE');
      expect(output).not.toContain(SENTINEL_REASON);
      expect(output).not.toContain(bearer.slice(7));
    });

    it('GET /servers returns only what the repository authorizes', async () => {
      access.listing = {
        kind: 'listed',
        servers: [
          {
            id: SERVER,
            hostname: 'web01',
            description: 'Lab web server',
            environment: 'LAB',
            maxSessionMinutes: 15,
          },
        ],
      };
      const response = await request(baseUrl)
        .get('/api/v1/servers')
        .set('Authorization', bearer);
      expect(response.status).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.body).toEqual({
        servers: [
          {
            id: SERVER,
            hostname: 'web01',
            description: 'Lab web server',
            environment: 'LAB',
            ssh: true,
            maxSessionMinutes: 15,
          },
        ],
      });
    });

    it('GET /access/requests/:id: own request 200; foreign or missing 404 (same body); malformed 400', async () => {
      const id = randomUUID();
      access.owned.set(id, {
        id,
        serverId: SERVER,
        hostname: 'web01',
        reason: 'r',
        decision: 'APPROVED',
        decisionMethod: 'RBAC',
        decisionReason: 'ssh_grant',
        maxSessionMinutes: 15,
        riskScore: null,
        factorScores: null,
        requestedAt: new Date('2026-12-06T12:00:00.000Z'),
        decidedAt: new Date('2026-12-06T12:00:00.005Z'),
      });
      const own = await request(baseUrl)
        .get(`/api/v1/access/requests/${id}`)
        .set('Authorization', bearer);
      expect(own.status).toBe(200);
      expect(own.body).toMatchObject({ requestId: id, decision: 'APPROVED' });
      expect(own.body).not.toHaveProperty('sourceIp');
      expect(own.body).not.toHaveProperty('userId');

      const missing = await request(baseUrl)
        .get(`/api/v1/access/requests/${randomUUID()}`)
        .set('Authorization', bearer);
      expect(missing.status).toBe(404);
      expect(missing.body).toEqual(GENERIC_404);
      // Lookups always carry the authenticated user's id.
      expect(access.lookups.every(([userId]) => userId === USER.id)).toBe(true);

      for (const bad of ['web01', id.toUpperCase(), `${id}x`, "1' OR '1'='1"]) {
        const response = await request(baseUrl)
          .get(`/api/v1/access/requests/${encodeURIComponent(bad)}`)
          .set('Authorization', bearer);
        expect(response.status).toBe(400);
        expect(response.body).toEqual(GENERIC_400);
      }
    });
  });
});

describe('RBAC and access requests HTTP (e2e, real AccessRepository, fake Prisma)', () => {
  const USER: CurrentUser = {
    id: randomUUID(),
    username: 'bob',
    fullName: null,
    email: null,
    status: 'ACTIVE',
    mfaEnabled: true,
    temporarilyLocked: false,
    roles: ['operator'],
  };
  const SERVER = randomUUID();
  const DB_SENTINEL = 'SENTINEL_DB_DETAIL_5f1c';
  const UUID_RE =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

  type Tag = TemplateStringsArray;

  /**
   * Stands in for PrismaService. Each decision transaction answers the
   * facts, insert and audit statements; `commit` chooses what happens after
   * the callback (acknowledged, or an error = COMMIT not acknowledged);
   * `hold` keeps transactions open until released.
   */
  class FakePrisma {
    transactions = 0;
    insertedIds: string[] = [];
    commit: 'ok' | 'lost' = 'ok';
    hold = false;
    private waiting: (() => void)[] = [];
    private entered: (() => void)[] = [];

    whenEntered(): Promise<void> {
      return new Promise((resolve) => this.entered.push(resolve));
    }
    releaseAll(): void {
      this.waiting.splice(0).forEach((resume) => resume());
    }

    private tx(): object {
      let n = 0;
      return {
        $executeRaw: () => Promise.resolve(1),
        $queryRaw: (strings: Tag, ...values: unknown[]) => {
          n += 1;
          if (n === 1) {
            return Promise.resolve([
              {
                decided_at: '2026-12-06 12:00:00+00',
                account_eligible: true,
                server_id: SERVER,
                hostname: 'web01',
                server_enabled: true,
                granting_roles: 1,
                min_minutes: 30,
              },
            ]);
          }
          if (n === 2) {
            expect(strings.join('?')).toContain(
              'INSERT INTO gateway.access_requests',
            );
            const id = values[0] as string;
            this.insertedIds.push(id);
            return Promise.resolve([
              {
                id,
                server_id: SERVER,
                hostname: 'web01',
                reason: values[3],
                decision: 'APPROVED',
                decision_method: 'RBAC',
                decision_reason: 'ssh_grant',
                max_session_minutes: 30,
                risk_score: null,
                factor_scores: null,
                requested_at: new Date('2026-12-06T12:00:00.000Z'),
                decided_at: new Date('2026-12-06T12:00:00.000Z'),
              },
            ]);
          }
          return Promise.resolve([]);
        },
      };
    }

    async $transaction<T>(work: (tx: object) => Promise<T>): Promise<T> {
      this.transactions += 1;
      this.entered.splice(0).forEach((notify) => notify());
      if (this.hold) {
        await new Promise<void>((resume) => this.waiting.push(resume));
      }
      const result = await work(this.tx());
      if (this.commit === 'lost') {
        throw Object.assign(
          new Error(`Connection terminated ${DB_SENTINEL} ${SENTINEL_REASON}`),
          { code: 'ECONNRESET' },
        );
      }
      return result;
    }

    /** Reads (GET /servers): eligible, nothing granted. */
    $queryRaw(): Promise<unknown[]> {
      return Promise.resolve([{ eligible: true, server_id: null }]);
    }
  }

  let app: NestExpressApplication;
  let baseUrl: string;
  let bearer: string;
  let prisma: FakePrisma;
  let admission: AccessWriteAdmission;

  beforeAll(async () => {
    const env = appTestEnv();
    Object.assign(process.env, env);
    const key = Buffer.from(env['AUTH_JWT_SIGNING_KEY'] ?? '', 'base64');
    bearer = `Bearer ${token(key, { sub: USER.id })}`;
    prisma = new FakePrisma();
    admission = new AccessWriteAdmission({ limit: 1 });
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(AccountStateRepository)
      .useValue({ findCurrentUser: () => Promise.resolve(USER) })
      .overrideProvider(PrismaService)
      .useValue(prisma)
      .overrideProvider(AccessWriteAdmission)
      .useValue(admission)
      .compile();
    // The production logger (as createApp uses), not a capturing one;
    // startup route logs are skipped to keep the test output readable.
    const safeLogger = new SafeConsoleLogger();
    safeLogger.setLogLevels(['error', 'warn', 'fatal']);
    app = moduleRef.createNestApplication<NestExpressApplication>({
      bodyParser: false,
      logger: safeLogger,
      abortOnError: false,
    });
    configureApp(app);
    await app.listen(0, LOOPBACK_HOST);
    const { port } = app.getHttpServer().address() as AddressInfo;
    baseUrl = `http://${LOOPBACK_HOST}:${port}`;
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(() => {
    prisma.transactions = 0;
    prisma.insertedIds = [];
    prisma.commit = 'ok';
    prisma.hold = false;
  });

  function post(): request.Test {
    return request(baseUrl)
      .post('/api/v1/access/requests')
      .set('Authorization', bearer)
      .send({ serverId: SERVER, reason: SENTINEL_REASON });
  }

  /** Everything written to stdout and stderr while `fn` runs. */
  async function emitted<T>(fn: () => Promise<T>): Promise<[T, string]> {
    let output = '';
    const collect = (chunk: unknown): boolean => {
      output += String(chunk);
      return true;
    };
    const out = jest.spyOn(process.stdout, 'write').mockImplementation(collect);
    const err = jest.spyOn(process.stderr, 'write').mockImplementation(collect);
    try {
      return [await fn(), output];
    } finally {
      out.mockRestore();
      err.mockRestore();
    }
  }

  it('unknown COMMIT: generic 503, one attempt, and the production log names the request id (nothing else)', async () => {
    prisma.commit = 'lost';
    const [response, output] = await emitted(() => post());

    expect(response.status).toBe(503);
    expect(response.body).toEqual(ACCESS_503);
    expect(response.headers['retry-after']).toBeUndefined();
    // Exactly one transaction attempt, never retried.
    expect(prisma.transactions).toBe(1);
    expect(prisma.insertedIds).toHaveLength(1);
    const requestId = prisma.insertedIds[0] ?? '';
    expect(requestId).toMatch(UUID_RE);

    // The emitted line, after SafeConsoleLogger filtering.
    expect(output).toContain(
      `ACCESS DECISION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by request id (request=${requestId} user=${USER.id} cause=Error code=ECONNRESET)`,
    );
    expect(output).toContain('AccessRepository');
    // The filter's own error alert stays withheld in production.
    expect(output).toContain('Internal error (details withheld)');
    expect(output).not.toContain('ACCESS UNAVAILABLE');
    for (const secret of [SENTINEL_REASON, DB_SENTINEL, bearer.slice(7)]) {
      expect(output).not.toContain(secret);
    }
    expect(JSON.stringify(response.body)).not.toContain(requestId);
    expect(admission.inFlight).toBe(0);
  });

  it('write admission: over the limit is refused at once (503, Retry-After), no transaction opened; a protected read still answers', async () => {
    prisma.hold = true;
    const entered = prisma.whenEntered();
    const first = post().then((response) => response);
    await entered;
    expect(admission.inFlight).toBe(1);

    const [refused, output] = await emitted(() => post());
    expect(refused.status).toBe(503);
    expect(refused.body).toEqual(ACCESS_503);
    expect(refused.headers['retry-after']).toBe('1');
    expect(refused.headers['cache-control']).toBe('no-store');
    expect(prisma.transactions).toBe(1);
    expect(output).toContain('ACCESS OVERLOADED');
    expect(output).not.toContain(SENTINEL_REASON);

    // An unrelated protected read is not blocked by the held write.
    const servers = await request(baseUrl)
      .get('/api/v1/servers')
      .set('Authorization', bearer);
    expect(servers.status).toBe(200);
    expect(servers.body).toEqual({ servers: [] });

    prisma.releaseAll();
    const held = await first;
    expect(held.status).toBe(201);
    expect(admission.inFlight).toBe(0);

    prisma.hold = false;
    const again = await post();
    expect(again.status).toBe(201);
    expect(prisma.transactions).toBe(2);
    expect(admission.inFlight).toBe(0);
  });
});
