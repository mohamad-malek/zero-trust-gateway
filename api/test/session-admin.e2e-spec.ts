/**
 * Dashboard session/audit endpoints over HTTP (compiled app, fake
 * repositories, no database): authentication first, role checks, strict
 * query/body validation, no-store, and the internal Phase 3 routes behind
 * the service guard. The database behaviour is in test/db/sessions.
 */
import { createHash, hkdfSync, randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import { sign } from 'jsonwebtoken';
import request from 'supertest';
import { AppModule } from '../src/app.module';
import { configureApp } from '../src/bootstrap';
import { LOOPBACK_HOST } from '../src/config/app-config';
import {
  AccountStateRepository,
  type CurrentUser,
} from '../src/auth/account-state.repository';
import {
  ACCESS_AUDIENCE,
  TOKEN_ISSUER,
} from '../src/auth/tokens/token.service';
import { SessionAdminRepository } from '../src/sessions/session-admin.repository';
import { SESSION_CONFIG } from '../src/sessions/session-config';
import { appTestEnv } from './support/auth-test-env';

const SESSION = randomUUID();
const SERVICE_TOKEN = randomUUID().replaceAll('-', '');

function bearer(master: Buffer, sub: string): string {
  const key = Buffer.from(
    hkdfSync('sha256', master, Buffer.alloc(0), 'zt-gateway/jwt/access/v1', 32),
  );
  const iat = Math.floor(Date.now() / 1000);
  return `Bearer ${sign(
    {
      sub,
      typ: 'access',
      jti: randomUUID(),
      iss: TOKEN_ISSUER,
      aud: ACCESS_AUDIENCE,
      iat,
      exp: iat + 1800,
    },
    key,
    { algorithm: 'HS256' },
  )}`;
}

describe('session administration HTTP (e2e, fake repositories)', () => {
  let app: NestExpressApplication;
  let baseUrl: string;
  let auth: string;
  let sessionExists: boolean;
  const current: { user: CurrentUser } = {
    user: {
      id: randomUUID(),
      username: 'sara',
      fullName: null,
      email: null,
      status: 'ACTIVE',
      mfaEnabled: true,
      temporarilyLocked: false,
      roles: ['auditor'],
    },
  };
  const repo = {
    listed: 0,
    terminations: 0,
    listSessions(): Promise<unknown[]> {
      this.listed += 1;
      return Promise.resolve([]);
    },
    listAudit(): Promise<unknown[]> {
      return Promise.resolve([
        {
          id: '7',
          ts: new Date('2026-12-09T10:00:00Z'),
          actor_id: null,
          actor_username: null,
          action: 'session.started',
          target: `session:${SESSION}`,
          session_id: SESSION,
        },
      ]);
    },
    findSession(): Promise<Record<string, never> | null> {
      return Promise.resolve(sessionExists ? {} : null);
    },
    requestTermination(): Promise<{ kind: 'not_found' }> {
      this.terminations += 1;
      return Promise.resolve({ kind: 'not_found' });
    },
    reconcileStale(): Promise<number> {
      return Promise.resolve(0);
    },
  };

  beforeAll(async () => {
    const env = appTestEnv();
    Object.assign(process.env, env);
    const master = Buffer.from(env['AUTH_JWT_SIGNING_KEY'] ?? '', 'base64');
    auth = bearer(master, current.user.id);
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(AccountStateRepository)
      .useValue({
        findCurrentUser: () => Promise.resolve(current.user),
      })
      .overrideProvider(SessionAdminRepository)
      .useValue(repo)
      .overrideProvider(SESSION_CONFIG)
      .useValue({
        tokenDigest: createHash('sha256').update(SERVICE_TOKEN).digest(),
        sourceAddress: '127.0.0.1',
        recordingDir: '/var/lib/gw/recordings',
      })
      .compile();
    app = moduleRef.createNestApplication<NestExpressApplication>({
      bodyParser: false,
      logger: false,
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
    sessionExists = false;
    current.user = { ...current.user, roles: ['auditor'] };
  });

  const ROUTES: [string, string][] = [
    ['GET', '/api/v1/sessions'],
    ['GET', `/api/v1/sessions/${SESSION}`],
    ['GET', `/api/v1/sessions/${SESSION}/commands`],
    ['GET', `/api/v1/sessions/${SESSION}/recording`],
    ['POST', `/api/v1/sessions/${SESSION}/terminate`],
    ['GET', '/api/v1/audit/logs'],
    ['GET', '/api/v1/audit/log/verify'],
  ];

  it.each(ROUTES)(
    '%s %s without a token → 401, no-store',
    async (method, path) => {
      const res =
        method === 'GET'
          ? await request(baseUrl).get(path)
          : await request(baseUrl).post(path).send({ reason: 'x' });
      expect(res.status).toBe(401);
      expect(res.headers['cache-control']).toBe('no-store');
    },
  );

  it.each(ROUTES)('%s %s as junior → 403 (no data)', async (method, path) => {
    current.user = { ...current.user, roles: ['junior', 'dba'] };
    const res =
      method === 'GET'
        ? await request(baseUrl).get(path).set('Authorization', auth)
        : await request(baseUrl)
            .post(path)
            .set('Authorization', auth)
            .send({ reason: 'x' });
    expect(res.status).toBe(403);
    expect(res.body).toEqual({
      statusCode: 403,
      message: 'Forbidden',
      error: 'Forbidden',
    });
  });

  it('auditor: lists sessions and audit events (fixed fields only), no-store', async () => {
    const sessions = await request(baseUrl)
      .get('/api/v1/sessions?status=live&limit=10')
      .set('Authorization', auth);
    expect(sessions.status).toBe(200);
    expect(sessions.body).toEqual({ sessions: [], nextCursor: null });
    expect(sessions.headers['cache-control']).toBe('no-store');
    const audit = await request(baseUrl)
      .get('/api/v1/audit/logs')
      .set('Authorization', auth);
    expect(audit.status).toBe(200);
    expect(audit.body).toEqual({
      events: [
        {
          id: '7',
          timestamp: '2026-12-09T10:00:00.000Z',
          actor: null,
          action: 'session.started',
          target: `session:${SESSION}`,
          sessionId: SESSION,
        },
      ],
      nextCursor: null,
    });
  });

  it('auditor cannot terminate (403) and nothing is recorded', async () => {
    const before = repo.terminations;
    const res = await request(baseUrl)
      .post(`/api/v1/sessions/${SESSION}/terminate`)
      .set('Authorization', auth)
      .send({ reason: 'x' });
    expect(res.status).toBe(403);
    expect(repo.terminations).toBe(before);
  });

  it('strict input: unknown query keys, bad ids, bad bodies → 400 without echo', async () => {
    current.user = { ...current.user, roles: ['senior'] };
    const bad = [
      request(baseUrl)
        .get('/api/v1/sessions?status=all')
        .set('Authorization', auth),
      request(baseUrl)
        .get('/api/v1/sessions?admin=1')
        .set('Authorization', auth),
      request(baseUrl)
        .get('/api/v1/sessions/..%2f..%2fetc')
        .set('Authorization', auth),
      request(baseUrl)
        .get('/api/v1/sessions/not-a-uuid/recording')
        .set('Authorization', auth),
      request(baseUrl)
        .post(`/api/v1/sessions/${SESSION}/terminate`)
        .set('Authorization', auth)
        .send({ reason: '' }),
      request(baseUrl)
        .post(`/api/v1/sessions/${SESSION}/terminate`)
        .set('Authorization', auth)
        .type('form')
        .send('reason=x'),
    ];
    for (const res of await Promise.all(bad)) {
      expect(res.status).toBe(400);
      expect(JSON.stringify(res.body)).not.toMatch(/etc|admin|all/);
    }
  });

  it('senior: unknown session → 404 on terminate and detail', async () => {
    current.user = { ...current.user, roles: ['senior'] };
    const term = await request(baseUrl)
      .post(`/api/v1/sessions/${SESSION}/terminate`)
      .set('Authorization', auth)
      .send({ reason: 'policy violation' });
    expect(term.status).toBe(404);
    const detail = await request(baseUrl)
      .get(`/api/v1/sessions/${SESSION}`)
      .set('Authorization', auth);
    expect(detail.status).toBe(404);
  });

  it('internal Phase 3 routes are not reachable with a user token', async () => {
    for (const path of ['heartbeat', 'commands']) {
      const res = await request(baseUrl)
        .post(`/api/v1/internal/sessions/${SESSION}/${path}`)
        .set('Authorization', auth)
        .send({});
      expect(res.status).toBe(401);
    }
  });

  it('reports command auditing unavailable and refuses an authenticated submission', async () => {
    sessionExists = true;
    const path = '/api/v1/sessions/' + SESSION + '/commands';
    const view = await request(baseUrl).get(path).set('Authorization', auth);
    expect(view.status).toBe(200);
    expect(view.body).toEqual({
      sessionId: SESSION,
      evidence: 'unavailable',
      commands: [],
      commandsDropped: 0,
      nextCursor: null,
    });
    expect(view.headers['cache-control']).toBe('no-store');
    const rejected = await request(baseUrl)
      .post(path.replace('/api/v1/', '/api/v1/internal/'))
      .set('Authorization', 'Bearer ' + SERVICE_TOKEN)
      .send({ commands: [{ text: 'sensitive test fixture' }] });
    expect(rejected.status).toBe(503);
    expect(rejected.text).not.toContain('sensitive test fixture');
    expect(rejected.headers['cache-control']).toBe('no-store');
  });
});
