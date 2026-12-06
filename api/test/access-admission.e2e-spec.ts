/**
 * Write-route admission at the HTTP level, WITHOUT a database:
 * POST /access/requests and POST /certificates/:id/revoke share ONE set of
 * per-process permits.
 *
 * The real AppModule, guards, controller, service and AccessRepository run;
 * only the guard's account lookup (AccountStateRepository) and the Prisma
 * client are replaced by in-memory fakes that the test can hold open. This
 * is deterministic test-only coordination: no production code is changed
 * for the test. Real-database behaviour is tested in test/db/access/.
 *
 * Checked: the permit is taken after local token validation and BEFORE the
 * account lookup; over the limit a valid request is refused at once
 * (generic 503, Retry-After) with no lookup; an invalid token is still 401;
 * other protected reads are not affected; the permit is released on every
 * path (201, 400, 401, 404, 503 lookup failure, rollback, unknown COMMIT)
 * and NOT while the account lookup or the decision transaction of a
 * cancelled request is still in flight. Mixed routes: access and revoke
 * POSTs draw from the same permits, and the excess of either is refused
 * before any account lookup. (Certificates are not configured in this
 * harness, so an ADMITTED revoke ends in the service's generic 503 without
 * Retry-After, after its lookup; an overload refusal carries Retry-After.)
 */
import { hkdfSync, randomUUID } from 'node:crypto';
import { request as httpRequest } from 'node:http';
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
import { AccessRequestAdmission } from '../src/access/access-request-admission';
import { AccessWriteAdmission } from '../src/access/access-write-admission';
import { PrismaService } from '../src/database/prisma.service';
import { appTestEnv } from './support/auth-test-env';

const SENTINEL_REASON = 'SENTINEL_ADMISSION_REASON_2b7e';
const ACCESS_503 = {
  statusCode: 503,
  message: 'Service unavailable',
  error: 'Service Unavailable',
};

function accessToken(master: Buffer, sub: string): string {
  const key = Buffer.from(
    hkdfSync('sha256', master, Buffer.alloc(0), 'zt-gateway/jwt/access/v1', 32),
  );
  const iat = Math.floor(Date.now() / 1000);
  return sign(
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
  );
}

/** A promise the test resolves; `entered` counts who is waiting. */
class Gate {
  private waiting: (() => void)[] = [];
  private notify: { n: number; resolve: () => void }[] = [];
  get entered(): number {
    return this.waiting.length;
  }
  wait(): Promise<void> {
    return new Promise<void>((resolve) => {
      this.waiting.push(resolve);
      this.notify
        .filter((w) => this.waiting.length >= w.n)
        .forEach((w) => w.resolve());
    });
  }
  until(n: number): Promise<void> {
    return this.waiting.length >= n
      ? Promise.resolve()
      : new Promise((resolve) => this.notify.push({ n, resolve }));
  }
  open(): void {
    this.waiting.splice(0).forEach((resume) => resume());
  }
}

async function eventually(check: () => boolean): Promise<void> {
  for (let i = 0; i < 500 && !check(); i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
  expect(check()).toBe(true);
}

describe('write-route admission (e2e, fake account lookup and Prisma)', () => {
  const WRITER: CurrentUser = {
    id: randomUUID(),
    username: 'writer',
    fullName: null,
    email: null,
    status: 'ACTIVE',
    mfaEnabled: true,
    temporarilyLocked: false,
    roles: ['senior'],
  };
  const READER: CurrentUser = { ...WRITER, id: randomUUID(), username: 'r' };
  const SERVER = randomUUID();
  const CERTIFICATE = randomUUID();

  /** The access token guard's account lookup. */
  class FakeAccounts {
    calls: string[] = [];
    hold: Gate | undefined;
    state: 'ok' | 'locked' | 'down' = 'ok';
    async findCurrentUser(id: string): Promise<CurrentUser | null> {
      this.calls.push(id);
      if (id === WRITER.id && this.hold !== undefined) {
        await this.hold.wait();
      }
      if (this.state === 'down') {
        throw new Error('database unreachable');
      }
      const user = id === WRITER.id ? WRITER : id === READER.id ? READER : null;
      return user !== null && this.state === 'locked'
        ? { ...user, temporarilyLocked: true }
        : user;
    }
  }

  /** Decision transactions (facts, insert, audit) and reads. */
  class FakePrisma {
    transactions = 0;
    hold: Gate | undefined;
    outcome: 'commit' | 'rollback' | 'lost' = 'commit';
    unknownServer = false;

    async $transaction<T>(work: (tx: object) => Promise<T>): Promise<T> {
      this.transactions += 1;
      if (this.hold !== undefined) {
        await this.hold.wait();
      }
      let n = 0;
      const tx = {
        $executeRaw: () => Promise.resolve(1),
        $queryRaw: (_s: TemplateStringsArray, ...values: unknown[]) => {
          n += 1;
          if (n === 1) {
            return Promise.resolve([
              {
                decided_at: '2026-12-06 12:00:00+00',
                account_eligible: true,
                server_id: this.unknownServer ? null : SERVER,
                hostname: this.unknownServer ? null : 'web01',
                server_enabled: this.unknownServer ? null : true,
                granting_roles: this.unknownServer ? 0 : 1,
                min_minutes: this.unknownServer ? null : 60,
              },
            ]);
          }
          if (n === 2) {
            return Promise.resolve([
              {
                id: values[0],
                server_id: SERVER,
                hostname: 'web01',
                reason: values[3],
                decision: 'APPROVED',
                decision_method: 'RBAC',
                decision_reason: 'ssh_grant',
                max_session_minutes: 60,
                risk_score: null,
                factor_scores: null,
                requested_at: new Date('2026-12-06T12:00:00.000Z'),
                decided_at: new Date('2026-12-06T12:00:00.000Z'),
              },
            ]);
          }
          if (this.outcome === 'rollback') {
            return Promise.reject(new Error('audit append failed'));
          }
          return Promise.resolve([]);
        },
      };
      const result = await work(tx);
      if (this.outcome === 'lost') {
        throw new Error('connection lost');
      }
      return result;
    }

    $queryRaw(): Promise<unknown[]> {
      return Promise.resolve([{ eligible: true, server_id: null }]);
    }
  }

  let app: NestExpressApplication;
  let baseUrl: string;
  let port: number;
  let writer: string;
  let reader: string;
  let invalid: string;
  let accounts: FakeAccounts;
  let prisma: FakePrisma;
  let admission: AccessRequestAdmission;
  let writes: AccessWriteAdmission;

  beforeAll(async () => {
    const env = appTestEnv();
    Object.assign(process.env, env);
    const key = Buffer.from(env['AUTH_JWT_SIGNING_KEY'] ?? '', 'base64');
    writer = accessToken(key, WRITER.id);
    reader = accessToken(key, READER.id);
    invalid = accessToken(Buffer.alloc(32, 7), WRITER.id);
    accounts = new FakeAccounts();
    prisma = new FakePrisma();
    admission = new AccessRequestAdmission({ limit: 2 });
    writes = new AccessWriteAdmission();
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(AccountStateRepository)
      .useValue(accounts)
      .overrideProvider(PrismaService)
      .useValue(prisma)
      .overrideProvider(AccessRequestAdmission)
      .useValue(admission)
      .overrideProvider(AccessWriteAdmission)
      .useValue(writes)
      .compile();
    app = moduleRef.createNestApplication<NestExpressApplication>({
      bodyParser: false,
      logger: false,
      abortOnError: false,
    });
    configureApp(app);
    await app.listen(0, LOOPBACK_HOST);
    port = (app.getHttpServer().address() as AddressInfo).port;
    baseUrl = `http://${LOOPBACK_HOST}:${port}`;
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(() => {
    accounts.calls = [];
    accounts.hold = undefined;
    accounts.state = 'ok';
    prisma.transactions = 0;
    prisma.hold = undefined;
    prisma.outcome = 'commit';
    prisma.unknownServer = false;
  });
  afterEach(() => {
    expect(admission.inFlight).toBe(0);
    expect(writes.inFlight).toBe(0);
  });

  function post(token: string, body: unknown = undefined): request.Test {
    return request(baseUrl)
      .post('/api/v1/access/requests')
      .set('Authorization', `Bearer ${token}`)
      .send(body ?? { serverId: SERVER, reason: SENTINEL_REASON });
  }

  function revokePost(token: string, id: string = CERTIFICATE): request.Test {
    return request(baseUrl)
      .post(`/api/v1/certificates/${id}/revoke`)
      .set('Authorization', `Bearer ${token}`)
      .send({ reason: 'user_request' });
  }

  function expectOverload(response: request.Response): void {
    expect(response.status).toBe(503);
    expect(response.body).toEqual(ACCESS_503);
    expect(response.headers['retry-after']).toBe('1');
    expect(response.headers['cache-control']).toBe('no-store');
  }

  const writerLookups = (): number =>
    accounts.calls.filter((id) => id === WRITER.id).length;

  it('lookup-stage pressure: permits bound the account lookups; the excess is refused at once without a lookup', async () => {
    const lookups = new Gate();
    accounts.hold = lookups;
    const held = [post(writer).then((r) => r), post(writer).then((r) => r)];
    await lookups.until(2);
    expect(admission.inFlight).toBe(2);

    const refused = await Promise.all([
      post(writer),
      post(writer),
      post(writer),
    ]);
    for (const response of refused) {
      expect(response.status).toBe(503);
      expect(response.body).toEqual(ACCESS_503);
      expect(response.headers['retry-after']).toBe('1');
      expect(response.headers['cache-control']).toBe('no-store');
    }
    // The refused requests never reached the database lookup.
    expect(writerLookups()).toBe(2);

    // Authentication failures stay 401 under overload (no permit taken).
    const bad = await post(invalid);
    expect(bad.status).toBe(401);
    expect(
      (await request(baseUrl).post('/api/v1/access/requests')).status,
    ).toBe(401);

    // Unrelated protected reads are not subject to POST admission.
    const listing = await request(baseUrl)
      .get('/api/v1/servers')
      .set('Authorization', `Bearer ${reader}`);
    expect(listing.status).toBe(200);
    const me = await request(baseUrl)
      .get('/api/v1/me')
      .set('Authorization', `Bearer ${reader}`);
    expect(me.status).toBe(200);

    lookups.open();
    const done = await Promise.all(held);
    expect(done.map((r) => r.status)).toEqual([201, 201]);
    expect(prisma.transactions).toBe(2);
  });

  it('decision-stage pressure: permits held through the transaction; capacity returns after it settles', async () => {
    const transactions = new Gate();
    prisma.hold = transactions;
    const held = [post(writer).then((r) => r), post(writer).then((r) => r)];
    await transactions.until(2);
    expect(admission.inFlight).toBe(2);
    expect(writes.inFlight).toBe(2);
    const refused = await post(writer);
    expect(refused.status).toBe(503);
    expect(writerLookups()).toBe(2);
    transactions.open();
    expect((await Promise.all(held)).map((r) => r.status)).toEqual([201, 201]);
    prisma.hold = undefined;
    expect((await post(writer)).status).toBe(201);
  });

  it('the permit is released on every outcome', async () => {
    const outcomes: [string, () => void, unknown, number][] = [
      ['approved', () => undefined, undefined, 201],
      ['invalid body', () => undefined, { serverId: 'x', reason: 'r' }, 400],
      [
        'extra field',
        () => undefined,
        { serverId: SERVER, reason: 'r', userId: 'u' },
        400,
      ],
      [
        'account locked at the guard',
        () => (accounts.state = 'locked'),
        undefined,
        401,
      ],
      ['guard lookup failure', () => (accounts.state = 'down'), undefined, 503],
      ['unknown server', () => (prisma.unknownServer = true), undefined, 404],
      ['rollback', () => (prisma.outcome = 'rollback'), undefined, 503],
      ['unknown COMMIT', () => (prisma.outcome = 'lost'), undefined, 503],
    ];
    for (const [label, setup, body, status] of outcomes) {
      accounts.state = 'ok';
      prisma.outcome = 'commit';
      prisma.unknownServer = false;
      setup();
      const response = await post(writer, body);
      expect([label, response.status]).toEqual([label, status]);
      expect([label, admission.inFlight]).toEqual([label, 0]);
      expect([label, writes.inFlight]).toEqual([label, 0]);
    }
    // Full capacity is still available afterwards.
    accounts.state = 'ok';
    prisma.outcome = 'commit';
    prisma.unknownServer = false;
    const lookups = new Gate();
    accounts.hold = lookups;
    const both = [post(writer).then((r) => r), post(writer).then((r) => r)];
    await lookups.until(2);
    lookups.open();
    expect((await Promise.all(both)).map((r) => r.status)).toEqual([201, 201]);
  });

  it('mixed routes: one access POST and one revoke POST hold the shared permits; excess requests on EITHER route are refused at once without an account lookup', async () => {
    const lookups = new Gate();
    accounts.hold = lookups;
    const held = [
      post(writer).then((r) => r),
      revokePost(writer).then((r) => r),
    ];
    await lookups.until(2);
    expect(admission.inFlight).toBe(2);

    const refused = await Promise.all([
      revokePost(writer),
      post(writer),
      revokePost(writer),
    ]);
    refused.forEach(expectOverload);
    // The refused requests never reached the database account lookup.
    expect(writerLookups()).toBe(2);

    // Authentication failures on the revoke route stay 401 (no permit).
    expect((await revokePost(invalid)).status).toBe(401);
    expect(
      (
        await request(baseUrl).post(
          `/api/v1/certificates/${CERTIFICATE}/revoke`,
        )
      ).status,
    ).toBe(401);
    expect(writerLookups()).toBe(2);

    lookups.open();
    const [access, revoke] = await Promise.all(held);
    expect(access?.status).toBe(201);
    // Admitted revoke: the service's own 503 (certificates not configured
    // here), not an overload refusal.
    expect(revoke?.status).toBe(503);
    expect(revoke?.headers['retry-after']).toBeUndefined();
    expect(writerLookups()).toBe(2);
  });

  it('mixed routes: two held revoke POSTs exhaust the permits for access requests too', async () => {
    const lookups = new Gate();
    accounts.hold = lookups;
    const held = [
      revokePost(writer).then((r) => r),
      revokePost(writer).then((r) => r),
    ];
    await lookups.until(2);
    expect(admission.inFlight).toBe(2);
    expectOverload(await post(writer));
    expect(writerLookups()).toBe(2);
    expect(prisma.transactions).toBe(0);
    lookups.open();
    expect((await Promise.all(held)).map((r) => r.status)).toEqual([503, 503]);
    // Capacity is back for the other route.
    accounts.hold = undefined;
    expect((await post(writer)).status).toBe(201);
  });

  it('the revoke route releases its permit on every outcome', async () => {
    const outcomes: [string, () => request.Test, () => void, number][] = [
      ['bad id', () => revokePost(writer, 'not-a-uuid'), () => undefined, 400],
      [
        'form body',
        () =>
          request(baseUrl)
            .post(`/api/v1/certificates/${CERTIFICATE}/revoke`)
            .set('Authorization', `Bearer ${writer}`)
            .type('form')
            .send('reason=user_request'),
        () => undefined,
        400,
      ],
      [
        'account locked at the guard',
        () => revokePost(writer),
        () => (accounts.state = 'locked'),
        401,
      ],
      [
        'guard lookup failure',
        () => revokePost(writer),
        () => (accounts.state = 'down'),
        503,
      ],
      ['not configured', () => revokePost(writer), () => undefined, 503],
    ];
    for (const [label, send, setup, status] of outcomes) {
      accounts.state = 'ok';
      setup();
      const response = await send();
      expect([label, response.status]).toEqual([label, status]);
      expect([label, admission.inFlight]).toEqual([label, 0]);
    }
  });

  /** Sends a POST on a raw socket and returns a function that aborts it. */
  function postThenAbort(): () => void {
    const body = JSON.stringify({ serverId: SERVER, reason: SENTINEL_REASON });
    const req = httpRequest({
      host: LOOPBACK_HOST,
      port,
      method: 'POST',
      path: '/api/v1/access/requests',
      headers: {
        authorization: `Bearer ${writer}`,
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
      },
    });
    req.on('error', () => undefined);
    req.end(body);
    return () => req.destroy();
  }

  it('client cancellation during the account lookup: the permit is held until the database work settles', async () => {
    const lookups = new Gate();
    accounts.hold = lookups;
    const abort = postThenAbort();
    await lookups.until(1);
    abort();
    // Whenever the server observes the closed connection, the permit stays
    // held: the lookup is still in flight (held at the gate).
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(admission.inFlight).toBe(1);
    lookups.open();
    // The lookup settles; the handler then runs to its end (whether it
    // records a decision or fails closed depends on whether the peer address
    // is still known) and only then releases the permit.
    await eventually(() => admission.inFlight === 0 && writes.inFlight === 0);
  });

  it('client cancellation during the decision transaction: the permit is held until the transaction settles', async () => {
    const transactions = new Gate();
    prisma.hold = transactions;
    const abort = postThenAbort();
    await transactions.until(1);
    abort();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(admission.inFlight).toBe(1);
    expect(writes.inFlight).toBe(1);
    transactions.open();
    await eventually(() => admission.inFlight === 0 && writes.inFlight === 0);
  });
});
