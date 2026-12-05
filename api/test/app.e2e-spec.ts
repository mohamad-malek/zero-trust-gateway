import type { AddressInfo } from 'node:net';
import type { NestExpressApplication } from '@nestjs/platform-express';
import request from 'supertest';
import { createApp } from '../src/bootstrap';
import { LOOPBACK_HOST } from '../src/config/app-config';
import { appTestEnv } from './support/auth-test-env';

/**
 * HTTP behaviour of the application built by the shared createApp()
 * (the same configuration production startup uses). The test listener is
 * bound to 127.0.0.1 only.
 */
describe('Gateway API HTTP behaviour (e2e, shared app configuration)', () => {
  let app: NestExpressApplication;
  let baseUrl: string;

  beforeAll(async () => {
    // Synthetic database/authentication settings: startup validates them.
    Object.assign(process.env, appTestEnv());
    app = await createApp({ logger: false });
    await app.listen(0, LOOPBACK_HOST);
    const address = app.getHttpServer().address() as AddressInfo;
    baseUrl = `http://${LOOPBACK_HOST}:${address.port}`;
  });

  afterAll(async () => {
    await app.close();
  });

  it('test listener is bound to 127.0.0.1 only', () => {
    const address = app.getHttpServer().address() as AddressInfo;
    expect(address.address).toBe('127.0.0.1');
    expect(address.family).toBe('IPv4');
  });

  it('GET /api/v1/health returns 200 and exactly {"status":"ok"}', async () => {
    const response = await request(baseUrl).get('/api/v1/health');

    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toMatch(/^application\/json/);
    expect(response.text).toBe('{"status":"ok"}');
    expect(response.body).toStrictEqual({ status: 'ok' });
  });

  it.each(['/health', '/api/v1/unknown', '/', '/api/v1', '/api/v2/health'])(
    'GET %s returns 404',
    async (path) => {
      const response = await request(baseUrl).get(path);
      expect(response.status).toBe(404);
    },
  );

  it('POST /api/v1/health is not routed (404)', async () => {
    const response = await request(baseUrl).post('/api/v1/health');
    expect(response.status).toBe(404);
  });

  it.each(['/api/v1/health', '/api/v1/unknown'])(
    'does not send X-Powered-By (%s)',
    async (path) => {
      const response = await request(baseUrl).get(path);
      expect(response.headers['x-powered-by']).toBeUndefined();
    },
  );

  it('does not grant cross-origin access (no CORS headers)', async () => {
    const simple = await request(baseUrl)
      .get('/api/v1/health')
      .set('Origin', 'https://attacker.example');
    expect(simple.headers['access-control-allow-origin']).toBeUndefined();

    const preflight = await request(baseUrl)
      .options('/api/v1/health')
      .set('Origin', 'https://attacker.example')
      .set('Access-Control-Request-Method', 'GET');
    expect(preflight.headers['access-control-allow-origin']).toBeUndefined();
    expect(preflight.headers['access-control-allow-methods']).toBeUndefined();
  });

  describe('request body errors are generic and do not echo input', () => {
    const SENTINEL = 'SENTINEL_HTTP_3b9d';

    function expectGeneric(
      response: request.Response,
      statusCode: number,
      error: string,
    ): void {
      expect(response.status).toBe(statusCode);
      expect(response.headers['content-type']).toMatch(/^application\/json/);
      const body = response.body as Record<string, unknown>;
      expect(Object.keys(body).sort()).toEqual([
        'error',
        'message',
        'statusCode',
      ]);
      expect(body['statusCode']).toBe(statusCode);
      expect(body['error']).toBe(error);
      expect(response.text).not.toContain(SENTINEL);
      expect(JSON.stringify(response.headers)).not.toContain(SENTINEL);
      expect(response.text).not.toMatch(/JSON|token|position|charset "/i);
    }

    it('non-JSON text sent as JSON → 400', async () => {
      const response = await request(baseUrl)
        .post('/api/v1/health')
        .set('Content-Type', 'application/json')
        .send(SENTINEL);
      expectGeneric(response, 400, 'Bad Request');
      expect(response.body).toStrictEqual({
        statusCode: 400,
        message: 'Request body could not be parsed',
        error: 'Bad Request',
      });
    });

    it('malformed JSON containing a secret-looking value → 400', async () => {
      const response = await request(baseUrl)
        .post('/api/v1/health')
        .set('Content-Type', 'application/json')
        .send(`{"password":"${SENTINEL}" x}`);
      expectGeneric(response, 400, 'Bad Request');
    });

    it('malformed JSON on the GET health route → 400', async () => {
      const response = await request(baseUrl)
        .get('/api/v1/health')
        .set('Content-Type', 'application/json')
        .send(`[${SENTINEL}`);
      expectGeneric(response, 400, 'Bad Request');
    });

    it('body larger than the parser limit → 413', async () => {
      const response = await request(baseUrl)
        .post('/api/v1/health')
        .set('Content-Type', 'application/json')
        .send(`{"a":"${SENTINEL}${'a'.repeat(150_000)}"}`);
      expectGeneric(response, 413, 'Payload Too Large');
    });

    it('unsupported charset → 415', async () => {
      const response = await request(baseUrl)
        .post('/api/v1/health')
        .set('Content-Type', `application/json; charset=${SENTINEL}`)
        .send('{}');
      expectGeneric(response, 415, 'Unsupported Media Type');
    });

    it('unsupported Content-Encoding → 415', async () => {
      const response = await request(baseUrl)
        .post('/api/v1/health')
        .set('Content-Type', 'application/json')
        .set('Content-Encoding', SENTINEL)
        .send('{}');
      expectGeneric(response, 415, 'Unsupported Media Type');
    });

    it('valid JSON and form bodies still reach routing (404 for POST)', async () => {
      const json = await request(baseUrl)
        .post('/api/v1/health')
        .set('Content-Type', 'application/json')
        .send('{"ok":true}');
      const form = await request(baseUrl)
        .post('/api/v1/health')
        .set('Content-Type', 'application/x-www-form-urlencoded')
        .send('a=1&b=2');
      expect(json.status).toBe(404);
      expect(form.status).toBe(404);
    });

    it('GET /api/v1/health with a valid JSON body still returns 200', async () => {
      const response = await request(baseUrl)
        .get('/api/v1/health')
        .set('Content-Type', 'application/json')
        .send('{}');
      expect(response.status).toBe(200);
      expect(response.text).toBe('{"status":"ok"}');
    });
  });

  it('error responses do not leak stack traces, paths or versions', async () => {
    const notFound = await request(baseUrl).get('/api/v1/unknown');
    const malformed = await request(baseUrl)
      .post('/api/v1/health')
      .set('Content-Type', 'application/json')
      .send('{"broken json');

    for (const response of [notFound, malformed]) {
      expect(response.status).toBeGreaterThanOrEqual(400);
      expect(response.status).toBeLessThan(500);
      expect(response.text).not.toMatch(/\n\s+at /);
      expect(response.text).not.toMatch(/node_modules|\/home\/|\/src\//);
      expect(response.text).not.toMatch(/express|nestjs|node\.js|v24\./i);
      expect(response.headers['x-powered-by']).toBeUndefined();
    }
  });
});
