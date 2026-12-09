import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApiError, errorMessage, health, phase3Api, signIn } from '../src/api.ts';

const credentials = { username: 'test-auditor', password: 'test-fixture', totp: '012345' };
const loginResponse = () => ({
  accessToken: 'test.fixture.token',
  tokenType: 'Bearer',
  expiresIn: 1800,
  expiresAt: new Date(Date.now() + 1_800_000).toISOString(),
});
const account = {
  id: '00000000-0000-0000-0000-000000000001',
  username: 'test-auditor',
  fullName: null,
  email: null,
  status: 'ACTIVE',
  mfaEnabled: true,
  roles: ['auditor'],
};

test('login sends exact credentials and obtains the current roles from /me', async ({ mock }) => {
  const routes: string[] = [];
  const login = loginResponse();
  mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    routes.push(url);
    const headers = new Headers(init.headers);
    assert.equal(init.credentials, 'omit');
    assert.equal(init.mode, 'same-origin');
    assert.equal(init.redirect, 'error');
    assert.equal(init.cache, 'no-store');
    assert.equal(init.referrerPolicy, 'no-referrer');
    if (url === '/api/v1/auth/login') {
      assert.equal(init.method, 'POST');
      assert.equal(headers.get('Content-Type'), 'application/json');
      assert.equal(headers.has('Authorization'), false);
      assert.deepEqual(JSON.parse(String(init.body)), credentials);
      return Response.json(login);
    }
    assert.equal(url, '/api/v1/me');
    assert.equal(init.method, 'GET');
    assert.equal(headers.get('Authorization'), 'Bearer ' + login.accessToken);
    assert.equal(init.body, undefined);
    return Response.json(account);
  });

  const session = await signIn(credentials, new AbortController().signal);
  assert.deepEqual(routes, ['/api/v1/auth/login', '/api/v1/me']);
  assert.deepEqual(session.account, account);
  assert.equal(session.token, login.accessToken);
});

test('login refusal and throttle responses are generic and do not open a dashboard session', async ({ mock }) => {
  for (const expected of [400, 401, 429, 503]) {
    const fetch = mock.method(globalThis, 'fetch', async () =>
      Response.json({ message: 'test internal detail' }, { status: expected }));
    await assert.rejects(signIn(credentials, new AbortController().signal), (error: unknown) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.status, expected);
      assert.doesNotMatch(errorMessage(error, true), /internal detail/);
      return true;
    });
    assert.equal(fetch.mock.callCount(), 1);
    fetch.mock.restore();
  }
});

test('an expired token or wrong token type is rejected before requesting the profile', async ({ mock }) => {
  for (const response of [
    { ...loginResponse(), expiresAt: new Date(0).toISOString() },
    { ...loginResponse(), tokenType: 'Enrollment' },
  ]) {
    const fetch = mock.method(globalThis, 'fetch', async () => Response.json(response));
    await assert.rejects(signIn(credentials, new AbortController().signal), ApiError);
    assert.equal(fetch.mock.callCount(), 1);
    fetch.mock.restore();
  }
});

test('refused and malformed profiles prevent login even when the token endpoint succeeds', async ({ mock }) => {
  for (const response of [
    Response.json({}, { status: 401 }),
    Response.json({ ...account, status: 'LOCKED' }),
    Response.json({ ...account, mfaEnabled: false }),
    Response.json({ ...account, roles: [123] }),
  ]) {
    const fetch = mock.method(globalThis, 'fetch', async (url: string) =>
      url === '/api/v1/me' ? response : Response.json(loginResponse()));
    await assert.rejects(signIn(credentials, new AbortController().signal), ApiError);
    assert.equal(fetch.mock.callCount(), 2);
    fetch.mock.restore();
  }
});

test('liveness reads only the verified health contract and rejects an HTML fallback', async ({ mock }) => {
  const fetch = mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(url, '/api/v1/health');
    assert.equal(new Headers(init.headers).has('Authorization'), false);
    return Response.json({ status: 'ok' });
  });
  assert.deepEqual(await health(new AbortController().signal), { status: 'ok' });
  fetch.mock.restore();

  mock.method(globalThis, 'fetch', async () =>
    new Response('<html></html>', { headers: { 'Content-Type': 'text/html' } }));
  await assert.rejects(health(new AbortController().signal), ApiError);
});

const token = 'test.fixture.token';
const signal = new AbortController().signal;
const timestamp = '2026-12-09T12:00:00.000Z';
const recordingSha = 'a'.repeat(64);
const liveSession = {
  id: account.id,
  user: { id: account.id, username: 'operator' },
  server: { id: account.id, hostname: 'web01' },
  status: 'LIVE',
  startedAt: timestamp,
  expiresAt: timestamp,
  endedAt: null,
  endReason: null,
  lastHeartbeatAt: null,
  heartbeatStale: true,
  terminateRequested: false,
  recording: { available: false, sha256: null, bytes: null, truncated: false },
  commandAuditing: 'unavailable',
  commandCount: 0,
  commandsDropped: 0,
  bytesIn: 0,
  bytesOut: 0,
  canTerminate: false,
};

test('session pagination uses the verified list wrapper and forwards an opaque cursor', async ({ mock }) => {
  const cursor = 'e30_SessionBoundary';
  const fetch = mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(new Headers(init.headers).get('Authorization'), 'Bearer ' + token);
    assert.equal(url, '/api/v1/sessions?limit=50&cursor=' + cursor + '&status=live');
    return Response.json({ sessions: [liveSession], nextCursor: null });
  });
  assert.deepEqual(await phase3Api.sessions(token, cursor, signal), {
    items: [liveSession], nextCursor: null,
  });
  fetch.mock.restore();
  mock.method(globalThis, 'fetch', async () => Response.json({ items: [liveSession], nextCursor: null }));
  await assert.rejects(phase3Api.sessions(token, null, signal), { status: 502 });
});

test('session detail identifies unavailable command auditing and rejects mismatched IDs', async ({ mock }) => {
  const fetch = mock.method(globalThis, 'fetch', async (url: string) => {
    assert.equal(url, '/api/v1/sessions/' + account.id);
    return Response.json(liveSession);
  });
  assert.equal((await phase3Api.session(token, account.id, signal)).commandAuditing, 'unavailable');
  fetch.mock.restore();
  mock.method(globalThis, 'fetch', async () => Response.json({
    ...liveSession, id: '00000000-0000-0000-0000-000000000099',
  }));
  await assert.rejects(phase3Api.session(token, account.id, signal), { status: 502 });
});

test('audit uses events and nested actors and verifies integrity on the actual route', async ({ mock }) => {
  const event = {
    id: '9007199254740993', timestamp,
    actor: { id: account.id, username: null },
    action: 'session.started', target: null, sessionId: account.id,
  };
  const verification = { valid: false, checkedEntries: 3, firstInvalidId: event.id };
  mock.method(globalThis, 'fetch', async (url: string) => {
    if (url === '/api/v1/audit/logs?limit=50') {
      return Response.json({ events: [event], nextCursor: null });
    }
    assert.equal(url, '/api/v1/audit/log/verify');
    return Response.json(verification);
  });
  assert.deepEqual((await phase3Api.audit(token, null, signal)).items, [event]);
  assert.deepEqual(await phase3Api.verifyAudit(token, signal), verification);
});

test('recording requires verified v2 output and distinguishes integrity failure from absence', async ({ mock }) => {
  let response = Response.json({
    sessionId: account.id, format: 'asciicast-v2-output', integrity: 'verified',
    sha256: recordingSha, width: 80, height: 24, durationMs: 1000,
    frames: [{ t: 0, data: 'header' }, { t: 1000, data: 'output' }],
    truncatedAtSource: true, truncatedForPlayback: false,
  });
  mock.method(globalThis, 'fetch', async () => response);
  const playback = await phase3Api.recording(token, account.id, signal);
  assert.deepEqual(playback.frames.at(-1), { t: 1000, data: 'output' });
  assert.equal(playback.truncatedAtSource, true);
  response = Response.json({ ...playback, frames: [{ atMs: 0, text: 'old format' }] });
  await assert.rejects(phase3Api.recording(token, account.id, signal), { status: 502 });
  for (const [message, failed] of [
    ['Recording integrity check failed', true],
    ['Recording not available', false],
  ] as const) {
    response = Response.json({ message }, { status: 409 });
    await assert.rejects(phase3Api.recording(token, account.id, signal), {
      status: 409, recordingIntegrityFailed: failed,
    });
  }
});

test('termination accepts only a shell-confirmed, revoked receipt and preserves uncertainty', async ({ mock }) => {
  const reason = { reason: 'Test only' };
  const valid = {
    sessionId: account.id, status: 'KILLED', requestedAt: timestamp, endedAt: timestamp,
    requestedBy: 'operator', reason: reason.reason, endReason: 'termination_acknowledged',
    certificateRevoked: true, confirmation: 'gateway_shell_reported_end',
  };
  let response = Response.json(valid);
  mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(url, '/api/v1/sessions/' + account.id + '/terminate');
    assert.equal(init.method, 'POST');
    assert.deepEqual(JSON.parse(String(init.body)), reason);
    return response;
  });
  assert.deepEqual(await phase3Api.terminate(token, account.id, reason, signal), valid);
  for (const invalid of [
    { ...valid, endReason: 'reconciled_after_deadline' },
    { ...valid, certificateRevoked: false },
    { ...valid, confirmation: null },
  ]) {
    response = Response.json(invalid);
    await assert.rejects(phase3Api.terminate(token, account.id, reason, signal), { status: 502 });
  }
  for (const status of [403, 409, 503]) {
    response = Response.json({}, { status });
    await assert.rejects(phase3Api.terminate(token, account.id, reason, signal), { status });
  }
});
