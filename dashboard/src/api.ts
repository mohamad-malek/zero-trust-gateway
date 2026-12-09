import { SESSION_ID } from './contracts.ts';
import type {
  Account, AuditEvent, AuditList, AuditVerification, LoginRequest, LoginResponse,
  Recording, ReplayFrame, SessionList, SessionView, TerminateRequest, TerminateResponse,
} from './contracts.ts';

export class ApiError extends Error {
  readonly status: number;
  readonly recordingIntegrityFailed: boolean;

  constructor(status: number, recordingIntegrityFailed = false) {
    super('Gateway API error');
    this.status = status;
    this.recordingIntegrityFailed = recordingIntegrityFailed;
  }
}

export interface Session {
  account: Account;
  expiresAt: number;
  token: string;
}

type ObjectValue = Record<string, unknown>;
type Guard<T> = (value: unknown) => value is T;

function object(value: unknown): value is ObjectValue {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const string = (value: unknown): value is string => typeof value === 'string';
const nullableString = (value: unknown) => value === null || string(value);
const date = (value: unknown): value is string => string(value) && Number.isFinite(Date.parse(value));
const id = (value: unknown): value is string => string(value) && SESSION_ID.test(value);
const nullableDate = (value: unknown) => value === null || date(value);
const count = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const sha256 = (value: unknown) => string(value) && /^[0-9a-f]{64}$/.test(value);
const auditId = (value: unknown) => string(value) && /^[1-9][0-9]{0,18}$/.test(value);
const cursor = (value: unknown) =>
  value === null || (string(value) && value.length > 0 && value.length <= 200);

async function json<T>(
  path: string,
  valid: Guard<T>,
  options: { token?: string; body?: object; signal?: AbortSignal } = {},
): Promise<T> {
  const { token, body, signal } = options;
  const headers = new Headers({ Accept: 'application/json' });
  if (token) headers.set('Authorization', 'Bearer ' + token);
  if (body) headers.set('Content-Type', 'application/json');
  const timeout = AbortSignal.timeout(65_000);
  const response = await fetch('/api/v1' + path, {
    method: body ? 'POST' : 'GET',
    headers,
    body: body ? JSON.stringify(body) : undefined,
    credentials: 'omit',
    mode: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    signal: signal ? AbortSignal.any([timeout, signal]) : timeout,
  });
  if (!response.ok) {
    if (response.status === 409 && path.endsWith('/recording')) {
      const error: unknown = await response.json().catch(() => null);
      throw new ApiError(409, object(error) && error.message === 'Recording integrity check failed');
    }
    throw new ApiError(response.status);
  }
  if (response.headers.get('Content-Type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json') {
    throw new ApiError(502);
  }
  const payload: unknown = await response.json().catch(() => { throw new ApiError(502); });
  if (!valid(payload)) throw new ApiError(502);
  return payload;
}

function loginResponse(value: unknown): value is LoginResponse {
  return object(value) && value.tokenType === 'Bearer' &&
    string(value.accessToken) && /^[A-Za-z0-9._-]{1,4096}$/.test(value.accessToken) &&
    typeof value.expiresIn === 'number' && Number.isSafeInteger(value.expiresIn) &&
    value.expiresIn > 0 && date(value.expiresAt);
}

function account(value: unknown): value is Account {
  return object(value) && id(value.id) && string(value.username) &&
    nullableString(value.fullName) && nullableString(value.email) &&
    value.status === 'ACTIVE' && value.mfaEnabled === true &&
    Array.isArray(value.roles) && value.roles.every(string);
}

export function profile(token: string, signal: AbortSignal) {
  return json('/me', account, { token, signal });
}

export async function signIn(body: LoginRequest, signal: AbortSignal): Promise<Session> {
  const result = await json('/auth/login', loginResponse, { body, signal });
  const expiresAt = Math.min(Date.parse(result.expiresAt), Date.now() + result.expiresIn * 1000);
  if (expiresAt <= Date.now()) throw new ApiError(401);
  const currentAccount = await profile(result.accessToken, signal);
  if (expiresAt <= Date.now()) throw new ApiError(401);
  return { token: result.accessToken, expiresAt, account: currentAccount };
}

export function health(signal: AbortSignal) {
  return json('/health', (value): value is { status: 'ok' } =>
    object(value) && value.status === 'ok', { signal });
}

function pageQuery(cursorValue: string | null) {
  const query = new URLSearchParams({ limit: '50' });
  if (cursorValue !== null) query.set('cursor', cursorValue);
  return query;
}

function sessionView(value: unknown): value is SessionView {
  return object(value) && id(value.id) &&
    object(value.user) && id(value.user.id) && string(value.user.username) &&
    object(value.server) && id(value.server.id) && string(value.server.hostname) &&
    (value.status === 'LIVE' || value.status === 'ENDED' || value.status === 'KILLED') &&
    date(value.startedAt) && date(value.expiresAt) && nullableDate(value.endedAt) &&
    nullableDate(value.lastHeartbeatAt) && nullableString(value.endReason) &&
    typeof value.heartbeatStale === 'boolean' && typeof value.terminateRequested === 'boolean' &&
    typeof value.canTerminate === 'boolean' && object(value.recording) &&
    typeof value.recording.available === 'boolean' &&
    typeof value.recording.truncated === 'boolean' &&
    (value.recording.sha256 === null || sha256(value.recording.sha256)) &&
    (value.recording.bytes === null || count(value.recording.bytes)) &&
    (!value.recording.available || (sha256(value.recording.sha256) && count(value.recording.bytes))) &&
    value.commandAuditing === 'unavailable' && count(value.commandCount) &&
    count(value.commandsDropped) && count(value.bytesIn) && count(value.bytesOut);
}

function auditEvent(value: unknown): value is AuditEvent {
  return object(value) && auditId(value.id) && date(value.timestamp) &&
    (value.actor === null ||
      (object(value.actor) && id(value.actor.id) && nullableString(value.actor.username))) &&
    string(value.action) && nullableString(value.target) &&
    (value.sessionId === null || id(value.sessionId));
}

function recording(value: unknown, sessionId: string): value is Recording {
  if (!object(value) || value.sessionId !== sessionId || value.integrity !== 'verified' ||
      value.format !== 'asciicast-v2-output' || !sha256(value.sha256) ||
      !count(value.width) || value.width === 0 || !count(value.height) || value.height === 0 ||
      typeof value.truncatedAtSource !== 'boolean' || typeof value.truncatedForPlayback !== 'boolean' ||
      !count(value.durationMs) || !Array.isArray(value.frames) || value.frames.length > 10_000) return false;

  let lastTime = 0;
  let characters = 0;
  const durationMs = value.durationMs;
  return value.frames.every((frame: unknown): frame is ReplayFrame => {
    if (!object(frame) || !count(frame.t) || frame.t < lastTime ||
        frame.t > durationMs || !string(frame.data)) return false;
    lastTime = frame.t;
    characters += frame.data.length;
    return characters <= 1_800_000;
  });
}

export const phase3Api = {
  async sessions(token: string, cursorValue: string | null, signal: AbortSignal) {
    const query = pageQuery(cursorValue);
    query.set('status', 'live');
    const result = await json('/sessions?' + query, (value): value is SessionList =>
      object(value) && Array.isArray(value.sessions) && value.sessions.length <= 50 &&
      value.sessions.every((row) => sessionView(row) && row.status === 'LIVE') &&
      cursor(value.nextCursor), { token, signal });
    return { items: result.sessions, nextCursor: result.nextCursor };
  },
  async session(token: string, sessionId: string, signal: AbortSignal) {
    if (!id(sessionId)) throw new ApiError(400);
    return json('/sessions/' + sessionId, (value): value is SessionView =>
      sessionView(value) && value.id === sessionId, { token, signal });
  },
  async audit(token: string, cursorValue: string | null, signal: AbortSignal) {
    const result = await json('/audit/logs?' + pageQuery(cursorValue), (value): value is AuditList =>
      object(value) && Array.isArray(value.events) && value.events.length <= 50 &&
      value.events.every(auditEvent) && cursor(value.nextCursor), { token, signal });
    return { items: result.events, nextCursor: result.nextCursor };
  },
  async verifyAudit(token: string, signal: AbortSignal) {
    return json('/audit/log/verify', (value): value is AuditVerification =>
      object(value) && count(value.checkedEntries) && typeof value.valid === 'boolean' &&
      (value.valid ? value.firstInvalidId === null : auditId(value.firstInvalidId)), { token, signal });
  },
  async recording(token: string, sessionId: string, signal: AbortSignal) {
    if (!id(sessionId)) throw new ApiError(400);
    return json('/sessions/' + sessionId + '/recording',
      (value): value is Recording => recording(value, sessionId), { token, signal });
  },
  async terminate(token: string, sessionId: string, body: TerminateRequest, signal: AbortSignal) {
    if (!id(sessionId)) throw new ApiError(400);
    return json('/sessions/' + sessionId + '/terminate', (value): value is TerminateResponse =>
      object(value) && value.sessionId === sessionId && value.status === 'KILLED' &&
      value.endReason === 'termination_acknowledged' && value.certificateRevoked === true &&
      value.confirmation === 'gateway_shell_reported_end' && date(value.endedAt) &&
      date(value.requestedAt) && string(value.requestedBy) && string(value.reason),
    { token, body, signal });
  },
};

export function errorMessage(error: unknown, isLogin = false): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 400: return isLogin ? 'Check the username, password and six-digit code.' : 'The request was invalid.';
      case 401: return isLogin ? 'Sign-in was refused. Check your credentials and use a fresh code.' : 'Your sign-in has expired. Sign in again.';
      case 403: return 'Your account does not have permission for this action.';
      case 404: return 'The requested data is unavailable.';
      case 409: return 'The session state has changed.';
      case 429: return 'Too many requests. Wait before trying again.';
    }
  }
  return isLogin
    ? 'Sign-in is temporarily unavailable. Try again with a fresh code.'
    : 'Could not reach the gateway API or verify its response.';
}
