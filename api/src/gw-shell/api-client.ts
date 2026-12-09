/**
 * The gateway shell's HTTP client for the internal endpoints: grant check,
 * session heartbeat (liveness and termination requests) and session end.
 *
 * Plain HTTP to 127.0.0.1 only (the API listens on loopback; the credential
 * never leaves the host). The service token goes in the Authorization
 * header and is never logged. Responses are size-limited, time-limited and
 * validated field by field: whatever the API says becomes an ssh argument
 * only after the same patterns that the argument builder uses.
 *
 * Fail closed: any transport error, timeout, unexpected status or malformed
 * answer is ApiUnavailableError, and the shell does not connect.
 */
import { request } from 'node:http';
import { isAllowedPrincipal } from '../certificates/certificate-profile';
import { isUnicastIpv4 } from '../sessions/session-config';
import { isValidTarget } from '../sessions/target-name';
import type { SessionEndReason } from '../sessions/dto/internal-requests';
import type { RecordingSummary } from './recorder';

const MAX_RESPONSE_BYTES = 64 * 1024;
export const API_TIMEOUT_MS = 15_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CERTIFICATE_LINE =
  /^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/]{1,4000}={0,2}$/;

export class ApiUnavailableError extends Error {
  constructor() {
    super('gateway API unavailable');
    this.name = 'ApiUnavailableError';
  }
}

export interface ApiEndpoint {
  readonly apiPort: number;
  readonly token: string;
  readonly timeoutMs?: number;
}

export interface GrantRequest {
  readonly certificate: string;
  readonly username: string;
  readonly target: string;
  /** "ssh-ed25519 <base64>" of the throw-away key. */
  readonly publicKey: string;
}

export interface Grant {
  readonly sessionId: string;
  readonly hostname: string;
  readonly ip: string;
  readonly port: number;
  readonly loginUser: string;
  readonly remainingSeconds: number;
  readonly sourceAddress: string;
  readonly certificate: string;
}

export type GrantResult =
  | { readonly allowed: false; readonly reason: string }
  | { readonly allowed: true; readonly grant: Grant };

function post(
  endpoint: ApiEndpoint,
  path: string,
  body: unknown,
  signal?: AbortSignal,
): Promise<{ status: number; json: unknown }> {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body), 'utf8');
    let done = false;
    const fail = (): void => {
      if (!done) {
        done = true;
        clearTimeout(deadline);
        reject(new ApiUnavailableError());
      }
    };
    const req = request(
      {
        host: '127.0.0.1',
        port: endpoint.apiPort,
        path: `/api/v1${path}`,
        method: 'POST',
        headers: {
          authorization: `Bearer ${endpoint.token}`,
          'content-type': 'application/json',
          'content-length': payload.length,
        },
        signal,
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_RESPONSE_BYTES) {
            req.destroy();
            fail();
          } else {
            chunks.push(chunk);
          }
        });
        response.on('end', () => {
          if (done) return;
          try {
            const json = JSON.parse(
              Buffer.concat(chunks).toString('utf8'),
            ) as unknown;
            done = true;
            clearTimeout(deadline);
            resolve({ status: response.statusCode ?? 0, json });
          } catch {
            fail();
          }
        });
        response.on('error', fail);
      },
    );
    const deadline = setTimeout(() => {
      req.destroy();
      fail();
    }, endpoint.timeoutMs ?? API_TIMEOUT_MS);
    req.on('error', fail);
    req.end(payload);
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Validates the API's "allowed" answer against what was asked. */
export function parseGrant(json: unknown, asked: GrantRequest): Grant {
  if (!isRecord(json) || !isRecord(json['target'])) {
    throw new ApiUnavailableError();
  }
  const target = json['target'];
  const grant: Grant = {
    sessionId: json['sessionId'] as string,
    hostname: target['hostname'] as string,
    ip: target['ip'] as string,
    port: target['port'] as number,
    loginUser: json['loginUser'] as string,
    remainingSeconds: json['remainingSeconds'] as number,
    sourceAddress: json['sourceAddress'] as string,
    certificate: json['certificate'] as string,
  };
  if (
    typeof grant.sessionId !== 'string' ||
    !UUID.test(grant.sessionId) ||
    !isValidTarget(grant.hostname) ||
    grant.hostname !== asked.target ||
    !isUnicastIpv4(grant.ip) ||
    !Number.isInteger(grant.port) ||
    grant.port < 1 ||
    grant.port > 65_535 ||
    !isAllowedPrincipal(grant.loginUser) ||
    grant.loginUser !== asked.username ||
    !Number.isInteger(grant.remainingSeconds) ||
    grant.remainingSeconds < 1 ||
    grant.remainingSeconds > 3_600 ||
    !isUnicastIpv4(grant.sourceAddress) ||
    typeof grant.certificate !== 'string' ||
    !CERTIFICATE_LINE.test(grant.certificate)
  ) {
    throw new ApiUnavailableError();
  }
  return grant;
}

export async function checkGrant(
  endpoint: ApiEndpoint,
  asked: GrantRequest,
): Promise<GrantResult> {
  const { status, json } = await post(
    endpoint,
    '/internal/grants/check',
    asked,
  );
  if (status !== 200 || !isRecord(json)) {
    throw new ApiUnavailableError();
  }
  if (json['allowed'] === false && typeof json['reason'] === 'string') {
    return { allowed: false, reason: json['reason'] };
  }
  if (json['allowed'] !== true) {
    throw new ApiUnavailableError();
  }
  return { allowed: true, grant: parseGrant(json, asked) };
}

export interface EndReport {
  readonly reason: SessionEndReason;
  readonly bytesIn: number;
  readonly bytesOut: number;
  /** Absent if recording was not possible (the API then stores none). */
  readonly recording?: RecordingSummary;
}

function checkSessionId(sessionId: string): void {
  if (!UUID.test(sessionId)) {
    throw new ApiUnavailableError();
  }
}

export async function endSession(
  endpoint: ApiEndpoint,
  sessionId: string,
  report: EndReport,
): Promise<void> {
  checkSessionId(sessionId);
  const { status } = await post(
    endpoint,
    `/internal/sessions/${sessionId}/end`,
    report,
  );
  if (status !== 200) {
    throw new ApiUnavailableError();
  }
}

/**
 * Liveness report. The answer says whether an administrator asked for
 * this session to be terminated. Anything but a clean answer is an error
 * (the caller keeps the session and retries; it never guesses).
 */
export async function heartbeat(
  endpoint: ApiEndpoint,
  sessionId: string,
  signal?: AbortSignal,
): Promise<{ readonly terminate: boolean }> {
  checkSessionId(sessionId);
  const { status, json } = await post(
    endpoint,
    `/internal/sessions/${sessionId}/heartbeat`,
    {},
    signal,
  );
  if (
    status !== 200 ||
    !isRecord(json) ||
    typeof json['terminate'] !== 'boolean'
  ) {
    throw new ApiUnavailableError();
  }
  return { terminate: json['terminate'] };
}
