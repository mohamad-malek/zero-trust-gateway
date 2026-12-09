/**
 * Strict parsing of the administrative session/audit queries and the
 * termination body. Errors never echo the input.
 *
 *   GET  /sessions?status=live|ended|killed&limit=1..100&cursor=<opaque>
 *   GET  /sessions/:id/commands?limit=1..200&cursor=<opaque>
 *   GET  /audit/logs?limit=1..100&cursor=<opaque>
 *   POST /sessions/:id/terminate   { "reason": "<1..200 characters>" }
 */
import { BadRequestException } from '@nestjs/common';
import { INVALID_REQUEST_MESSAGE } from '../../access/dto/access-requests';
import type { SessionStatusFilter } from '../session-admin.repository';

export const DEFAULT_PAGE = 50;

function invalid(): BadRequestException {
  return new BadRequestException(INVALID_REQUEST_MESSAGE);
}

type Query = Record<string, unknown>;

function onlyKeys(query: Query, keys: readonly string[]): void {
  if (Object.keys(query).some((key) => !keys.includes(key))) {
    throw invalid();
  }
}

export function parseLimit(value: unknown, max: number): number {
  if (value === undefined) return Math.min(DEFAULT_PAGE, max);
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,3}$/.test(value)) {
    throw invalid();
  }
  const limit = Number(value);
  if (limit > max) throw invalid();
  return limit;
}

/** Cursors are opaque to clients: base64url of a short JSON tuple. */
export function encodeCursor(parts: readonly (string | number)[]): string {
  return Buffer.from(JSON.stringify(parts), 'utf8').toString('base64url');
}

function decodeCursor(value: unknown): unknown[] {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,200}$/.test(value)) {
    throw invalid();
  }
  try {
    const parsed: unknown = JSON.parse(
      Buffer.from(value, 'base64url').toString('utf8'),
    );
    if (!Array.isArray(parsed)) throw invalid();
    return parsed;
  } catch {
    throw invalid();
  }
}

const CURSOR_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export interface SessionListQuery {
  readonly status: SessionStatusFilter;
  readonly limit: number;
  readonly after: { readonly startedAt: string; readonly id: string } | null;
}

export function parseSessionList(query: Query): SessionListQuery {
  onlyKeys(query, ['status', 'limit', 'cursor']);
  const statuses: Record<string, SessionStatusFilter> = {
    live: 'LIVE',
    ended: 'ENDED',
    killed: 'KILLED',
  };
  const raw = query['status'];
  if (raw !== undefined && (typeof raw !== 'string' || !(raw in statuses))) {
    throw invalid();
  }
  let after: SessionListQuery['after'] = null;
  if (query['cursor'] !== undefined) {
    const [iso, id] = decodeCursor(query['cursor']);
    if (
      typeof iso !== 'string' ||
      !CURSOR_TIMESTAMP.test(iso) ||
      !Number.isFinite(Date.parse(iso)) ||
      typeof id !== 'string' ||
      !UUID.test(id)
    ) {
      throw invalid();
    }
    after = { startedAt: iso, id };
  }
  return {
    status: raw === undefined ? null : (statuses[raw] ?? null),
    limit: parseLimit(query['limit'], 100),
    after,
  };
}

export function parseCommandList(query: Query): {
  limit: number;
  afterSeq: number;
} {
  onlyKeys(query, ['limit', 'cursor']);
  let afterSeq = 0;
  if (query['cursor'] !== undefined) {
    const [seq] = decodeCursor(query['cursor']);
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) {
      throw invalid();
    }
    afterSeq = seq;
  }
  return { limit: parseLimit(query['limit'], 200), afterSeq };
}

export function parseAuditList(query: Query): {
  limit: number;
  beforeId: bigint | null;
} {
  onlyKeys(query, ['limit', 'cursor']);
  let beforeId: bigint | null = null;
  if (query['cursor'] !== undefined) {
    const [id] = decodeCursor(query['cursor']);
    if (typeof id !== 'string' || !/^[1-9][0-9]{0,18}$/.test(id)) {
      throw invalid();
    }
    beforeId = BigInt(id);
  }
  return { limit: parseLimit(query['limit'], 100), beforeId };
}

/** Printable single-line text, trimmed, 1..200 characters. */
// eslint-disable-next-line no-control-regex
const REASON = /^[^\x00-\x1f\x7f\u2028\u2029]{1,200}$/u;

export function parseTerminate(body: unknown): { reason: string } {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.getPrototypeOf(body) !== Object.prototype ||
    Object.keys(body).length !== 1 ||
    !Object.hasOwn(body, 'reason')
  ) {
    throw invalid();
  }
  const raw = (body as { reason: unknown }).reason;
  if (typeof raw !== 'string') throw invalid();
  const reason = raw.trim();
  if (!REASON.test(reason) || [...reason].length > 200) {
    throw invalid();
  }
  return { reason };
}
