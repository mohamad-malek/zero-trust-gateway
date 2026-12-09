import { BadRequestException } from '@nestjs/common';
import {
  encodeCursor,
  parseAuditList,
  parseCommandList,
  parseSessionList,
  parseTerminate,
} from './admin-requests';

const refused = (run: () => unknown): void => {
  expect(run).toThrow(BadRequestException);
};

describe('admin request parsing', () => {
  it('session list: status, limit, opaque cursor', () => {
    expect(parseSessionList({})).toEqual({
      status: null,
      limit: 50,
      after: null,
    });
    const cursor = encodeCursor([
      '2026-12-09T10:00:00.123456Z',
      '0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f',
    ]);
    const parsed = parseSessionList({ status: 'live', limit: '10', cursor });
    expect(parsed.status).toBe('LIVE');
    expect(parsed.limit).toBe(10);
    expect(parsed.after?.startedAt).toBe('2026-12-09T10:00:00.123456Z');
    expect(parsed.after?.id).toBe('0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f');
    for (const q of [
      { status: 'LIVE' },
      { status: 'all' },
      { limit: '0' },
      { limit: '101' },
      { limit: '1e2' },
      { cursor: 'not base64!' },
      { cursor: encodeCursor(['x', 'y']) },
      { extra: '1' },
      { status: ['live', 'ended'] },
    ]) {
      refused(() => parseSessionList(q));
    }
  });

  it('command and audit cursors', () => {
    expect(parseCommandList({ cursor: encodeCursor([7]) })).toEqual({
      limit: 50,
      afterSeq: 7,
    });
    refused(() => parseCommandList({ cursor: encodeCursor([-1]) }));
    expect(parseAuditList({ cursor: encodeCursor(['42']) }).beforeId).toBe(42n);
    refused(() => parseAuditList({ cursor: encodeCursor(['0']) }));
    refused(() => parseAuditList({ cursor: encodeCursor([42]) }));
  });

  it('terminate reason: trimmed, 1..200 printable characters, nothing else', () => {
    expect(parseTerminate({ reason: '  suspicious activity  ' })).toEqual({
      reason: 'suspicious activity',
    });
    expect(parseTerminate({ reason: 'x'.repeat(200) }).reason).toHaveLength(
      200,
    );
    for (const body of [
      {},
      { reason: '' },
      { reason: '   ' },
      { reason: 'x'.repeat(201) },
      { reason: 'line\nbreak' },
      { reason: 'tab\there' },
      { reason: 'sep x' },
      { reason: 5 },
      { reason: 'ok', force: true },
      [],
      null,
    ]) {
      refused(() => parseTerminate(body));
    }
  });
});
