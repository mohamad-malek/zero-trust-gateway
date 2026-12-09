import { BadRequestException } from '@nestjs/common';
import { INVALID_REQUEST_MESSAGE } from '../../access/dto/access-requests';
import {
  parseHeartbeat,
  parseGrantCheck,
  parseSessionEnd,
  parseSessionId,
  SESSION_END_REASONS,
} from './internal-requests';

const KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const GOOD = {
  certificate: 'ssh-ed25519-cert-v01@openssh.com AAAA',
  username: 'alice',
  target: 'web01',
  publicKey: KEY,
};

function refused(run: () => unknown): void {
  try {
    run();
    throw new Error('expected a refusal');
  } catch (error: unknown) {
    expect(error).toBeInstanceOf(BadRequestException);
    expect((error as BadRequestException).message).toBe(
      INVALID_REQUEST_MESSAGE,
    );
  }
}

describe('internal request parsing', () => {
  describe('grant check', () => {
    it('accepts exactly the four fields', () => {
      const parsed = parseGrantCheck(GOOD);
      expect(parsed.username).toBe('alice');
      expect(parsed.target).toBe('web01');
      expect(parsed.publicKey.line).toBe(KEY);
    });

    it.each([
      ['missing field', { ...GOOD, target: undefined }],
      ['extra field', { ...GOOD, extra: 1 }],
      ['non-object', 'x'],
      ['array', [GOOD]],
      ['null', null],
    ])('refuses %s', (_name, body) => refused(() => parseGrantCheck(body)));

    it.each([
      'db01; rm -rf /',
      'db01 extra',
      '-oProxyCommand=x',
      'DB01',
      'db.01',
      '../etc',
      '',
      'a'.repeat(64),
      'db01\n',
    ])('refuses the target %p', (target) =>
      refused(() => parseGrantCheck({ ...GOOD, target })),
    );

    it.each([
      'root',
      'sna12-test',
      'Alice',
      'a,b',
      '-x',
      'a b',
      '',
      'x'.repeat(33),
    ])('refuses the username %p', (username) =>
      refused(() => parseGrantCheck({ ...GOOD, username })),
    );

    it.each([
      'ssh-rsa AAAA',
      `${KEY}\nssh-ed25519 AAAA`,
      '-----BEGIN OPENSSH PRIVATE KEY-----',
      42,
    ])('refuses the public key %p', (publicKey) =>
      refused(() => parseGrantCheck({ ...GOOD, publicKey })),
    );

    it('refuses an oversized certificate', () => {
      refused(() =>
        parseGrantCheck({ ...GOOD, certificate: 'a'.repeat(5_000) }),
      );
    });
  });

  describe('session end', () => {
    it.each(SESSION_END_REASONS)('accepts the reason %s', (reason) => {
      expect(parseSessionEnd({ reason, bytesIn: 0, bytesOut: 12 })).toEqual({
        reason,
        bytesIn: 0,
        bytesOut: 12,
        recording: null,
      });
    });

    it.each([
      { reason: 'because', bytesIn: 0, bytesOut: 0 },
      { reason: 'deadline', bytesIn: -1, bytesOut: 0 },
      { reason: 'deadline', bytesIn: 1.5, bytesOut: 0 },
      { reason: 'deadline', bytesIn: '1', bytesOut: 0 },
      { reason: 'deadline', bytesIn: 0, bytesOut: 2 ** 60 },
      { reason: 'deadline', bytesIn: 0 },
      { reason: 'deadline', bytesIn: 0, bytesOut: 0, status: 'KILLED' },
    ])('refuses %j', (body) => refused(() => parseSessionEnd(body)));
  });

  it('session ids must be canonical UUIDs', () => {
    expect(parseSessionId('0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f')).toBe(
      '0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f',
    );
    for (const id of ['x', '', '0F9D3D7E-0B5E-4F3C-9D2A-1A2B3C4D5E6F', 7]) {
      refused(() => parseSessionId(id));
    }
  });

  describe('phase 3 bodies', () => {
    const SHA = 'a'.repeat(64);
    it('end: preserves recording and ignores the legacy drop count', () => {
      expect(
        parseSessionEnd({
          reason: 'terminated',
          bytesIn: 1,
          bytesOut: 2,
          recording: { sha256: SHA, bytes: 10, events: 2, truncated: false },
          commandsDropped: 3,
        }),
      ).toEqual({
        reason: 'terminated',
        bytesIn: 1,
        bytesOut: 2,
        recording: { sha256: SHA, bytes: 10, events: 2, truncated: false },
      });
      for (const recording of [
        { sha256: SHA.toUpperCase(), bytes: 1, events: 1, truncated: false },
        { sha256: SHA, bytes: -1, events: 1, truncated: false },
        { sha256: SHA, bytes: 1, events: 1 },
        { sha256: SHA, bytes: 1, events: 1, truncated: 'no' },
        { sha256: SHA, bytes: 1, events: 1, truncated: false, path: '/etc' },
      ]) {
        refused(() =>
          parseSessionEnd({
            reason: 'deadline',
            bytesIn: 0,
            bytesOut: 0,
            recording,
          }),
        );
      }
      refused(() =>
        parseSessionEnd({
          reason: 'deadline',
          bytesIn: 0,
          bytesOut: 0,
          commandsDropped: -1,
        }),
      );
    });

    it('heartbeat: an empty object only', () => {
      expect(() => parseHeartbeat({})).not.toThrow();
      refused(() => parseHeartbeat({ terminate: true }));
    });
  });
});
