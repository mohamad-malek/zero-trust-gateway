import { BadRequestException } from '@nestjs/common';
import {
  hasUnsafeText,
  parseAccessRequestId,
  parseCreateAccessRequest,
  REASON_MAX_LENGTH,
} from './access-requests';

const ID = '0f8fad5b-d9cb-469f-a165-70867728950e';

function rejects(body: unknown): void {
  expect(() => parseCreateAccessRequest(body)).toThrow(BadRequestException);
  try {
    parseCreateAccessRequest(body);
  } catch (error) {
    // Fixed message; nothing submitted is echoed.
    expect((error as BadRequestException).getResponse()).toEqual({
      statusCode: 400,
      message: 'Invalid request',
      error: 'Bad Request',
    });
  }
}

describe('access request body parsing (strict)', () => {
  it('accepts exactly serverId + reason and trims the reason', () => {
    expect(
      parseCreateAccessRequest({ serverId: ID, reason: '  check logs  ' }),
    ).toEqual({ serverId: ID, reason: 'check logs' });
    expect(
      parseCreateAccessRequest({
        serverId: ID,
        reason: 'x'.repeat(REASON_MAX_LENGTH),
      }).reason,
    ).toHaveLength(REASON_MAX_LENGTH);
    expect(
      parseCreateAccessRequest({ serverId: ID, reason: 'تحقق من السجلات 🔍' })
        .reason,
    ).toBe('تحقق من السجلات 🔍');
  });

  it.each([
    ['null', null],
    ['array', [ID, 'reason']],
    ['string', 'serverId'],
    ['empty object', {}],
    ['missing reason', { serverId: ID }],
    ['missing serverId', { reason: 'x' }],
  ])('rejects %s', (_label, body) => rejects(body));

  it.each([
    ['userId', { userId: ID }],
    ['user', { user: 'alice' }],
    ['roles', { roles: ['senior'] }],
    ['permissions', { permissions: { canSsh: true } }],
    ['decision', { decision: 'APPROVED' }],
    ['decisionMethod', { decisionMethod: 'MANUAL_APPROVAL' }],
    ['maxSessionMinutes', { maxSessionMinutes: 60 }],
    ['sourceIp', { sourceIp: '10.10.10.20' }],
    ['riskScore', { riskScore: 0 }],
    ['factorScores', { factorScores: {} }],
    ['decidedBy', { decidedBy: ID }],
    ['hostname', { hostname: 'db01' }],
  ])('rejects a client-supplied %s field', (_label, extra) =>
    rejects({ serverId: ID, reason: 'ok', ...extra }),
  );

  it('rejects prototype tricks and non-plain objects', () => {
    rejects(JSON.parse(`{"serverId":"${ID}","__proto__":{"reason":"x"}}`));
    rejects(
      Object.assign(Object.create(null) as object, {
        serverId: ID,
        reason: 'x',
      }),
    );
    rejects(
      new (class Body {
        serverId = ID;
        reason = 'x';
      })(),
    );
  });

  it.each([
    ['uppercase', ID.toUpperCase()],
    ['no dashes', ID.replace(/-/g, '')],
    ['braced', `{${ID}}`],
    ['too short', ID.slice(1)],
    ['trailing space', `${ID} `],
    ['SQL', "' OR 1=1 --"],
    ['number', 42],
    ['empty', ''],
  ])('rejects a malformed serverId (%s)', (_label, serverId) =>
    rejects({ serverId, reason: 'ok' }),
  );

  it.each([
    ['empty', ''],
    ['blank', '   '],
    ['tabs only', '\t\t'],
    ['no-break spaces only', '  '],
    ['too long', 'x'.repeat(REASON_MAX_LENGTH + 1)],
    ['newline', 'line1\nline2'],
    ['carriage return', 'a\rb'],
    ['NUL', 'a\u0000b'],
    ['DEL', 'a\u007fb'],
    ['C1 control', 'a\u0085b'],
    ['line separator', 'a b'],
    ['bidi override', 'a‮b'],
    ['bidi isolate', 'a⁦b'],
    ['unpaired high surrogate', 'a\ud800b'],
    ['unpaired low surrogate', 'a\udc00b'],
    ['number', 12],
    ['object', { text: 'x' }],
    ['null', null],
  ])('rejects an invalid reason (%s)', (_label, reason) =>
    rejects({ serverId: ID, reason }),
  );

  it('detects unsafe text precisely', () => {
    expect(hasUnsafeText('plain text 123')).toBe(false);
    expect(hasUnsafeText('emoji 🔍 ok')).toBe(false);
    expect(hasUnsafeText('\ud83d')).toBe(true);
  });

  it('request ids must be canonical lowercase UUIDs', () => {
    expect(parseAccessRequestId(ID)).toBe(ID);
    for (const bad of [ID.toUpperCase(), 'abc', '', `${ID}x`, undefined, 7]) {
      expect(() => parseAccessRequestId(bad)).toThrow(BadRequestException);
    }
  });

  describe('publicKey (optional)', () => {
    const blob = Buffer.concat([
      Buffer.from([0, 0, 0, 11]),
      Buffer.from('ssh-ed25519'),
      Buffer.from([0, 0, 0, 32]),
      Buffer.alloc(32, 5),
    ]).toString('base64');
    const KEY = `ssh-ed25519 ${blob}`;

    it('accepts a valid Ed25519 key and returns it parsed (comment dropped)', () => {
      const parsed = parseCreateAccessRequest({
        serverId: ID,
        reason: 'r',
        publicKey: `${KEY} alice@laptop`,
      });
      expect(parsed.publicKey?.line).toBe(KEY);
      expect(parsed.publicKey?.fingerprint).toMatch(/^SHA256:/);
    });

    it.each([
      ['null', null],
      ['empty', ''],
      ['number', 7],
      ['RSA key', `ssh-rsa ${blob}`],
      ['certificate', `ssh-ed25519-cert-v01@openssh.com ${blob}`],
      ['private key', '-----BEGIN OPENSSH PRIVATE KEY-----'],
      ['line injection', `${KEY}\nssh-ed25519 ${blob}`],
      ['oversized', `${KEY} ${'a'.repeat(300)}`],
    ])(
      'rejects an invalid publicKey (%s) with the fixed 400',
      (_l, publicKey) => rejects({ serverId: ID, reason: 'r', publicKey }),
    );

    it('still refuses any other extra key', () => {
      rejects({ serverId: ID, reason: 'r', publicKey: KEY, principal: 'root' });
      rejects({ serverId: ID, reason: 'r', certificate: KEY });
    });
  });
});
