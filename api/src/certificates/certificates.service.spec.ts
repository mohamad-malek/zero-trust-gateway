import { HttpException } from '@nestjs/common';
import type { CurrentUser } from '../auth/account-state.repository';
import type {
  CertificatesRepository,
  IssueResult,
  RevokeResult,
} from './certificates.repository';
import { CertificatesService } from './certificates.service';
import type { SshCertificateAuthority } from './ssh-certificate-authority';
import { parseEd25519PublicKey, type SshPublicKey } from './ssh-public-key';
import {
  parseCertificateId,
  parseRevokeCertificate,
} from './dto/revoke-certificate';

function key(fill: number): SshPublicKey {
  const s = (b: Buffer): Buffer => {
    const l = Buffer.alloc(4);
    l.writeUInt32BE(b.length);
    return Buffer.concat([l, b]);
  };
  return parseEd25519PublicKey(
    `ssh-ed25519 ${Buffer.concat([s(Buffer.from('ssh-ed25519')), s(Buffer.alloc(32, fill))]).toString('base64')}`,
  );
}
const CA = key(1);
const SUBJECT = key(2);
const USER = { id: '11111111-1111-4111-8111-111111111111' } as CurrentUser;
const ID = '44444444-4444-4444-8444-444444444444';

function statusOf(work: () => unknown): Promise<number> {
  return Promise.resolve()
    .then(work)
    .then(
      () => 0,
      (error: unknown) => (error as HttpException).getStatus(),
    );
}

describe('CertificatesService (unit)', () => {
  let issueResult: IssueResult;
  let revokeResult: RevokeResult;
  let enabled: boolean;
  let service: CertificatesService;

  beforeEach(() => {
    enabled = true;
    const repository = {
      issue: () => Promise.resolve(issueResult),
      revoke: () => Promise.resolve(revokeResult),
    };
    const authority = {
      get enabled() {
        return enabled;
      },
      ca: CA,
    };
    service = new CertificatesService(
      repository as unknown as CertificatesRepository,
      authority as unknown as SshCertificateAuthority,
    );
  });

  it('assertIssuable: 503 when not configured, 400 for the CA key itself', async () => {
    expect(await statusOf(() => service.assertIssuable(SUBJECT))).toBe(0);
    expect(await statusOf(() => service.assertIssuable(CA))).toBe(400);
    enabled = false;
    expect(await statusOf(() => service.assertIssuable(SUBJECT))).toBe(503);
  });

  it('issuance results map to 401 / 403 / view', async () => {
    issueResult = { kind: 'account_ineligible' };
    expect(
      await statusOf(() => service.issueForRequest(USER, ID, SUBJECT)),
    ).toBe(401);
    issueResult = { kind: 'refused', reason: 'no_longer_authorized' };
    expect(
      await statusOf(() => service.issueForRequest(USER, ID, SUBJECT)),
    ).toBe(403);
    issueResult = {
      kind: 'issued',
      certificate: {
        id: ID,
        requestId: ID,
        serial: (1n << 62n) + 1n,
        keyId: ID,
        principals: ['alice'],
        caFingerprint: CA.fingerprint,
        publicKeyFingerprint: SUBJECT.fingerprint,
        validFrom: new Date('2026-12-06T12:00:00.000Z'),
        validUntil: new Date('2026-12-06T12:15:00.000Z'),
        certificate: 'ssh-ed25519-cert-v01@openssh.com AAAA',
      },
    };
    const view = await service.issueForRequest(USER, ID, SUBJECT);
    // BIGINT serials are strings in JSON (no precision loss).
    expect(view.serial).toBe('4611686018427387905');
    expect(view.validUntil).toBe('2026-12-06T12:15:00.000Z');
  });

  it('revocation results map to 401 / 404 / 409 / view; disabled is 503', async () => {
    revokeResult = { kind: 'account_ineligible' };
    expect(await statusOf(() => service.revoke(USER, ID, 'user_request'))).toBe(
      401,
    );
    revokeResult = { kind: 'not_found' };
    expect(await statusOf(() => service.revoke(USER, ID, 'user_request'))).toBe(
      404,
    );
    revokeResult = { kind: 'already_revoked' };
    expect(await statusOf(() => service.revoke(USER, ID, 'user_request'))).toBe(
      409,
    );
    revokeResult = {
      kind: 'revoked',
      certificate: {
        id: ID,
        serial: 9n,
        caFingerprint: CA.fingerprint,
        revokedAt: new Date(0),
        reason: 'user_request',
      },
    };
    expect(await service.revoke(USER, ID, 'user_request')).toMatchObject({
      revoked: true,
      serial: '9',
    });
    enabled = false;
    expect(await statusOf(() => service.revoke(USER, ID, 'user_request'))).toBe(
      503,
    );
  });
});

describe('revocation input parsing (strict)', () => {
  it('accepts exactly one fixed reason code', () => {
    expect(parseRevokeCertificate({ reason: 'key_compromise' })).toEqual({
      reason: 'key_compromise',
    });
  });
  it.each([
    null,
    [],
    'user_request',
    {},
    { reason: 'because' },
    { reason: 'user_request', serial: '1' },
    { reason: 'user_request', caFingerprint: 'x' },
    { reason: 1 },
    Object.create({ reason: 'user_request' }) as unknown,
  ])('refuses %p', async (body) => {
    expect(await statusOf(() => parseRevokeCertificate(body))).toBe(400);
  });
  it('certificate id must be a canonical UUID', async () => {
    const mixed = '0f8fad5b-d9cb-469f-a165-70867728950e';
    expect(parseCertificateId(mixed)).toBe(mixed);
    expect(await statusOf(() => parseCertificateId(mixed.toUpperCase()))).toBe(
      400,
    );
    expect(await statusOf(() => parseCertificateId('1001'))).toBe(400);
  });
});
