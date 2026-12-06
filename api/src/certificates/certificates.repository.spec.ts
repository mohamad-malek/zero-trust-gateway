/**
 * CertificatesRepository with a fake Prisma and a fake CA: statement order,
 * the fresh recheck, single use, and above all that NO certificate is
 * returned unless COMMIT was acknowledged. Real PostgreSQL and real
 * ssh-keygen are covered in test/db/certificates.
 */
import { Logger } from '@nestjs/common';
import type { PrismaService } from '../database/prisma.service';
import {
  AccessOverloadedError,
  AccessWriteAdmission,
} from '../access/access-write-admission';
import { isSafeErrorEvent } from '../common/safe-log-events';
import {
  CertificateOutcomeUnknownError,
  CertificateRevocationNotPublishedError,
  CertificatesRepository,
  type IssueResult,
  type RevokeResult,
} from './certificates.repository';
import type { SshCertificateAuthority } from './ssh-certificate-authority';
import { parseEd25519PublicKey, type SshPublicKey } from './ssh-public-key';

const USER = '11111111-1111-4111-8111-111111111111';
const OTHER = '55555555-5555-4555-8555-555555555555';
const SERVER = '22222222-2222-4222-8222-222222222222';
const REQUEST = '33333333-3333-4333-8333-333333333333';
const CERT = '44444444-4444-4444-8444-444444444444';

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
const NOW = new Date('2026-12-06T12:00:10.000Z');

interface Recorded {
  readonly sql: string;
  readonly values: unknown[];
}

class FakePrisma {
  readonly statements: Recorded[] = [];
  answers: unknown[][] = [];
  commitError: Error | undefined;
  failAt: { match: string; error: Error } | undefined;
  committed = false;
  rolledBack = false;

  private record(strings: TemplateStringsArray, values: unknown[]): void {
    this.statements.push({ sql: strings.join('?'), values });
  }

  readonly tx = {
    $executeRaw: (strings: TemplateStringsArray, ...values: unknown[]) => {
      this.record(strings, values);
      return Promise.resolve(1);
    },
    $queryRaw: (strings: TemplateStringsArray, ...values: unknown[]) => {
      this.record(strings, values);
      const sql = strings.join('?');
      if (this.failAt !== undefined && sql.includes(this.failAt.match)) {
        return Promise.reject(this.failAt.error);
      }
      return Promise.resolve(this.answers.shift() ?? []);
    },
  };

  async $transaction<T>(
    work: (tx: FakePrisma['tx']) => Promise<T>,
    options: { isolationLevel: string },
  ): Promise<T> {
    expect(options.isolationLevel).toBe('ReadCommitted');
    let result: T;
    try {
      result = await work(this.tx);
    } catch (error) {
      this.rolledBack = true;
      throw error;
    }
    if (this.commitError !== undefined) {
      throw this.commitError;
    }
    this.committed = true;
    return result;
  }

  sqlOf(): string[] {
    return this.statements.map((s) => s.sql.replace(/\s+/g, ' ').trim());
  }
}

class FakeAuthority {
  readonly enabled = true;
  readonly ca = CA;
  signed = 0;
  published: bigint[][] = [];
  signError: Error | undefined;
  publishError: Error | undefined;

  sign(): Promise<string> {
    this.signed += 1;
    return this.signError !== undefined
      ? Promise.reject(this.signError)
      : Promise.resolve('ssh-ed25519-cert-v01@openssh.com AAAAsigned');
  }
  /** Whether the transaction had committed when each publication ran. */
  publishedAfterCommit: boolean[] = [];
  committed: () => boolean = () => false;
  publishRevocations(
    serials: readonly bigint[],
  ): Promise<'verified' | 'updated'> {
    this.published.push([...serials]);
    this.publishedAfterCommit.push(this.committed());
    return this.publishError !== undefined
      ? Promise.reject(this.publishError)
      : Promise.resolve('updated');
  }
}

const LOCKED_APPROVED = {
  decision: 'APPROVED',
  decided_at: new Date('2026-12-06T12:00:00.000Z'),
  max_session_minutes: 30,
  server_id: SERVER,
};

const FACTS_OK = {
  now: NOW,
  account_eligible: true,
  username: 'alice',
  username_holders: 1,
  server_id: SERVER,
  hostname: 'web01',
  server_enabled: true,
  granting_roles: 1,
  min_minutes: 30,
  existing_certificates: 0,
};

describe('CertificatesRepository (unit, fake Prisma and CA)', () => {
  let prisma: FakePrisma;
  let authority: FakeAuthority;
  let admission: AccessWriteAdmission;
  let repository: CertificatesRepository;
  let errors: string[];

  beforeEach(() => {
    prisma = new FakePrisma();
    authority = new FakeAuthority();
    authority.committed = () => prisma.committed;
    admission = new AccessWriteAdmission();
    repository = new CertificatesRepository(
      prisma as unknown as PrismaService,
      admission,
      authority as unknown as SshCertificateAuthority,
    );
    errors = [];
    jest.spyOn(Logger.prototype, 'error').mockImplementation((m: unknown) => {
      errors.push(String(m));
    });
  });
  afterEach(() => jest.restoreAllMocks());

  const issue = (): Promise<IssueResult> =>
    repository.issue({ requestId: REQUEST, userId: USER, subject: SUBJECT });

  describe('issue', () => {
    it('lock, recheck, insert, sign, audit, COMMIT — then returns the certificate', async () => {
      prisma.answers = [[LOCKED_APPROVED], [FACTS_OK], [{ id: CERT }], []];
      const result = await issue();
      expect(result.kind).toBe('issued');
      if (result.kind !== 'issued') return;
      expect(prisma.committed).toBe(true);
      const sql = prisma.sqlOf();
      expect(sql[0]).toContain('lock_timeout');
      expect(sql[1]).toContain('FOR NO KEY UPDATE');
      expect(sql[2]).toContain('existing_certificates');
      expect(sql[3]).toContain('INSERT INTO gateway.certificates');
      expect(sql[4]).toContain('INSERT INTO gateway.audit_log');
      expect(sql).toHaveLength(5);
      expect(authority.signed).toBe(1);
      expect(result.certificate).toMatchObject({
        id: CERT,
        keyId: REQUEST,
        principals: ['alice'],
        caFingerprint: CA.fingerprint,
        publicKeyFingerprint: SUBJECT.fingerprint,
      });
      // 30 s backdate, whole window 15 min (limit 30 is longer).
      expect(result.certificate.validFrom.toISOString()).toBe(
        '2026-12-06T11:59:40.000Z',
      );
      expect(result.certificate.validUntil.toISOString()).toBe(
        '2026-12-06T12:14:40.000Z',
      );
      // Identifiers and key material are bound values, never SQL text.
      for (const s of prisma.statements) {
        expect(s.sql).not.toContain(USER);
        expect(s.sql).not.toContain(SUBJECT.fingerprint);
        expect(s.sql).not.toContain('alice');
      }
      const audit = JSON.parse(
        String(prisma.statements[4]?.values[3]),
      ) as Record<string, unknown>;
      expect(audit).toMatchObject({
        certificateId: CERT,
        requestId: REQUEST,
        serial: result.certificate.serial.toString(),
        publicKeyFingerprint: SUBJECT.fingerprint,
      });
      expect(JSON.stringify(audit)).not.toContain('AAAAsigned');
      expect(admission.inFlight).toBe(0);
    });

    it.each<[string, Record<string, unknown>, Record<string, unknown>, string]>(
      [
        [
          'a denied request',
          { decision: 'DENIED', max_session_minutes: null },
          {},
          'not_approved',
        ],
        [
          'a second certificate for the request',
          {},
          { existing_certificates: 1 },
          'already_issued',
        ],
        [
          'an approval older than 60 s',
          { decided_at: new Date('2026-12-06T11:58:00.000Z') },
          {},
          'stale_approval',
        ],
        [
          'a removed grant',
          {},
          { granting_roles: 0, min_minutes: null },
          'no_longer_authorized',
        ],
        [
          'a disabled target',
          {},
          { server_enabled: false },
          'no_longer_authorized',
        ],
        [
          'a duplicate username',
          {},
          { username_holders: 2 },
          'principal_not_allowed',
        ],
        [
          'the Ansible principal',
          {},
          { username: 'sna12-test' },
          'principal_not_allowed',
        ],
        ['root', {}, { username: 'root' }, 'principal_not_allowed'],
      ],
    )(
      'refuses %s: nothing inserted, nothing signed',
      async (_l, lockPatch, factsPatch, reason) => {
        prisma.answers = [
          [{ ...LOCKED_APPROVED, ...lockPatch }],
          [{ ...FACTS_OK, ...factsPatch }],
        ];
        expect(await issue()).toEqual({ kind: 'refused', reason });
        expect(authority.signed).toBe(0);
        expect(prisma.sqlOf().some((s) => s.includes('INSERT'))).toBe(false);
      },
    );

    it('locked / MFA-less account at issuance time: account_ineligible, nothing signed', async () => {
      prisma.answers = [
        [LOCKED_APPROVED],
        [{ ...FACTS_OK, account_eligible: false }],
      ];
      expect(await issue()).toEqual({ kind: 'account_ineligible' });
      expect(authority.signed).toBe(0);
    });

    it('a request of another user is not found by the owner-only lock: fails closed', async () => {
      prisma.answers = [[]];
      await expect(
        repository.issue({
          requestId: REQUEST,
          userId: OTHER,
          subject: SUBJECT,
        }),
      ).rejects.toThrow('authorization data is inconsistent');
      expect(prisma.statements[1]?.values).toEqual([REQUEST, OTHER]);
      expect(authority.signed).toBe(0);
    });

    it('signing failure: rolled back, no audit, error propagates (nothing released)', async () => {
      authority.signError = new Error('agent');
      prisma.answers = [[LOCKED_APPROVED], [FACTS_OK], [{ id: CERT }]];
      await expect(issue()).rejects.toThrow('agent');
      expect(prisma.rolledBack).toBe(true);
      expect(prisma.sqlOf().some((s) => s.includes('audit_log'))).toBe(false);
    });

    it('audit failure after signing: rolled back, the signed certificate is NOT returned', async () => {
      prisma.failAt = { match: 'audit_log', error: new Error('lock timeout') };
      prisma.answers = [[LOCKED_APPROVED], [FACTS_OK], [{ id: CERT }]];
      await expect(issue()).rejects.toThrow('lock timeout');
      expect(authority.signed).toBe(1);
      expect(prisma.rolledBack).toBe(true);
    });

    it('unknown COMMIT outcome: certificate withheld, allowlisted operator event, no retry', async () => {
      prisma.commitError = Object.assign(new Error('connection lost'), {
        code: 'P1017',
      });
      prisma.answers = [[LOCKED_APPROVED], [FACTS_OK], [{ id: CERT }], []];
      await expect(issue()).rejects.toBeInstanceOf(
        CertificateOutcomeUnknownError,
      );
      expect(authority.signed).toBe(1);
      const event = errors.find((e) =>
        e.startsWith('CERTIFICATE ISSUANCE OUTCOME UNKNOWN'),
      );
      expect(event).toContain(`request=${REQUEST} user=${USER}`);
      expect(isSafeErrorEvent(event)).toBe(true);
      expect(
        prisma
          .sqlOf()
          .filter((s) => s.includes('INSERT INTO gateway.certificates')),
      ).toHaveLength(1);
      expect(admission.inFlight).toBe(0);
    });

    it('over the write limit: refused before any transaction', async () => {
      const held = [1, 2, 3, 4].map(() => admission.acquire());
      await expect(issue()).rejects.toBeInstanceOf(AccessOverloadedError);
      expect(prisma.statements).toEqual([]);
      held.forEach((release) => release());
    });
  });

  describe('revoke', () => {
    const facts = (
      patch: Record<string, unknown> = {},
    ): Record<string, unknown> => ({
      actor_eligible: true,
      actor_revoker: false,
      certificate_id: CERT,
      request_id: REQUEST,
      owner_id: USER,
      ca_fingerprint: CA.fingerprint,
      serial: '1001',
      revoked: false,
      ...patch,
    });
    const revoke = (actorId = USER): Promise<RevokeResult> =>
      repository.revoke({
        certificateId: CERT,
        actorId,
        reason: 'key_compromise',
      });
    const REVOKED_AT = new Date('2026-12-06T12:05:00.000Z');

    const committedAnswers = (
      patch: Record<string, unknown> = {},
    ): unknown[][] => [
      [facts(patch)],
      [{ revoked_at: REVOKED_AT }],
      [{ serial: '7' }, { serial: '1001' }],
      [],
    ];

    it('row lock, facts, update, serials, audit, COMMIT, THEN the KRL (no database lock held)', async () => {
      prisma.answers = committedAnswers();
      const result = await revoke();
      expect(result).toEqual({
        kind: 'revoked',
        certificate: {
          id: CERT,
          serial: 1001n,
          caFingerprint: CA.fingerprint,
          revokedAt: REVOKED_AT,
          reason: 'key_compromise',
        },
      });
      const sql = prisma.sqlOf();
      expect(sql[0]).toContain('lock_timeout');
      expect(sql[1]).toContain('FOR NO KEY UPDATE');
      expect(sql[2]).toContain('actor_revoker');
      expect(sql[3]).toContain('UPDATE gateway.certificates');
      expect(sql[4]).toContain('AND revoked');
      expect(sql[5]).toContain('INSERT INTO gateway.audit_log');
      expect(sql).toHaveLength(6);
      // No database advisory lock is used for the KRL any more.
      expect(sql.some((q) => q.includes('advisory'))).toBe(false);
      // All revoked serials of this CA, published after COMMIT.
      expect(authority.published).toEqual([[7n, 1001n]]);
      expect(authority.publishedAfterCommit).toEqual([true]);
      const audit = JSON.parse(
        String(prisma.statements[5]?.values[3]),
      ) as Record<string, unknown>;
      expect(audit).not.toHaveProperty('krlPublished');
    });

    it('another user without the revoker role: same not_found as a missing certificate', async () => {
      prisma.answers = [[facts({ owner_id: OTHER })]];
      expect(await revoke()).toEqual({ kind: 'not_found' });
      prisma.answers = [[facts({ certificate_id: null, owner_id: null })]];
      expect(await revoke()).toEqual({ kind: 'not_found' });
      expect(
        prisma.sqlOf().some((s) => s.includes('UPDATE gateway.certificates')),
      ).toBe(false);
      expect(authority.published).toEqual([]);
    });

    it("a current revoker-role holder may revoke another user's certificate", async () => {
      prisma.answers = committedAnswers({
        owner_id: OTHER,
        actor_revoker: true,
      });
      expect((await revoke()).kind).toBe('revoked');
      const audit = JSON.parse(
        String(prisma.statements.at(-1)?.values[3]),
      ) as Record<string, unknown>;
      expect(audit).toMatchObject({
        ownerId: OTHER,
        byRevokerRole: true,
        reason: 'key_compromise',
      });
    });

    it('ineligible actor: nothing written or published', async () => {
      prisma.answers = [[facts({ actor_eligible: false })]];
      expect(await revoke()).toEqual({ kind: 'account_ineligible' });
      expect(authority.published).toEqual([]);
    });

    it('repeated revocation: nothing written, the KRL is verified/repaired with all revoked serials, then 409', async () => {
      prisma.answers = [
        [facts({ revoked: true })],
        [{ serial: '7' }, { serial: '1001' }],
      ];
      expect(await revoke()).toEqual({ kind: 'already_revoked' });
      expect(
        prisma.sqlOf().some((q) => /UPDATE gateway|audit_log/.test(q)),
      ).toBe(false);
      expect(authority.published).toEqual([[7n, 1001n]]);
      expect(authority.publishedAfterCommit).toEqual([true]);
    });

    it('repeated revocation whose KRL cannot be repaired: 503 error and an operator event', async () => {
      authority.publishError = new Error('krl');
      prisma.answers = [[facts({ revoked: true })], [{ serial: '1001' }]];
      await expect(revoke()).rejects.toBeInstanceOf(
        CertificateRevocationNotPublishedError,
      );
      const event = errors.find((e) =>
        e.startsWith('CERTIFICATE REVOCATION KRL NOT PUBLISHED'),
      );
      expect(isSafeErrorEvent(event)).toBe(true);
      expect(admission.inFlight).toBe(0);
    });

    it('a certificate of a different CA is not "revoked" by this KRL: fails closed', async () => {
      prisma.answers = [[facts({ ca_fingerprint: key(9).fingerprint })]];
      await expect(revoke()).rejects.toThrow(
        'authorization data is inconsistent',
      );
      expect(authority.published).toEqual([]);
    });

    it('audit append failure: everything rolls back BEFORE the KRL is touched', async () => {
      prisma.failAt = { match: 'audit_log', error: new Error('audit') };
      prisma.answers = committedAnswers();
      await expect(revoke()).rejects.toThrow('audit');
      expect(prisma.rolledBack).toBe(true);
      expect(prisma.committed).toBe(false);
      expect(authority.published).toEqual([]);
      expect(
        errors.some((e) => e.startsWith('CERTIFICATE REVOCATION KRL')),
      ).toBe(false);
    });

    it('KRL publication failure after COMMIT: the revocation stays committed, 503 error, actionable event', async () => {
      authority.publishError = new Error('krl');
      prisma.answers = committedAnswers();
      await expect(revoke()).rejects.toBeInstanceOf(
        CertificateRevocationNotPublishedError,
      );
      expect(prisma.committed).toBe(true);
      expect(prisma.rolledBack).toBe(false);
      const event = errors.find((e) =>
        e.startsWith('CERTIFICATE REVOCATION KRL NOT PUBLISHED'),
      );
      expect(isSafeErrorEvent(event)).toBe(true);
      expect(event).toContain(`certificate=${CERT} actor=${USER}`);
      expect(event).not.toContain('krl)');
      expect(admission.inFlight).toBe(0);
    });

    it('unknown COMMIT: the serials are still published (fail safe) and the event says krl=listed', async () => {
      prisma.commitError = new Error('connection lost');
      prisma.answers = committedAnswers();
      await expect(revoke()).rejects.toBeInstanceOf(
        CertificateOutcomeUnknownError,
      );
      expect(authority.published).toEqual([[7n, 1001n]]);
      const event = errors.find((e) =>
        e.startsWith('CERTIFICATE REVOCATION OUTCOME UNKNOWN'),
      );
      expect(isSafeErrorEvent(event)).toBe(true);
      expect(event).toContain(`certificate=${CERT} actor=${USER} krl=listed`);
      expect(admission.inFlight).toBe(0);
    });

    it('unknown COMMIT and the KRL also fails: the event says krl=not_listed', async () => {
      prisma.commitError = new Error('connection lost');
      authority.publishError = new Error('krl');
      prisma.answers = committedAnswers();
      await expect(revoke()).rejects.toBeInstanceOf(
        CertificateOutcomeUnknownError,
      );
      const event = errors.find((e) =>
        e.startsWith('CERTIFICATE REVOCATION OUTCOME UNKNOWN'),
      );
      expect(isSafeErrorEvent(event)).toBe(true);
      expect(event).toContain('krl=not_listed');
      expect(admission.inFlight).toBe(0);
    });
  });
});
