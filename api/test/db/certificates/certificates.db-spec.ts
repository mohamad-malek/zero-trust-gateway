/**
 * SSH certificate issuance and revocation against the REAL local test
 * database (zt_test, runtime role, verified TLS), through the full HTTP
 * application, with the REAL OpenSSH ssh-keygen and a REAL ssh-agent that
 * holds a temporary, passphrase-protected test CA (test/support/ssh-test-ca).
 * The directory is the in-memory fake of the authentication harness (login
 * only). No lab key, CA, VM or zt_dev is used.
 *
 * Revocation is checked with real OpenSSH KRL queries (ssh-keygen -Q).
 * These are NOT SSH login tests: no sshd runs in this suite.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { Logger } from '@nestjs/common';
import { join } from 'node:path';
import type { Response as SuperResponse } from 'supertest';
import { ACCESS_DECIDED_ACTION } from '../../../src/access/access.repository';
import { isSafeErrorEvent } from '../../../src/common/safe-log-events';
import { PrismaService } from '../../../src/database/prisma.service';
import {
  CERTIFICATE_ISSUED_ACTION,
  CERTIFICATE_REVOKED_ACTION,
  CertificatesRepository,
} from '../../../src/certificates/certificates.repository';
import { SshCertificateAuthority } from '../../../src/certificates/ssh-certificate-authority';
import { SshKeygenError } from '../../../src/certificates/ssh-keygen';
import { parseEd25519PublicKey } from '../../../src/certificates/ssh-public-key';
import type {
  Certificate,
  PrismaClient,
} from '../../../src/generated/prisma/client';
import { startTestCa, type TestCa } from '../../support/ssh-test-ca';
import {
  accessToken,
  auditAfter,
  blockAuditChain,
  chainValid,
  ensureRoles,
  FakeDirectory,
  lastAuditId,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  type AuthApp,
  type TestClock,
  type TestUser,
} from '../auth/auth-harness';

describe('SSH certificates and revocation (real database, real OpenSSH)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let t: AuthApp;
  let ca: TestCa;
  const servers = new Map<string, string>();

  beforeAll(async () => {
    ca = await startTestCa();
    Object.assign(process.env, ca.env);
    prisma = newPrisma();
    await ensureRoles(prisma);
    for (const server of await prisma.server.findMany()) {
      servers.set(server.hostname, server.id);
    }
    directory = new FakeDirectory();
    clock = newClock();
    t = await startAuthApp(directory, clock);
  });

  afterAll(async () => {
    await t.close();
    await prisma.$disconnect();
    await ca.close();
  });

  afterEach(() => jest.restoreAllMocks());

  // --------------------------------------------------------------------
  // helpers
  // --------------------------------------------------------------------

  function serverId(hostname: string): string {
    const id = servers.get(hostname);
    if (id === undefined) throw new Error(`no seed server ${hostname}`);
    return id;
  }

  async function userWithToken(
    roles: string[],
  ): Promise<{ user: TestUser; token: string }> {
    const user = await provision(prisma, directory, { roles });
    return { user, token: await accessToken(t, user, clock) };
  }

  function post(token: string, body: unknown): Promise<SuperResponse> {
    return t.http
      .post('/api/v1/access/requests')
      .set('Authorization', `Bearer ${token}`)
      .send(body as object);
  }

  function revoke(
    token: string,
    id: string,
    body: unknown = { reason: 'key_compromise' },
  ): Promise<SuperResponse> {
    return t.http
      .post(`/api/v1/certificates/${id}/revoke`)
      .set('Authorization', `Bearer ${token}`)
      .send(body as object);
  }

  async function counts(): Promise<{ requests: bigint; certificates: bigint }> {
    const rows = await prisma.$queryRaw<
      { requests: bigint; certificates: bigint }[]
    >`
      SELECT (SELECT count(*) FROM gateway.access_requests) AS requests,
             (SELECT count(*) FROM gateway.certificates) AS certificates`;
    return rows[0] ?? { requests: -1n, certificates: -1n };
  }

  async function certificatesOf(requestId: string): Promise<Certificate[]> {
    return prisma.certificate.findMany({ where: { requestId } });
  }

  function saveCertificate(line: string): string {
    const file = join(ca.dir, `c-${randomBytes(4).toString('hex')}-cert.pub`);
    writeFileSync(file, `${line}\n`);
    return file;
  }

  interface Issued {
    requestId: string;
    certificateId: string;
    file: string;
    serial: string;
  }

  async function issueVia(token: string, host = 'web01'): Promise<Issued> {
    const key = ca.newClientKey(`k-${randomBytes(4).toString('hex')}`);
    const res = await post(token, {
      serverId: serverId(host),
      reason: 'maintenance',
      publicKey: key.line,
    });
    expect(res.status).toBe(201);
    const body = res.body as {
      requestId: string;
      certificate: { id: string; certificate: string; serial: string };
    };
    return {
      requestId: body.requestId,
      certificateId: body.certificate.id,
      file: saveCertificate(body.certificate.certificate),
      serial: body.certificate.serial,
    };
  }

  /** An APPROVED request recorded WITHOUT a key (Gate C path). */
  async function approvedWithoutKey(
    token: string,
    host = 'web01',
  ): Promise<string> {
    const res = await post(token, {
      serverId: serverId(host),
      reason: 'maintenance',
    });
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ decision: 'APPROVED', certificate: null });
    return (res.body as { requestId: string }).requestId;
  }

  function repo(): CertificatesRepository {
    return t.app.get(CertificatesRepository);
  }

  // --------------------------------------------------------------------
  // issuance
  // --------------------------------------------------------------------

  describe('issuance', () => {
    it('approved request + key: 201 with a real certificate bound to that key; DB row and audit match', async () => {
      const { user, token } = await userWithToken(['junior']);
      const key = ca.newClientKey('alice-laptop');
      const before = await lastAuditId(prisma);
      const res = await post(token, {
        serverId: serverId('web01'),
        reason: 'deploy fix',
        publicKey: `${key.line}`,
      });
      expect(res.status).toBe(201);
      expect(res.headers['cache-control']).toContain('no-store');
      const body = res.body as {
        requestId: string;
        decision: string;
        maxSessionMinutes: number;
        certificate: {
          id: string;
          serial: string;
          keyId: string;
          principals: string[];
          caFingerprint: string;
          publicKeyFingerprint: string;
          validFrom: string;
          validUntil: string;
          certificate: string;
        };
      };
      expect(body.decision).toBe('APPROVED');
      const cert = body.certificate;
      expect(cert.keyId).toBe(body.requestId);
      expect(cert.principals).toEqual([user.uid]);
      expect(cert.publicKeyFingerprint).toBe(ca.fingerprint(key.publicFile));
      expect(cert.caFingerprint).toBe(ca.fingerprint(ca.caPublicKeyFile));

      // Real OpenSSH view of the certificate.
      const file = saveCertificate(cert.certificate);
      const text = ca.describe(file);
      expect(text).toContain('user certificate');
      expect(text).toContain(`Signing CA: ED25519 ${cert.caFingerprint}`);
      expect(text).toContain(`Key ID: "${body.requestId}"`);
      expect(text).toContain(`Serial: ${cert.serial}`);
      expect(text).toMatch(
        new RegExp(
          `Principals: \\n\\s+${user.uid}\\n\\s+Critical Options: \\n\\s+force-command /opt/gw/bin/gw-shell\\n\\s+Extensions: \\n\\s+permit-pty\\n`,
        ),
      );
      expect(ca.fingerprint(file)).toBe(cert.publicKeyFingerprint);
      // junior web01 = 15 min; whole window <= 15 min, backdated 30 s.
      const windowMs = Date.parse(cert.validUntil) - Date.parse(cert.validFrom);
      expect(windowMs).toBeLessThanOrEqual(15 * 60_000);
      expect(windowMs).toBeGreaterThan(14 * 60_000);
      expect(ca.krlRevokes(file)).toBe(false);

      const rows = await certificatesOf(body.requestId);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        id: cert.id,
        caFingerprint: cert.caFingerprint,
        serial: BigInt(cert.serial),
        keyId: body.requestId,
        publicKeyFingerprint: cert.publicKeyFingerprint,
        principals: [user.uid],
        revoked: false,
        revokedAt: null,
        revocationReason: null,
      });
      expect(rows[0]?.validFrom.toISOString()).toBe(cert.validFrom);
      expect(rows[0]?.validUntil.toISOString()).toBe(cert.validUntil);

      const audit = await auditAfter(prisma, before);
      expect(audit.map((a) => a.action)).toEqual([
        ACCESS_DECIDED_ACTION,
        CERTIFICATE_ISSUED_ACTION,
      ]);
      expect(audit[1]).toMatchObject({
        actorId: user.id,
        target: `certificate:${cert.id}`,
        details: {
          certificateId: cert.id,
          requestId: body.requestId,
          serial: cert.serial,
          publicKeyFingerprint: cert.publicKeyFingerprint,
          principals: [user.uid],
        },
      });
      expect(JSON.stringify(audit[1]?.details)).not.toContain(
        cert.certificate.split(' ')[1],
      );
      expect(await chainValid(prisma)).toBe(true);
    });

    it('denied request + key: 201 DENIED, certificate null, no certificate row', async () => {
      const { token } = await userWithToken(['junior']);
      const key = ca.newClientKey('denied');
      const res = await post(token, {
        serverId: serverId('db01'),
        reason: 'x',
        publicKey: key.line,
      });
      expect(res.status).toBe(201);
      expect(res.body).toMatchObject({
        decision: 'DENIED',
        decisionReason: 'no_ssh_grant',
        certificate: null,
      });
      expect(
        await certificatesOf((res.body as { requestId: string }).requestId),
      ).toEqual([]);
    });

    it('disabled target + key: DENIED, no certificate', async () => {
      const { token } = await userWithToken(['senior']);
      const server = await prisma.server.create({
        data: {
          hostname: `t-${randomBytes(4).toString('hex')}`,
          ip: `198.19.${randomBytes(1)[0] ?? 0}.${((randomBytes(1)[0] ?? 0) % 250) + 1}`,
          environment: 'LAB',
          sensitivity: 1,
          enabled: false,
        },
      });
      const key = ca.newClientKey('disabled');
      const res = await post(token, {
        serverId: server.id,
        reason: 'x',
        publicKey: key.line,
      });
      expect(res.body).toMatchObject({
        decision: 'DENIED',
        decisionReason: 'server_disabled',
        certificate: null,
      });
    });

    it('invalid public keys: 400, nothing recorded', async () => {
      const { token } = await userWithToken(['junior']);
      const good = ca.newClientKey('valid').line;
      const before = await counts();
      const caKey = ca.caPublicKeyLine.split(' ').slice(0, 2).join(' ');
      for (const publicKey of [
        good.replace('ssh-ed25519', 'ssh-rsa'),
        `${good}\nssh-ed25519 ${good.split(' ')[1] ?? ''}`,
        '-----BEGIN OPENSSH PRIVATE KEY-----',
        `ssh-ed25519-cert-v01@openssh.com ${good.split(' ')[1] ?? ''}`,
        `${good} ${'a'.repeat(400)}`,
        caKey,
      ]) {
        const res = await post(token, {
          serverId: serverId('web01'),
          reason: 'x',
          publicKey,
        });
        expect(res.status).toBe(400);
        expect(res.body).toEqual({
          statusCode: 400,
          message: 'Invalid request',
          error: 'Bad Request',
        });
      }
      expect(await counts()).toEqual(before);
    });

    it('signing failure: 503, approval recorded, NO certificate row, NO issuance audit', async () => {
      const { token } = await userWithToken(['junior']);
      jest
        .spyOn(t.app.get(SshCertificateAuthority), 'sign')
        .mockRejectedValueOnce(new SshKeygenError('sign'));
      const before = await lastAuditId(prisma);
      const key = ca.newClientKey('signfail');
      const res = await post(token, {
        serverId: serverId('web01'),
        reason: 'x',
        publicKey: key.line,
      });
      expect(res.status).toBe(503);
      expect(JSON.stringify(res.body)).not.toContain('BEGIN');
      const audit = await auditAfter(prisma, before);
      expect(audit.map((a) => a.action)).toEqual([ACCESS_DECIDED_ACTION]);
      const requestId = String(audit[0]?.details['requestId']);
      expect(await certificatesOf(requestId)).toEqual([]);
    });

    it('database failure after signing (audit lock timeout): rolled back, certificate never returned', async () => {
      const { user, token } = await userWithToken(['junior']);
      const requestId = await approvedWithoutKey(token);
      const sign = jest.spyOn(t.app.get(SshCertificateAuthority), 'sign');
      const held = await blockAuditChain(prisma);
      try {
        const subject = parseEd25519PublicKey(ca.newClientKey('dbfail').line);
        await expect(
          repo().issue({ requestId, userId: user.id, subject }),
        ).rejects.toThrow();
      } finally {
        await held.commit();
      }
      expect(sign).toHaveBeenCalledTimes(1);
      expect(await certificatesOf(requestId)).toEqual([]);
    });

    it('foreign request: another user cannot get a certificate for it', async () => {
      const owner = await userWithToken(['junior']);
      const other = await userWithToken(['senior']);
      const requestId = await approvedWithoutKey(owner.token);
      const subject = parseEd25519PublicKey(ca.newClientKey('foreign').line);
      await expect(
        repo().issue({ requestId, userId: other.user.id, subject }),
      ).rejects.toThrow('authorization data is inconsistent');
      expect(await certificatesOf(requestId)).toEqual([]);
    });

    describe('fresh recheck at issuance (state changed after the approval)', () => {
      async function setup(roles = ['junior']): Promise<{
        user: TestUser;
        token: string;
        requestId: string;
        issue: () => ReturnType<CertificatesRepository['issue']>;
      }> {
        const u = await userWithToken(roles);
        const requestId = await approvedWithoutKey(u.token);
        const subject = parseEd25519PublicKey(
          ca.newClientKey(`r-${randomBytes(3).toString('hex')}`).line,
        );
        return {
          ...u,
          requestId,
          issue: () => repo().issue({ requestId, userId: u.user.id, subject }),
        };
      }

      it('role removed: refused (no_longer_authorized)', async () => {
        const s = await setup();
        await prisma.userRole.deleteMany({ where: { userId: s.user.id } });
        expect(await s.issue()).toEqual({
          kind: 'refused',
          reason: 'no_longer_authorized',
        });
        expect(await certificatesOf(s.requestId)).toEqual([]);
      });

      it('target disabled: refused', async () => {
        const s = await setup(['junior']);
        const role = await prisma.role.create({
          data: { name: `t_${randomBytes(5).toString('hex')}` },
        });
        const server = await prisma.server.create({
          data: {
            hostname: `t-${randomBytes(4).toString('hex')}`,
            ip: `198.18.${randomBytes(1)[0] ?? 0}.${((randomBytes(1)[0] ?? 0) % 250) + 1}`,
            environment: 'LAB',
            sensitivity: 1,
            enabled: true,
          },
        });
        await prisma.rolePermission.create({
          data: {
            roleId: role.id,
            serverId: server.id,
            canSsh: true,
            maxSessionMinutes: 20,
          },
        });
        await prisma.userRole.create({
          data: { userId: s.user.id, roleId: role.id },
        });
        const requestId = (
          await post(s.token, { serverId: server.id, reason: 'x' })
        ).body as { requestId: string; decision: string };
        expect(requestId.decision).toBe('APPROVED');
        await prisma.server.update({
          where: { id: server.id },
          data: { enabled: false },
        });
        const subject = parseEd25519PublicKey(ca.newClientKey('dis2').line);
        expect(
          await repo().issue({
            requestId: requestId.requestId,
            userId: s.user.id,
            subject,
          }),
        ).toEqual({ kind: 'refused', reason: 'no_longer_authorized' });
      });

      it('account locked or MFA disabled: account_ineligible', async () => {
        const a = await setup();
        await prisma.user.update({
          where: { id: a.user.id },
          data: { status: 'LOCKED' },
        });
        expect(await a.issue()).toEqual({ kind: 'account_ineligible' });
        const b = await setup();
        await prisma.user.update({
          where: { id: b.user.id },
          data: { lockedUntil: new Date(Date.now() + 600_000) },
        });
        expect(await b.issue()).toEqual({ kind: 'account_ineligible' });
        const c = await setup();
        await prisma.$executeRaw`UPDATE gateway.users SET mfa_enabled = false, mfa_secret_enc = NULL WHERE id = ${c.user.id}::uuid`;
        expect(await c.issue()).toEqual({ kind: 'account_ineligible' });
      });

      it('reduced session limit: validity shortened to the CURRENT limit', async () => {
        const s = await setup(['junior']);
        const extra = await prisma.role.create({
          data: { name: `t_${randomBytes(5).toString('hex')}` },
        });
        await prisma.rolePermission.create({
          data: {
            roleId: extra.id,
            serverId: serverId('web01'),
            canSsh: true,
            maxSessionMinutes: 3,
          },
        });
        await prisma.userRole.create({
          data: { userId: s.user.id, roleId: extra.id },
        });
        const result = await s.issue();
        expect(result.kind).toBe('issued');
        if (result.kind !== 'issued') return;
        const ms =
          result.certificate.validUntil.getTime() -
          result.certificate.validFrom.getTime();
        expect(ms).toBeLessThanOrEqual(3.5 * 60_000);
      });

      it('stale approval (older than 60 s): refused', async () => {
        const s = await setup();
        await prisma.$executeRaw`UPDATE gateway.access_requests
          SET requested_at = requested_at - interval '2 minutes', decided_at = decided_at - interval '2 minutes'
          WHERE id = ${s.requestId}::uuid`;
        expect(await s.issue()).toEqual({
          kind: 'refused',
          reason: 'stale_approval',
        });
      });

      it('principal not allowed: duplicate username or reserved name', async () => {
        const s = await setup();
        await prisma.user.create({
          data: {
            ldapId: `dup-${randomBytes(6).toString('hex')}`,
            username: s.user.uid,
          },
        });
        expect(await s.issue()).toEqual({
          kind: 'refused',
          reason: 'principal_not_allowed',
        });
        const r = await setup();
        await prisma.user.update({
          where: { id: r.user.id },
          data: { username: 'sna12-test' },
        });
        expect(await r.issue()).toEqual({
          kind: 'refused',
          reason: 'principal_not_allowed',
        });
      });

      it('single use: concurrent and repeated issuance give exactly one certificate', async () => {
        const s = await setup();
        const results = await Promise.all([s.issue(), s.issue()]);
        expect(results.map((r) => r.kind).sort()).toEqual([
          'issued',
          'refused',
        ]);
        expect(results.find((r) => r.kind === 'refused')).toEqual({
          kind: 'refused',
          reason: 'already_issued',
        });
        expect(await s.issue()).toEqual({
          kind: 'refused',
          reason: 'already_issued',
        });
        expect(await certificatesOf(s.requestId)).toHaveLength(1);
      });
    });
  });

  // --------------------------------------------------------------------
  // revocation
  // --------------------------------------------------------------------

  describe('revocation (real KRL)', () => {
    it('owner revokes: 200, DB row, audit, and ssh-keygen -Q reports REVOKED; others stay ok', async () => {
      const { user, token } = await userWithToken(['junior']);
      const a = await issueVia(token);
      const b = await issueVia(token);
      const before = await lastAuditId(prisma);
      const res = await revoke(token, a.certificateId, {
        reason: 'user_request',
      });
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({
        certificateId: a.certificateId,
        serial: a.serial,
        revoked: true,
        revocationReason: 'user_request',
      });
      expect(ca.krlRevokes(a.file)).toBe(true);
      expect(ca.krlRevokes(b.file)).toBe(false);
      const row = await prisma.certificate.findUniqueOrThrow({
        where: { id: a.certificateId },
      });
      expect(row).toMatchObject({
        revoked: true,
        revocationReason: 'user_request',
      });
      expect(row.revokedAt?.toISOString()).toBe(
        (res.body as { revokedAt: string }).revokedAt,
      );
      const audit = await auditAfter(prisma, before);
      expect(audit).toHaveLength(1);
      expect(audit[0]).toMatchObject({
        action: CERTIFICATE_REVOKED_ACTION,
        actorId: user.id,
        target: `certificate:${a.certificateId}`,
        details: {
          serial: a.serial,
          reason: 'user_request',
          byRevokerRole: false,
        },
      });
      expect(audit[0]?.details).not.toHaveProperty('krlPublished');
      // Second revocation of the same certificate: 409, nothing changes.
      const again = await revoke(token, a.certificateId);
      expect(again.status).toBe(409);
      expect(await auditAfter(prisma, before)).toHaveLength(1);
      expect(ca.krlRevokes(a.file)).toBe(true);
    });

    it('unauthorized user: same 404 as a missing certificate; nothing revoked', async () => {
      const owner = await userWithToken(['junior']);
      const intruder = await userWithToken(['operator']);
      const c = await issueVia(owner.token);
      const res = await revoke(intruder.token, c.certificateId);
      expect(res.status).toBe(404);
      const missing = await revoke(
        intruder.token,
        '0f8fad5b-d9cb-469f-a165-70867728950e',
      );
      expect(res.body).toEqual(missing.body);
      expect(
        (
          await prisma.certificate.findUniqueOrThrow({
            where: { id: c.certificateId },
          })
        ).revoked,
      ).toBe(false);
      expect(ca.krlRevokes(c.file)).toBe(false);
    });

    it("senior revokes another user's certificate; losing the role takes the right away (fresh check)", async () => {
      const owner = await userWithToken(['junior']);
      const senior = await userWithToken(['senior']);
      const c1 = await issueVia(owner.token);
      const c2 = await issueVia(owner.token);
      const ok = await revoke(senior.token, c1.certificateId, {
        reason: 'access_withdrawn',
      });
      expect(ok.status).toBe(200);
      expect(ca.krlRevokes(c1.file)).toBe(true);
      await prisma.userRole.deleteMany({ where: { userId: senior.user.id } });
      const denied = await revoke(senior.token, c2.certificateId);
      expect(denied.status).toBe(404);
      expect(ca.krlRevokes(c2.file)).toBe(false);
    });

    it('earlier KRL entries (from the database and from outside it) are preserved', async () => {
      const { token } = await userWithToken(['junior']);
      const c1 = await issueVia(token);
      const c2 = await issueVia(token);
      const c3 = await issueVia(token);
      expect((await revoke(token, c1.certificateId)).status).toBe(200);
      // An operator-added KRL entry that is not in the database (c3's serial).
      const spec = join(ca.dir, 'manual.spec');
      writeFileSync(spec, `serial: ${c3.serial}\n`);
      const { execFileSync } = await import('node:child_process');
      execFileSync(
        '/usr/bin/ssh-keygen',
        ['-q', '-k', '-u', '-f', ca.krlFile, '-s', ca.caPublicKeyFile, spec],
        { stdio: 'ignore' },
      );
      expect((await revoke(token, c2.certificateId)).status).toBe(200);
      expect([
        ca.krlRevokes(c1.file),
        ca.krlRevokes(c2.file),
        ca.krlRevokes(c3.file),
      ]).toEqual([true, true, true]);
    });

    async function isRevoked(certificateId: string): Promise<boolean> {
      return (
        await prisma.certificate.findUniqueOrThrow({
          where: { id: certificateId },
        })
      ).revoked;
    }

    function captureErrors(): string[] {
      const errors: string[] = [];
      jest.spyOn(Logger.prototype, 'error').mockImplementation((m: unknown) => {
        errors.push(String(m));
      });
      return errors;
    }

    it('audit failure (audit-chain lock timeout): everything rolls back BEFORE the KRL is touched', async () => {
      const { token } = await userWithToken(['junior']);
      const c = await issueVia(token);
      const krlBefore = readFileSync(ca.krlFile);
      const before = await lastAuditId(prisma);
      const held = await blockAuditChain(prisma);
      let status: number;
      try {
        status = (await revoke(token, c.certificateId)).status;
      } finally {
        await held.commit();
      }
      expect(status).toBe(503);
      expect(await isRevoked(c.certificateId)).toBe(false);
      expect(await auditAfter(prisma, before)).toEqual([]);
      expect(readFileSync(ca.krlFile).equals(krlBefore)).toBe(true);
      expect(ca.krlRevokes(c.file)).toBe(false);
      // Nothing half-done: a new request revokes normally.
      expect((await revoke(token, c.certificateId)).status).toBe(200);
      expect(ca.krlRevokes(c.file)).toBe(true);
    });

    it('corrupt KRL: 503, the revocation stays COMMITTED (never undone), KRL not replaced, operator event; a repeated revocation repairs the KRL', async () => {
      const { token } = await userWithToken(['junior']);
      const c = await issueVia(token);
      const original = readFileSync(ca.krlFile);
      const before = await lastAuditId(prisma);
      const errors = captureErrors();
      writeFileSync(ca.krlFile, 'corrupt');
      try {
        const res = await revoke(token, c.certificateId);
        expect(res.status).toBe(503);
        expect(readFileSync(ca.krlFile, 'utf8')).toBe('corrupt');
        // A repeated revocation while the KRL is still corrupt: 503 again.
        expect((await revoke(token, c.certificateId)).status).toBe(503);
      } finally {
        writeFileSync(ca.krlFile, original);
      }
      // The durable intent: row and audit event are committed.
      expect(await isRevoked(c.certificateId)).toBe(true);
      const audit = await auditAfter(prisma, before);
      expect(audit.map((e) => e.action)).toEqual([CERTIFICATE_REVOKED_ACTION]);
      const events = errors.filter((e) =>
        e.startsWith('CERTIFICATE REVOCATION KRL NOT PUBLISHED'),
      );
      expect(events).toHaveLength(2);
      for (const event of events) {
        expect(isSafeErrorEvent(event)).toBe(true);
        expect(event).toContain(`certificate=${c.certificateId}`);
      }
      // KRL restored (still without this serial): the repeated revocation
      // verifies, repairs and answers 409.
      expect(ca.krlRevokes(c.file)).toBe(false);
      expect((await revoke(token, c.certificateId)).status).toBe(409);
      expect(ca.krlRevokes(c.file)).toBe(true);
      expect(await auditAfter(prisma, before)).toHaveLength(1);
    });

    it('missing KRL: 503 and NO new (empty) KRL is created; repaired once the KRL is restored', async () => {
      const { token } = await userWithToken(['junior']);
      const c = await issueVia(token);
      const original = readFileSync(ca.krlFile);
      rmSync(ca.krlFile);
      try {
        expect((await revoke(token, c.certificateId)).status).toBe(503);
        expect(existsSync(ca.krlFile)).toBe(false);
      } finally {
        writeFileSync(ca.krlFile, original);
      }
      expect(await isRevoked(c.certificateId)).toBe(true);
      expect((await revoke(token, c.certificateId)).status).toBe(409);
      expect(ca.krlRevokes(c.file)).toBe(true);
    });

    it('stale KRL (an older copy restored): a repeated revocation, or any later revocation, puts every revoked serial back', async () => {
      const { token } = await userWithToken(['junior']);
      const c1 = await issueVia(token);
      const c2 = await issueVia(token);
      const c3 = await issueVia(token);
      const old = readFileSync(ca.krlFile);
      expect((await revoke(token, c1.certificateId)).status).toBe(200);
      expect((await revoke(token, c2.certificateId)).status).toBe(200);
      writeFileSync(ca.krlFile, old);
      expect([ca.krlRevokes(c1.file), ca.krlRevokes(c2.file)]).toEqual([
        false,
        false,
      ]);
      // Repeated revocation of c1: 409 after verifying and repairing.
      expect((await revoke(token, c1.certificateId)).status).toBe(409);
      expect([ca.krlRevokes(c1.file), ca.krlRevokes(c2.file)]).toEqual([
        true,
        true,
      ]);
      // Stale again; a NEW revocation also republishes all revoked serials.
      writeFileSync(ca.krlFile, old);
      expect((await revoke(token, c3.certificateId)).status).toBe(200);
      expect([
        ca.krlRevokes(c1.file),
        ca.krlRevokes(c2.file),
        ca.krlRevokes(c3.file),
      ]).toEqual([true, true, true]);
    });

    describe('unknown COMMIT (acknowledgement lost)', () => {
      type Work = (tx: unknown) => Promise<unknown>;

      /** The next transaction runs for real, then its result is "lost". */
      function loseNextCommit(mode: 'committed' | 'rolled_back'): void {
        const service = t.app.get(PrismaService);
        const original = service.$transaction.bind(service) as unknown as (
          work: Work,
          options?: unknown,
        ) => Promise<unknown>;
        const rollback = new Error('test rollback');
        jest.spyOn(service, '$transaction').mockImplementationOnce(((
          work: Work,
          options?: unknown,
        ) =>
          original(async (tx) => {
            const result = await work(tx);
            if (mode === 'rolled_back') throw rollback;
            return result;
          }, options).then(
            () => Promise.reject(new Error('connection lost')),
            () => Promise.reject(new Error('connection lost')),
          )) as never);
      }

      it('commit happened: 503, KRL lists the serial (fail safe), event krl=listed; a retry answers 409', async () => {
        const { token } = await userWithToken(['junior']);
        const c = await issueVia(token);
        const errors = captureErrors();
        loseNextCommit('committed');
        expect((await revoke(token, c.certificateId)).status).toBe(503);
        expect(ca.krlRevokes(c.file)).toBe(true);
        expect(await isRevoked(c.certificateId)).toBe(true);
        const event = errors.find((e) =>
          e.startsWith('CERTIFICATE REVOCATION OUTCOME UNKNOWN'),
        );
        expect(isSafeErrorEvent(event)).toBe(true);
        expect(event).toContain(`certificate=${c.certificateId} actor=`);
        expect(event).toContain('krl=listed');
        expect((await revoke(token, c.certificateId)).status).toBe(409);
        expect(ca.krlRevokes(c.file)).toBe(true);
      });

      it('commit did NOT happen: the KRL entry is still published and is never undone; a retry records the revocation', async () => {
        const { token } = await userWithToken(['junior']);
        const c = await issueVia(token);
        const before = await lastAuditId(prisma);
        loseNextCommit('rolled_back');
        expect((await revoke(token, c.certificateId)).status).toBe(503);
        expect(await isRevoked(c.certificateId)).toBe(false);
        expect(await auditAfter(prisma, before)).toEqual([]);
        // Effective revocation already: sshd would refuse the certificate.
        expect(ca.krlRevokes(c.file)).toBe(true);
        // The retry records it; the KRL entry stays.
        expect((await revoke(token, c.certificateId)).status).toBe(200);
        expect(await isRevoked(c.certificateId)).toBe(true);
        expect(ca.krlRevokes(c.file)).toBe(true);
        expect((await auditAfter(prisma, before)).map((e) => e.action)).toEqual(
          [CERTIFICATE_REVOKED_ACTION],
        );
      });
    });

    it('input and authentication: 400 for bad reason/id/content type, 401 without a token', async () => {
      const { token } = await userWithToken(['junior']);
      const c = await issueVia(token);
      expect(
        (await revoke(token, c.certificateId, { reason: 'because I said so' }))
          .status,
      ).toBe(400);
      expect(
        (
          await revoke(token, c.certificateId, {
            reason: 'user_request',
            serial: '1',
          })
        ).status,
      ).toBe(400);
      expect((await revoke(token, 'not-a-uuid')).status).toBe(400);
      const form = await t.http
        .post(`/api/v1/certificates/${c.certificateId}/revoke`)
        .set('Authorization', `Bearer ${token}`)
        .type('form')
        .send('reason=user_request');
      expect(form.status).toBe(400);
      const anon = await t.http
        .post(`/api/v1/certificates/${c.certificateId}/revoke`)
        .send({ reason: 'user_request' });
      expect(anon.status).toBe(401);
      expect(
        (
          await prisma.certificate.findUniqueOrThrow({
            where: { id: c.certificateId },
          })
        ).revoked,
      ).toBe(false);
    });
  });

  it('the audit hash chain is still valid after all of the above', async () => {
    expect(await chainValid(prisma)).toBe(true);
  });
});
