/**
 * Gateway shell grant check, session claim and session end against the REAL
 * local test database (zt_test, runtime role, verified TLS), through the
 * full HTTP application, with the REAL OpenSSH ssh-keygen and a REAL
 * ssh-agent holding a temporary, passphrase-protected test CA. The user
 * certificates come from the real issuance flow (POST /access/requests).
 *
 * The gateway shell's SESSION stage is also run end to end against this API
 * (real HTTP on loopback), with a FAKE ssh script in place of the second
 * connection. No sshd runs: these are NOT SSH login tests, and revocation is
 * checked through the API's own refusal, not through sshd.
 */
import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import type { Response as SuperResponse } from 'supertest';
import { PrismaService } from '../../../src/database/prisma.service';
import { isSafeErrorEvent } from '../../../src/common/safe-log-events';
import { Logger } from '@nestjs/common';
import {
  certificateValidity,
  newSerial,
} from '../../../src/certificates/certificate-profile';
import { SshCertificateAuthority } from '../../../src/certificates/ssh-certificate-authority';
import {
  SshKeygenError,
  signCertificate,
} from '../../../src/certificates/ssh-keygen';
import {
  loadCertificateConfig,
  type CertificateConfig,
} from '../../../src/certificates/certificate-config';
import { parseEd25519PublicKey } from '../../../src/certificates/ssh-public-key';
import {
  SESSION_DENIED_ACTION,
  SESSION_ENDED_ACTION,
  SESSION_STARTED_ACTION,
} from '../../../src/sessions/sessions.repository';
import {
  runGatewaySession,
  type RunnerDeps,
} from '../../../src/gw-shell/session-runner';
import { DEFAULT_SHELL_CONFIG } from '../../../src/gw-shell/shell-config';
import { PassThrough, Writable } from 'node:stream';
import { EventEmitter } from 'node:events';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  SSH_KEYGEN,
  startTestCa,
  type TestCa,
} from '../../support/ssh-test-ca';
import { migratorConfig, newPool } from '../db-test-env';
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

const SERVICE_TOKEN = `svc-${randomBytes(24).toString('hex')}`;
const SOURCE_ADDRESS = '10.10.10.20';

describe('gateway sessions (real database, real OpenSSH, fake second hop)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let t: AuthApp;
  let ca: TestCa;
  let other: TestCa;
  let config: CertificateConfig;
  let port = 0;
  let recordings: string;
  const servers = new Map<string, { id: string; ip: string }>();

  beforeAll(async () => {
    ca = await startTestCa();
    other = await startTestCa();
    recordings = mkdtempSync(join(tmpdir(), 'zt-db-recordings-'));
    Object.assign(process.env, ca.env, {
      GW_INTERNAL_TOKEN_SHA256: createHash('sha256')
        .update(SERVICE_TOKEN)
        .digest('hex'),
      GW_SESSION_SOURCE_ADDRESS: SOURCE_ADDRESS,
      GW_RECORDING_DIR: recordings,
    });
    const loaded = loadCertificateConfig(ca.env);
    if (loaded === null) throw new Error('config expected');
    config = loaded;
    prisma = newPrisma();
    await ensureRoles(prisma);
    for (const server of await prisma.$queryRaw<
      { hostname: string; id: string; ip: string }[]
    >`
      SELECT hostname, id::text AS id, host(ip) AS ip FROM gateway.servers`) {
      servers.set(server.hostname, { id: server.id, ip: server.ip });
    }
    directory = new FakeDirectory();
    clock = newClock();
    t = await startAuthApp(directory, clock);
    port = (t.app.getHttpServer().address() as AddressInfo).port;
  });

  afterAll(async () => {
    await t.close();
    await prisma.$disconnect();
    await ca.close();
    await other.close();
    rmSync(recordings, { recursive: true, force: true });
    delete process.env['GW_RECORDING_DIR'];
  });

  afterEach(() => jest.restoreAllMocks());

  // --------------------------------------------------------------------
  // helpers
  // --------------------------------------------------------------------

  const server = (host: string): { id: string; ip: string } => {
    const s = servers.get(host);
    if (s === undefined) throw new Error(`no seed server ${host}`);
    return s;
  };

  interface Issued {
    user: TestUser;
    token: string;
    requestId: string;
    certificateId: string;
    line: string;
    serial: string;
    file: string;
    /** The user's own public key line (the first-hop subject). */
    keyLine: string;
  }

  /** The real flow: login, access request with a public key, certificate. */
  async function issue(
    opts: { roles?: string[]; host?: string; user?: TestUser } = {},
  ): Promise<Issued> {
    const user =
      opts.user ??
      (await provision(prisma, directory, { roles: opts.roles ?? ['junior'] }));
    const token = await accessToken(t, user, clock);
    const key = ca.newClientKey(`k-${randomBytes(4).toString('hex')}`);
    const res = await t.http
      .post('/api/v1/access/requests')
      .set('Authorization', `Bearer ${token}`)
      .send({
        serverId: server(opts.host ?? 'web01').id,
        reason: 'maintenance',
        publicKey: key.line,
      });
    expect(res.status).toBe(201);
    const body = res.body as {
      requestId: string;
      certificate: { id: string; certificate: string; serial: string };
    };
    const file = join(ca.dir, `c-${randomBytes(4).toString('hex')}-cert.pub`);
    writeFileSync(file, `${body.certificate.certificate}\n`);
    return {
      user,
      token,
      requestId: body.requestId,
      certificateId: body.certificate.id,
      line: body.certificate.certificate,
      serial: body.certificate.serial,
      file,
      keyLine: key.line,
    };
  }

  function ephemeral(): string {
    return ca.newClientKey(`e-${randomBytes(4).toString('hex')}`).line;
  }

  function check(
    body: Record<string, unknown>,
    auth: string | null = `Bearer ${SERVICE_TOKEN}`,
  ): Promise<SuperResponse> {
    const req = t.http.post('/api/v1/internal/grants/check');
    if (auth !== null) req.set('Authorization', auth);
    return req.send(body);
  }

  const claimBody = (
    c: Issued,
    over: Record<string, unknown> = {},
  ): Record<string, unknown> => ({
    certificate: c.line,
    username: c.user.uid,
    target: 'web01',
    publicKey: ephemeral(),
    ...over,
  });

  async function sessionsOf(certificateId: string): Promise<
    {
      id: string;
      status: string;
      end_reason: string | null;
      bytes_in: bigint;
      bytes_out: bigint;
    }[]
  > {
    return prisma.$queryRaw`
      SELECT id::text AS id, status::text AS status, end_reason, bytes_in, bytes_out
        FROM gateway.sessions WHERE certificate_id = ${certificateId}::uuid`;
  }

  async function sessionCount(): Promise<bigint> {
    const rows = await prisma.$queryRaw<
      { n: bigint }[]
    >`SELECT count(*) AS n FROM gateway.sessions`;
    return rows[0]?.n ?? -1n;
  }

  function deniedReason(res: SuperResponse): string {
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ allowed: false });
    return (res.body as { reason: string }).reason;
  }

  // --------------------------------------------------------------------
  describe('internal endpoint authentication', () => {
    it('refuses a missing, wrong or malformed service credential (401), without touching the database', async () => {
      const c = await issue();
      const before = await sessionCount();
      for (const auth of [
        null,
        'Bearer nope',
        `Bearer ${SERVICE_TOKEN}x`,
        `Basic ${SERVICE_TOKEN}`,
        SERVICE_TOKEN,
        'Bearer ',
      ]) {
        const res = await check(claimBody(c), auth);
        expect(res.status).toBe(401);
        expect(res.headers['www-authenticate']).toBe('Bearer');
        expect(JSON.stringify(res.body)).not.toContain(SERVICE_TOKEN);
      }
      expect(await sessionCount()).toBe(before);
      expect(await sessionsOf(c.certificateId)).toEqual([]);
    });

    it('a user access token is not a service credential', async () => {
      const c = await issue();
      const res = await check(claimBody(c), `Bearer ${c.token}`);
      expect(res.status).toBe(401);
      expect(await sessionsOf(c.certificateId)).toEqual([]);
    });

    it('the end endpoint needs the same credential', async () => {
      const res = await t.http
        .post(
          '/api/v1/internal/sessions/5b6c7d8e-9f01-4a2b-8c3d-4e5f60718293/end',
        )
        .send({ reason: 'deadline', bytesIn: 0, bytesOut: 0 });
      expect(res.status).toBe(401);
    });

    it('is disabled (503) when the session settings are not configured, never open', async () => {
      const saved = {
        a: process.env['GW_INTERNAL_TOKEN_SHA256'],
        b: process.env['GW_SESSION_SOURCE_ADDRESS'],
      };
      delete process.env['GW_INTERNAL_TOKEN_SHA256'];
      delete process.env['GW_SESSION_SOURCE_ADDRESS'];
      const disabled = await startAuthApp(directory, clock);
      try {
        const c = await issue();
        for (const auth of [`Bearer ${SERVICE_TOKEN}`, null]) {
          const req = disabled.http.post('/api/v1/internal/grants/check');
          if (auth !== null) req.set('Authorization', auth);
          const res = await req.send(claimBody(c));
          expect(res.status).toBe(503);
        }
        expect(await sessionsOf(c.certificateId)).toEqual([]);
      } finally {
        await disabled.close();
        process.env['GW_INTERNAL_TOKEN_SHA256'] = saved.a ?? '';
        process.env['GW_SESSION_SOURCE_ADDRESS'] = saved.b ?? '';
      }
    });

    it('rejects malformed bodies with a generic 400 that echoes nothing', async () => {
      const c = await issue();
      const before = await sessionCount();
      for (const body of [
        {},
        { ...claimBody(c), extra: 1 },
        claimBody(c, { target: 'web01; id' }),
        claimBody(c, { target: '-oProxyCommand=id' }),
        claimBody(c, { username: 'root' }),
        claimBody(c, { username: 'sna12-test' }),
        claimBody(c, { publicKey: 'ssh-rsa AAAA' }),
        claimBody(c, { publicKey: c.line }),
        claimBody(c, { certificate: 'x'.repeat(5000) }),
      ]) {
        const res = await check(body);
        expect(res.status).toBe(400);
        expect(JSON.stringify(res.body)).not.toMatch(
          /web01; id|ProxyCommand|sna12-test/,
        );
      }
      expect(await sessionCount()).toBe(before);
    });
  });

  // --------------------------------------------------------------------
  describe('valid connection flow', () => {
    it('claims one session and signs a distinct second-hop certificate', async () => {
      const c = await issue();
      const before = await lastAuditId(prisma);
      const e = ephemeral();
      const res = await check(claimBody(c, { publicKey: e }));
      expect(res.status).toBe(200);
      expect(res.headers['cache-control']).toContain('no-store');
      const grant = res.body as {
        allowed: true;
        sessionId: string;
        target: { hostname: string; ip: string; port: number };
        loginUser: string;
        expiresAt: string;
        remainingSeconds: number;
        sourceAddress: string;
        certificate: string;
      };
      expect(grant.allowed).toBe(true);
      // The target address comes from the trusted inventory.
      expect(grant.target).toEqual({
        hostname: 'web01',
        ip: server('web01').ip,
        port: 22,
      });
      expect(grant.loginUser).toBe(c.user.uid);
      expect(grant.sourceAddress).toBe(SOURCE_ADDRESS);
      // junior web01 = 15 minutes.
      expect(grant.remainingSeconds).toBeGreaterThan(14 * 60 - 10);
      expect(grant.remainingSeconds).toBeLessThanOrEqual(15 * 60);

      // Session row: LIVE, bound to this request and certificate.
      const rows = await prisma.session.findMany({
        where: { certificateId: c.certificateId },
      });
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        id: grant.sessionId,
        requestId: c.requestId,
        status: 'LIVE',
        endedAt: null,
        recordingPath: null,
      });
      expect(rows[0]?.expiresAt.toISOString()).toBe(grant.expiresAt);
      expect(
        (rows[0]?.expiresAt.getTime() ?? 0) -
          (rows[0]?.startedAt.getTime() ?? 0),
      ).toBe(15 * 60_000);

      // Real OpenSSH view of the SECOND-hop certificate.
      const hop = join(ca.dir, 'hop2-cert.pub');
      writeFileSync(hop, `${grant.certificate}\n`);
      const text = ca.describe(hop);
      expect(text).toContain(
        `Signing CA: ED25519 ${ca.fingerprint(ca.caPublicKeyFile)}`,
      );
      expect(text).toContain(`Key ID: "${grant.sessionId}"`);
      expect(text).toMatch(
        new RegExp(
          `Principals: \\n\\s+hop2:${c.user.uid}\\n\\s+Critical Options: \\n\\s+source-address ${SOURCE_ADDRESS.replaceAll('.', '\\.')}\\n\\s+Extensions: \\n\\s+permit-pty\\n`,
        ),
      );
      expect(text).not.toContain('force-command');
      // It certifies the THROW-AWAY key, not the user's key.
      const ephFile = join(ca.dir, 'eph.pub');
      writeFileSync(ephFile, `${e}\n`);
      expect(ca.fingerprint(hop)).toBe(ca.fingerprint(ephFile));
      expect(ca.fingerprint(hop)).not.toBe(ca.fingerprint(c.file));
      expect(text).not.toContain(`Serial: ${c.serial}\n`);
      // Short life: at most 150 s in total (30 s backdating + 2 minutes).
      const valid = /Valid: from (\S+) to (\S+)/.exec(text);
      expect(valid).not.toBeNull();
      const span = Date.parse(`${valid?.[2]}Z`) - Date.parse(`${valid?.[1]}Z`);
      expect(span).toBeLessThanOrEqual(150_000);
      // The first-hop certificate is unchanged and still not revoked.
      expect(ca.krlRevokes(c.file)).toBe(false);

      // Audit: the claim, public data only, hash chain intact.
      const audit = await auditAfter(prisma, before);
      expect(audit.map((a) => a.action)).toEqual([SESSION_STARTED_ACTION]);
      expect(audit[0]).toMatchObject({
        actorId: c.user.id,
        target: `session:${grant.sessionId}`,
        details: {
          sessionId: grant.sessionId,
          requestId: c.requestId,
          certificateId: c.certificateId,
          hostname: 'web01',
          hop2Principal: `hop2:${c.user.uid}`,
          sourceAddress: SOURCE_ADDRESS,
        },
      });
      expect(JSON.stringify(audit[0]?.details)).not.toContain(
        grant.certificate.split(' ')[1],
      );
      expect(await chainValid(prisma)).toBe(true);
    });

    it('a senior may open a longer session on a more sensitive target (limit from the grant)', async () => {
      const c = await issue({ roles: ['senior'], host: 'db01' });
      const res = await check(claimBody(c, { target: 'db01' }));
      expect(res.body).toMatchObject({
        allowed: true,
        target: { hostname: 'db01', ip: server('db01').ip },
      });
    });
  });

  // --------------------------------------------------------------------
  describe('duplicate claims', () => {
    it('a second claim of the same certificate is refused', async () => {
      const c = await issue();
      expect((await check(claimBody(c))).body).toMatchObject({ allowed: true });
      expect(deniedReason(await check(claimBody(c)))).toBe('already_claimed');
      expect(await sessionsOf(c.certificateId)).toHaveLength(1);
    });

    it('a claim stays used after the session has ended', async () => {
      const c = await issue();
      const first = (await check(claimBody(c))).body as { sessionId: string };
      await t.http
        .post(`/api/v1/internal/sessions/${first.sessionId}/end`)
        .set('Authorization', `Bearer ${SERVICE_TOKEN}`)
        .send({ reason: 'target_exit', bytesIn: 1, bytesOut: 2 })
        .expect(200);
      expect(deniedReason(await check(claimBody(c)))).toBe('already_claimed');
      expect(await sessionsOf(c.certificateId)).toHaveLength(1);
    });

    it('six concurrent claims: exactly one wins, one session row', async () => {
      const c = await issue();
      const results = await Promise.all(
        Array.from({ length: 6 }, () => check(claimBody(c))),
      );
      const allowed = results.filter(
        (r) => (r.body as { allowed?: boolean }).allowed === true,
      );
      const refused = results.filter(
        (r) =>
          r.status === 200 &&
          (r.body as { allowed?: boolean }).allowed === false,
      );
      const overloaded = results.filter((r) => r.status === 503);
      expect(allowed).toHaveLength(1);
      expect(allowed.length + refused.length + overloaded.length).toBe(6);
      for (const r of refused) {
        expect((r.body as { reason: string }).reason).toBe('already_claimed');
      }
      expect(await sessionsOf(c.certificateId)).toHaveLength(1);
    });

    it('a claim racing a revocation ends in exactly one consistent state', async () => {
      const c = await issue();
      const [claim, revoked] = await Promise.all([
        check(claimBody(c)),
        t.http
          .post(`/api/v1/certificates/${c.certificateId}/revoke`)
          .set('Authorization', `Bearer ${c.token}`)
          .send({ reason: 'key_compromise' }),
      ]);
      expect(revoked.status).toBe(200);
      // Either the claim won (then it was before the revocation) or it saw it.
      const body = claim.body as { allowed: boolean; reason?: string };
      if (!body.allowed) expect(body.reason).toBe('revoked');
      // Whatever happened, the certificate can never be claimed again.
      expect(deniedReason(await check(claimBody(c)))).toMatch(
        /^(revoked|already_claimed)$/,
      );
    });
  });

  // --------------------------------------------------------------------
  describe('wrong user, certificate or target', () => {
    it("another user's certificate cannot be used under a different Unix account", async () => {
      const a = await issue();
      const b = await issue();
      const before = await lastAuditId(prisma);
      expect(
        deniedReason(await check(claimBody(a, { username: b.user.uid }))),
      ).toBe('wrong_user');
      expect(await sessionsOf(a.certificateId)).toEqual([]);
      // Audited against the certificate's owner, with who presented it.
      const audit = await auditAfter(prisma, before);
      expect(audit.map((x) => x.action)).toEqual([SESSION_DENIED_ACTION]);
      expect(audit[0]).toMatchObject({
        actorId: a.user.id,
        details: { reason: 'wrong_user', presentedUsername: b.user.uid },
      });
      // The rightful owner can still claim.
      expect((await check(claimBody(a))).body).toMatchObject({ allowed: true });
    });

    it('target substitution is refused and does not use up the claim', async () => {
      const c = await issue({ roles: ['senior'], host: 'web01' });
      expect(deniedReason(await check(claimBody(c, { target: 'db01' })))).toBe(
        'wrong_target',
      );
      expect(
        deniedReason(await check(claimBody(c, { target: 'files01' }))),
      ).toBe('wrong_target');
      expect(
        deniedReason(await check(claimBody(c, { target: 'nonexistent' }))),
      ).toBe('wrong_target');
      expect(await sessionsOf(c.certificateId)).toEqual([]);
      expect((await check(claimBody(c))).body).toMatchObject({
        allowed: true,
        target: { hostname: 'web01' },
      });
    });

    it('transfer-command names are refused as targets (400), not looked up', async () => {
      const c = await issue();
      for (const target of ['internal-sftp', 'sftp', 'scp']) {
        expect((await check(claimBody(c, { target }))).status).toBe(400);
      }
    });

    it('a certificate this database never issued is refused (valid CA signature, no row)', async () => {
      const user = await provision(prisma, directory, { roles: ['junior'] });
      const key = ca.newClientKey('unissued');
      const now = new Date();
      const validity = certificateValidity({
        now,
        decidedAt: now,
        approvedMinutes: 15,
        currentMinutes: 15,
      });
      if (validity === null) throw new Error('validity');
      const line = await signCertificate(config, {
        subject: parseEd25519PublicKey(key.line),
        serial: newSerial(),
        keyId: '0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f',
        principal: user.uid,
        validity,
      });
      const before = await sessionCount();
      const res = await check({
        certificate: line,
        username: user.uid,
        target: 'web01',
        publicKey: ephemeral(),
      });
      expect(deniedReason(res)).toBe('unknown_certificate');
      expect(await sessionCount()).toBe(before);
    });

    it('a certificate from another CA, or a modified one, is refused before the database', async () => {
      const c = await issue();
      const otherConfig = loadCertificateConfig(other.env);
      if (otherConfig === null) throw new Error('config expected');
      const key = other.newClientKey('foreign');
      const now = new Date();
      const validity = certificateValidity({
        now,
        decidedAt: now,
        approvedMinutes: 15,
        currentMinutes: 15,
      });
      if (validity === null) throw new Error('validity');
      const foreign = await signCertificate(otherConfig, {
        subject: parseEd25519PublicKey(key.line),
        serial: BigInt(c.serial),
        keyId: c.requestId,
        principal: c.user.uid,
        validity,
      });
      expect(
        deniedReason(await check(claimBody(c, { certificate: foreign }))),
      ).toBe('invalid_certificate');
      const blob = Buffer.from(c.line.split(' ')[1] ?? '', 'base64');
      blob[blob.length - 5] = (blob[blob.length - 5] ?? 0) ^ 0x01;
      const forged = `ssh-ed25519-cert-v01@openssh.com ${blob.toString('base64')}`;
      expect(
        deniedReason(await check(claimBody(c, { certificate: forged }))),
      ).toBe('invalid_certificate');
      expect(await sessionsOf(c.certificateId)).toEqual([]);
    });

    it('a CA-signed certificate of another purpose (maintenance principal) is refused', async () => {
      const key = ca.newClientKey('maint');
      const out = join(ca.dir, 'maint-file');
      writeFileSync(out, readFileSync(key.publicFile));
      execFileSync(
        SSH_KEYGEN,
        [
          '-q',
          '-s',
          ca.caPublicKeyFile,
          '-U',
          '-I',
          'ansible',
          '-n',
          'sna12-test',
          '-V',
          '+5m',
          '-z',
          '4242',
          out,
        ],
        {
          env: {
            SSH_AUTH_SOCK: ca.agentSocket,
            PATH: '/usr/bin:/bin',
            LC_ALL: 'C',
          },
          stdio: 'ignore',
        },
      );
      const line = readFileSync(`${out}-cert.pub`, 'utf8').trim();
      const user = await provision(prisma, directory, { roles: ['junior'] });
      expect(
        deniedReason(
          await check({
            certificate: line,
            username: user.uid,
            target: 'web01',
            publicKey: ephemeral(),
          }),
        ),
      ).toBe('invalid_certificate');
    });

    it("the user's own key, and the CA key, are refused as the throw-away key (400)", async () => {
      const c = await issue();
      const caKey = ca.caPublicKeyLine.split(' ').slice(0, 2).join(' ');
      for (const publicKey of [c.keyLine, caKey]) {
        expect((await check(claimBody(c, { publicKey }))).status).toBe(400);
      }
      expect(await sessionsOf(c.certificateId)).toEqual([]);
    });
  });

  // --------------------------------------------------------------------
  describe('expired, not yet valid and revoked certificates', () => {
    /** A CA-signed first-hop certificate whose window is chosen by the test. */
    async function manualCertificate(
      c: Issued,
      window: string,
    ): Promise<{ line: string; certificateId: string }> {
      const key = ca.newClientKey(`m-${randomBytes(3).toString('hex')}`);
      const serial = newSerial();
      const out = join(ca.dir, `m-${randomBytes(3).toString('hex')}`);
      writeFileSync(out, readFileSync(key.publicFile));
      execFileSync(
        SSH_KEYGEN,
        [
          '-q',
          '-s',
          ca.caPublicKeyFile,
          '-U',
          '-I',
          c.requestId,
          '-n',
          c.user.uid,
          '-V',
          window,
          '-z',
          serial.toString(10),
          '-O',
          'clear',
          '-O',
          'force-command=/opt/gw/bin/gw-shell',
          '-O',
          'permit-pty',
          out,
        ],
        {
          env: {
            SSH_AUTH_SOCK: ca.agentSocket,
            PATH: '/usr/bin:/bin',
            LC_ALL: 'C',
            TZ: 'UTC',
          },
          stdio: 'ignore',
        },
      );
      const line = readFileSync(`${out}-cert.pub`, 'utf8').trim();
      const text = ca.describe(`${out}-cert.pub`);
      const times = /Valid: from (\S+) to (\S+)/.exec(text);
      const rows = await prisma.$queryRaw<{ id: string }[]>`
        INSERT INTO gateway.certificates (request_id, ca_fingerprint, serial, key_id, public_key_fingerprint, principals, valid_from, valid_until)
        VALUES (${c.requestId}::uuid, ${ca.fingerprint(ca.caPublicKeyFile)}, ${serial}, ${c.requestId},
                ${ca.fingerprint(key.publicFile)}, ARRAY[${c.user.uid}]::text[],
                ${`${times?.[1]}+00`}::timestamptz, ${`${times?.[2]}+00`}::timestamptz)
        RETURNING id::text AS id`;
      return { line, certificateId: rows[0]?.id ?? '' };
    }

    it('an expired certificate is refused (database time), audited, and nothing is claimed', async () => {
      const c = await issue();
      const m = await manualCertificate(c, '-2h:-1h');
      const before = await lastAuditId(prisma);
      expect(
        deniedReason(await check(claimBody(c, { certificate: m.line }))),
      ).toBe('expired');
      expect(await sessionsOf(m.certificateId)).toEqual([]);
      const audit = await auditAfter(prisma, before);
      expect(audit[0]).toMatchObject({
        action: SESSION_DENIED_ACTION,
        details: { reason: 'expired', certificateId: m.certificateId },
      });
    });

    it('a certificate that is not valid yet is refused', async () => {
      const c = await issue();
      const m = await manualCertificate(c, '+1h:+2h');
      expect(
        deniedReason(await check(claimBody(c, { certificate: m.line }))),
      ).toBe('not_yet_valid');
    });

    it('a certificate whose stored record disagrees with it is refused', async () => {
      const c = await issue();
      await prisma.$executeRaw`UPDATE gateway.certificates SET valid_until = valid_until - interval '1 minute' WHERE id = ${c.certificateId}::uuid`;
      expect(deniedReason(await check(claimBody(c)))).toBe(
        'certificate_mismatch',
      );
      expect(await sessionsOf(c.certificateId)).toEqual([]);
    });

    it('a revoked certificate is refused (API revocation), audited', async () => {
      const c = await issue();
      await t.http
        .post(`/api/v1/certificates/${c.certificateId}/revoke`)
        .set('Authorization', `Bearer ${c.token}`)
        .send({ reason: 'user_request' })
        .expect(200);
      expect(ca.krlRevokes(c.file)).toBe(true);
      const before = await lastAuditId(prisma);
      expect(deniedReason(await check(claimBody(c)))).toBe('revoked');
      expect(await sessionsOf(c.certificateId)).toEqual([]);
      expect((await auditAfter(prisma, before))[0]).toMatchObject({
        action: SESSION_DENIED_ACTION,
        details: { reason: 'revoked' },
      });
    });
  });

  // --------------------------------------------------------------------
  describe('withdrawn permissions, disabled accounts, unavailable targets', () => {
    it('a role removed after issuance withdraws the permission', async () => {
      const c = await issue();
      await prisma.$executeRaw`DELETE FROM gateway.user_roles WHERE user_id = ${c.user.id}::uuid`;
      expect(deniedReason(await check(claimBody(c)))).toBe(
        'no_longer_authorized',
      );
      expect(await sessionsOf(c.certificateId)).toEqual([]);
    });

    it('a grant switched off (can_ssh = false) withdraws the permission, and restoring it restores access', async () => {
      const role = await prisma.role.create({
        data: { name: `r-${randomBytes(4).toString('hex')}` },
      });
      const host = await prisma.server.create({
        data: {
          hostname: `t-${randomBytes(4).toString('hex')}`,
          ip: `198.19.${randomBytes(1)[0] ?? 0}.${((randomBytes(1)[0] ?? 0) % 250) + 1}`,
          environment: 'LAB',
          sensitivity: 1,
          enabled: true,
        },
      });
      await prisma.rolePermission.create({
        data: {
          roleId: role.id,
          serverId: host.id,
          canSsh: true,
          maxSessionMinutes: 10,
        },
      });
      const user = await provision(prisma, directory, {});
      await prisma.userRole.create({
        data: { userId: user.id, roleId: role.id },
      });
      const token = await accessToken(t, user, clock);
      const key = ca.newClientKey('own');
      const res = await t.http
        .post('/api/v1/access/requests')
        .set('Authorization', `Bearer ${token}`)
        .send({ serverId: host.id, reason: 'x', publicKey: key.line });
      expect(res.status).toBe(201);
      const body = res.body as {
        requestId: string;
        certificate: { id: string; certificate: string };
      };
      const c: Issued = {
        user,
        token,
        requestId: body.requestId,
        certificateId: body.certificate.id,
        line: body.certificate.certificate,
        serial: '',
        file: '',
        keyLine: key.line,
      };
      const ask = (): Promise<SuperResponse> =>
        check(claimBody(c, { target: host.hostname }));

      await prisma.rolePermission.updateMany({
        where: { roleId: role.id },
        data: { canSsh: false },
      });
      expect(deniedReason(await ask())).toBe('no_longer_authorized');
      await prisma.server.update({
        where: { id: host.id },
        data: { enabled: false },
      });
      await prisma.rolePermission.updateMany({
        where: { roleId: role.id },
        data: { canSsh: true },
      });
      expect(deniedReason(await ask())).toBe('no_longer_authorized'); // target disabled
      await prisma.server.update({
        where: { id: host.id },
        data: { enabled: true },
      });
      const ok = await ask();
      expect(ok.body).toMatchObject({ allowed: true });
      // The session limit follows the CURRENT grant (10 minutes).
      expect(
        (ok.body as { remainingSeconds: number }).remainingSeconds,
      ).toBeLessThanOrEqual(600);
    });

    it('the current grant limit shortens the deadline below the approved one', async () => {
      const c = await issue(); // junior web01: 15 minutes at approval
      await prisma.$executeRaw`
        UPDATE gateway.role_permissions SET max_session_minutes = 5
         WHERE role_id = (SELECT id FROM gateway.roles WHERE name = 'junior')
           AND server_id = ${server('web01').id}::uuid`;
      try {
        const res = await check(claimBody(c));
        expect(
          (res.body as { remainingSeconds: number }).remainingSeconds,
        ).toBeLessThanOrEqual(300);
        expect(
          (res.body as { remainingSeconds: number }).remainingSeconds,
        ).toBeGreaterThan(290);
      } finally {
        await prisma.$executeRaw`
          UPDATE gateway.role_permissions SET max_session_minutes = 15
           WHERE role_id = (SELECT id FROM gateway.roles WHERE name = 'junior')
             AND server_id = ${server('web01').id}::uuid`;
      }
    });

    it.each([
      [
        'locked account',
        (id: string) =>
          prisma.$executeRaw`UPDATE gateway.users SET status = 'LOCKED' WHERE id = ${id}::uuid`,
      ],
      [
        'MFA turned off',
        (id: string) =>
          prisma.$executeRaw`UPDATE gateway.users SET mfa_enabled = false, mfa_secret_enc = NULL WHERE id = ${id}::uuid`,
      ],
      [
        'temporary lockout',
        (id: string) =>
          prisma.$executeRaw`UPDATE gateway.users SET locked_until = now() + interval '10 minutes' WHERE id = ${id}::uuid`,
      ],
    ])('%s: refused, nothing claimed', async (_name, change) => {
      const c = await issue();
      await change(c.user.id);
      const before = await lastAuditId(prisma);
      expect(deniedReason(await check(claimBody(c)))).toBe(
        'account_ineligible',
      );
      expect(await sessionsOf(c.certificateId)).toEqual([]);
      expect((await auditAfter(prisma, before))[0]).toMatchObject({
        details: { reason: 'account_ineligible' },
      });
    });
  });

  // --------------------------------------------------------------------
  describe('fail closed', () => {
    it('signing failure: 503, nothing claimed, the claim is not used up', async () => {
      const c = await issue();
      const sign = jest
        .spyOn(t.app.get(SshCertificateAuthority), 'sign')
        .mockRejectedValueOnce(new SshKeygenError('sign'));
      const before = await lastAuditId(prisma);
      const res = await check(claimBody(c));
      expect(res.status).toBe(503);
      expect(sign).toHaveBeenCalledTimes(1);
      expect(await sessionsOf(c.certificateId)).toEqual([]);
      expect(await auditAfter(prisma, before)).toEqual([]);
      // Retry works: the failure left no trace.
      expect((await check(claimBody(c))).body).toMatchObject({ allowed: true });
    });

    it('audit unavailable: 503, no session row, claim not used up', async () => {
      const c = await issue();
      const held = await blockAuditChain(prisma);
      let status: number;
      try {
        status = (await check(claimBody(c))).status;
      } finally {
        await held.commit();
      }
      expect(status).toBe(503);
      expect(await sessionsOf(c.certificateId)).toEqual([]);
      expect((await check(claimBody(c))).body).toMatchObject({ allowed: true });
    });

    it('a COMMIT that PostgreSQL really refuses: 503, no certificate, no session, claim not used up', async () => {
      const c = await issue();
      // zt_test only: a deferred constraint trigger fails at COMMIT, after
      // every statement of the claim (and the signing) has succeeded.
      const migrator = newPool(migratorConfig(), 1);
      await migrator.query(`
        CREATE FUNCTION gateway.zt_test_refuse_commit() RETURNS trigger
        LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'zt_test: commit refused'; END $$`);
      await migrator.query(`
        CREATE CONSTRAINT TRIGGER zt_test_refuse_commit
        AFTER INSERT ON gateway.sessions DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION gateway.zt_test_refuse_commit()`);
      jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
      const sign = jest.spyOn(t.app.get(SshCertificateAuthority), 'sign');
      const before = await lastAuditId(prisma);
      let res: SuperResponse;
      try {
        res = await check(claimBody(c));
      } finally {
        await migrator.query(
          'DROP TRIGGER zt_test_refuse_commit ON gateway.sessions',
        );
        await migrator.query('DROP FUNCTION gateway.zt_test_refuse_commit()');
        await migrator.end();
      }
      // The second-hop certificate WAS signed inside the transaction ...
      expect(sign).toHaveBeenCalledTimes(1);
      // ... but never left the API: the commit was not acknowledged.
      expect(res.status).toBe(503);
      expect(JSON.stringify(res.body)).not.toContain('ssh-ed25519-cert');
      expect(await sessionsOf(c.certificateId)).toEqual([]);
      expect(await auditAfter(prisma, before)).toEqual([]);
      jest.restoreAllMocks();
      expect((await check(claimBody(c))).body).toMatchObject({ allowed: true });
    });

    it('an unknown COMMIT outcome withholds the certificate and logs the allowlisted event', async () => {
      const c = await issue();
      const prismaService = t.app.get(PrismaService);
      const logged: string[] = [];
      jest
        .spyOn(Logger.prototype, 'error')
        .mockImplementation((message: unknown) => {
          logged.push(String(message));
        });
      const original = prismaService.$transaction.bind(prismaService) as (
        ...args: unknown[]
      ) => Promise<unknown>;
      jest
        .spyOn(prismaService, '$transaction')
        .mockImplementation((...args: unknown[]) =>
          original(...args).then(() => {
            throw new Error('connection lost before COMMIT was acknowledged');
          }),
        );
      const res = await check(claimBody(c));
      expect(res.status).toBe(503);
      expect(JSON.stringify(res.body)).not.toContain('ssh-ed25519-cert');
      expect(
        logged.some(
          (m) =>
            m.startsWith('SESSION CLAIM OUTCOME UNKNOWN') &&
            isSafeErrorEvent(m),
        ),
      ).toBe(true);
      jest.restoreAllMocks();
      // The commit really happened: the claim is used up (user requests again).
      expect(deniedReason(await check(claimBody(c)))).toBe('already_claimed');
    });
  });

  // --------------------------------------------------------------------
  describe('session end', () => {
    async function liveSession(): Promise<{ c: Issued; sessionId: string }> {
      const c = await issue();
      const grant = (await check(claimBody(c))).body as { sessionId: string };
      return { c, sessionId: grant.sessionId };
    }
    const end = (
      id: string,
      body: unknown,
      auth = `Bearer ${SERVICE_TOKEN}`,
    ): Promise<SuperResponse> =>
      t.http
        .post(`/api/v1/internal/sessions/${id}/end`)
        .set('Authorization', auth)
        .send(body as object);

    it('ENDED with reason and byte counts, audited; a second end is 404', async () => {
      const { c, sessionId } = await liveSession();
      const before = await lastAuditId(prisma);
      expect(
        (
          await end(sessionId, {
            reason: 'target_exit',
            bytesIn: 12,
            bytesOut: 3456,
          })
        ).status,
      ).toBe(200);
      const [row] = await sessionsOf(c.certificateId);
      expect(row).toMatchObject({
        status: 'ENDED',
        end_reason: 'target_exit',
        bytes_in: 12n,
        bytes_out: 3456n,
      });
      const audit = await auditAfter(prisma, before);
      expect(audit.map((a) => a.action)).toEqual([SESSION_ENDED_ACTION]);
      expect(audit[0]).toMatchObject({
        actorId: c.user.id,
        details: {
          sessionId,
          reason: 'target_exit',
          status: 'ENDED',
          bytesIn: 12,
          bytesOut: 3456,
        },
      });
      expect(
        (await end(sessionId, { reason: 'deadline', bytesIn: 0, bytesOut: 0 }))
          .status,
      ).toBe(404);
      expect((await sessionsOf(c.certificateId))[0]).toMatchObject({
        end_reason: 'target_exit',
      });
      expect(await chainValid(prisma)).toBe(true);
    });

    it('terminated is stored as KILLED', async () => {
      const { c, sessionId } = await liveSession();
      await end(sessionId, {
        reason: 'terminated',
        bytesIn: 0,
        bytesOut: 0,
      }).then((r) => expect(r.status).toBe(200));
      expect((await sessionsOf(c.certificateId))[0]).toMatchObject({
        status: 'KILLED',
        end_reason: 'terminated',
      });
    });

    it('unknown sessions, bad ids, bad bodies and a missing credential are refused', async () => {
      const { sessionId } = await liveSession();
      expect(
        (
          await end('0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f', {
            reason: 'deadline',
            bytesIn: 0,
            bytesOut: 0,
          })
        ).status,
      ).toBe(404);
      expect(
        (
          await end('not-a-uuid', {
            reason: 'deadline',
            bytesIn: 0,
            bytesOut: 0,
          })
        ).status,
      ).toBe(400);
      expect(
        (await end(sessionId, { reason: 'whatever', bytesIn: 0, bytesOut: 0 }))
          .status,
      ).toBe(400);
      expect(
        (await end(sessionId, { reason: 'deadline', bytesIn: -1, bytesOut: 0 }))
          .status,
      ).toBe(400);
      expect(
        (
          await end(
            sessionId,
            { reason: 'deadline', bytesIn: 0, bytesOut: 0 },
            'Bearer wrong',
          )
        ).status,
      ).toBe(401);
      const rows = await prisma.session.findUnique({
        where: { id: sessionId },
      });
      expect(rows?.status).toBe('LIVE');
    });
  });

  // --------------------------------------------------------------------
  describe('the gateway shell session stage against this API', () => {
    let work: string;
    let runtime: string;
    beforeEach(() => {
      work = mkdtempSync(join(tmpdir(), 'zt-sessions-e2e-'));
      runtime = join(work, 'run');
      mkdirSync(runtime, { mode: 0o700 });
    });
    afterEach(() => rmSync(work, { recursive: true, force: true }));

    /** Fake second hop: records what ssh would use, then echoes the terminal. */
    function fakeSsh(): string {
      const file = join(work, 'ssh');
      writeFileSync(
        file,
        `#!/bin/sh
key=""; prev=""
for a in "$@"; do if [ "$prev" = "-i" ]; then key="$a"; fi; prev="$a"; done
kdir=$(dirname "$key")
printf '%s\\n' "$@" > '${work}/args'
cp "$kdir/id-cert.pub" '${work}/hop-cert.pub'
cp "$kdir/id.pub" '${work}/hop-key.pub'
echo READY
exec cat
`,
      );
      chmodSync(file, 0o700);
      return file;
    }

    class Capture extends Writable {
      text = '';
      override _write(chunk: Buffer, _e: BufferEncoding, cb: () => void): void {
        this.text += chunk.toString();
        cb();
      }
    }

    function deps(sshPath: string): {
      stdin: PassThrough;
      stdout: Capture;
      stderr: Capture;
      deps: RunnerDeps;
    } {
      const stdin = new PassThrough();
      const stdout = new Capture();
      const stderr = new Capture();
      return {
        stdin,
        stdout,
        stderr,
        deps: {
          config: {
            ...DEFAULT_SHELL_CONFIG,
            apiPort: port,
            runtimeDir: runtime,
            recordingDir: recordings,
            sshPath,
            knownHostsFile: '/etc/gw/known_hosts',
          },
          token: SERVICE_TOKEN,
          stdin,
          stdout,
          stderr,
          signals: new EventEmitter(),
          stopGraceMs: 300,
          endRetryMs: 10,
        },
      };
    }

    it('claims, connects (fake ssh) with the API-signed certificate, relays, ends the session in the database', async () => {
      const c = await issue();
      const h = deps(fakeSsh());
      const done = runGatewaySession(
        { target: 'web01', username: c.user.uid, certificate: c.line },
        h.deps,
      );
      const until = Date.now() + 15_000;
      while (!h.stdout.text.includes('READY') && Date.now() < until) {
        await new Promise((r) => setTimeout(r, 20));
      }
      expect(h.stdout.text).toContain('READY');
      // While it runs, the session is LIVE.
      expect((await sessionsOf(c.certificateId))[0]).toMatchObject({
        status: 'LIVE',
      });
      h.stdin.write('uptime\n');
      while (!h.stdout.text.includes('uptime') && Date.now() < until) {
        await new Promise((r) => setTimeout(r, 20));
      }
      h.stdin.end();
      await done;

      // The certificate ssh used was signed for the throw-away key by the CA.
      const args = readFileSync(join(work, 'args'), 'utf8').split('\n');
      expect(args.slice(-3, -1)).toEqual(['--', server('web01').ip]);
      expect(args).toContain(c.user.uid);
      expect(args).toContain(`BindAddress=${SOURCE_ADDRESS}`);
      const text = ca.describe(join(work, 'hop-cert.pub'));
      expect(text).toContain(`hop2:${c.user.uid}`);
      expect(ca.fingerprint(join(work, 'hop-cert.pub'))).toBe(
        ca.fingerprint(join(work, 'hop-key.pub')),
      );
      expect(ca.fingerprint(join(work, 'hop-cert.pub'))).not.toBe(
        ca.fingerprint(c.file),
      );

      const [row] = await sessionsOf(c.certificateId);
      expect(row).toMatchObject({
        status: 'ENDED',
        end_reason: 'client_disconnect',
        bytes_in: 7n,
      });
      expect(readdirSync(runtime)).toEqual([]);
      const audit = await prisma.$queryRaw<{ action: string }[]>`
        SELECT action FROM gateway.audit_log WHERE details->>'certificateId' = ${c.certificateId}
           AND action LIKE 'session.%' ORDER BY id`;
      expect(audit.map((a) => a.action)).toEqual([
        SESSION_STARTED_ACTION,
        SESSION_ENDED_ACTION,
      ]);

      // The same certificate cannot open a second session.
      const again = deps(fakeSsh());
      const code = await runGatewaySession(
        { target: 'web01', username: c.user.uid, certificate: c.line },
        again.deps,
      );
      expect(code).toBe(1);
      expect(again.stderr.text).toBe('Access denied.\r\n');
      expect(await sessionsOf(c.certificateId)).toHaveLength(1);
    });

    it('ends the database claim without starting SSH when recording cannot open', async () => {
      const c = await issue();
      const h = deps(fakeSsh());
      const code = await runGatewaySession(
        { target: 'web01', username: c.user.uid, certificate: c.line },
        {
          ...h.deps,
          config: { ...h.deps.config, recordingDir: join(work, 'missing') },
        },
      );
      expect(code).toBe(1);
      expect(readdirSync(work)).not.toContain('args');
      expect((await sessionsOf(c.certificateId))[0]).toMatchObject({
        status: 'ENDED',
        end_reason: 'internal_error',
      });
    });

    it('stores a playable prefix and ends SSH after a recording write failure', async () => {
      const c = await issue();
      const h = deps(fakeSsh());
      const done = runGatewaySession(
        { target: 'web01', username: c.user.uid, certificate: c.line },
        h.deps,
      );
      try {
        const until = Date.now() + 5_000;
        while (!h.stdout.text.includes('READY') && Date.now() < until) {
          await new Promise((r) => setTimeout(r, 20));
        }
        expect(h.stdout.text).toContain('READY');
        const fs = jest.requireActual<typeof import('node:fs')>('node:fs');
        const write = fs.writeSync;
        jest
          .spyOn(fs, 'writeSync')
          .mockImplementationOnce((fd) =>
            write(fd, Buffer.from('partial frame')),
          )
          .mockImplementationOnce(() => {
            throw new Error('recording write failed');
          });
        h.stdin.write('unrecorded frame\n');
        expect(await done).toBe(1);
        expect(h.stdout.text).not.toContain('unrecorded frame');
        const [row] = await sessionsOf(c.certificateId);
        expect(row).toMatchObject({
          status: 'ENDED',
          end_reason: 'internal_error',
        });
        const auditor = await provision(prisma, directory, {
          roles: ['auditor'],
        });
        const response = await t.http
          .get('/api/v1/sessions/' + row?.id + '/recording')
          .set(
            'Authorization',
            'Bearer ' + (await accessToken(t, auditor, clock)),
          );
        expect(response.status).toBe(200);
        expect(response.body).toMatchObject({
          integrity: 'verified',
          truncatedAtSource: true,
        });
        const { frames } = response.body as {
          frames: { t: number; data: string }[];
        };
        expect(frames).toHaveLength(1);
        expect(frames[0]?.data).toBe('READY\n');
        expect(Number.isFinite(frames[0]?.t)).toBe(true);
      } finally {
        jest.restoreAllMocks();
        h.stdin.end();
        await done;
      }
    });

    it('the wrong target, the wrong user and a wrong service credential never reach ssh', async () => {
      const c = await issue();
      const ssh = fakeSsh();
      const wrongTarget = deps(ssh);
      expect(
        await runGatewaySession(
          { target: 'db01', username: c.user.uid, certificate: c.line },
          wrongTarget.deps,
        ),
      ).toBe(1);
      const wrongUser = deps(ssh);
      const other2 = await issue();
      expect(
        await runGatewaySession(
          { target: 'web01', username: other2.user.uid, certificate: c.line },
          wrongUser.deps,
        ),
      ).toBe(1);
      const badToken = deps(ssh);
      expect(
        await runGatewaySession(
          { target: 'web01', username: c.user.uid, certificate: c.line },
          { ...badToken.deps, token: 'W'.repeat(48) },
        ),
      ).toBe(1);
      expect(badToken.stderr.text).toBe(
        'Service unavailable. Try again later.\r\n',
      );
      expect(() => readFileSync(join(work, 'args'))).toThrow();
      expect(await sessionsOf(c.certificateId)).toEqual([]);
      expect(readdirSync(runtime)).toEqual([]);
    });
  });
});
