/**
 * Phase 3 session features against the REAL guarded test database (zt_test)
 * and the real application (fake directory, test CA): heartbeat,
 * termination with confirmation and certificate revocation, observed
 * audit availability, recording metadata and
 * verified playback, stale-row reconciliation, audit listing.
 *
 * The gateway shell is simulated over the internal HTTP API (heartbeat,
 * then end) exactly as session-runner.ts does it; the shell itself is
 * covered by src/gw-shell/session-runner.spec.ts with real processes.
 */
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Response as SuperResponse } from 'supertest';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import { SessionReconciler } from '../../../src/sessions/session-reconciler';
import { startTestCa, type TestCa } from '../../support/ssh-test-ca';
import {
  accessToken,
  auditAfter,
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
const SERVICE = `Bearer ${SERVICE_TOKEN}`;

describe('Phase 3 sessions (real database)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let t: AuthApp;
  let ca: TestCa;
  let recordings: string;
  let web01 = '';

  beforeAll(async () => {
    ca = await startTestCa();
    recordings = mkdtempSync(join(tmpdir(), 'zt-recordings-'));
    Object.assign(process.env, ca.env, {
      GW_INTERNAL_TOKEN_SHA256: createHash('sha256')
        .update(SERVICE_TOKEN)
        .digest('hex'),
      GW_SESSION_SOURCE_ADDRESS: '10.10.10.20',
      GW_RECORDING_DIR: recordings,
    });
    prisma = newPrisma();
    await ensureRoles(prisma);
    const rows = await prisma.$queryRaw<{ id: string }[]>`
      SELECT id::text AS id FROM gateway.servers WHERE hostname = 'web01'`;
    web01 = rows[0]?.id ?? '';
    directory = new FakeDirectory();
    clock = newClock();
    t = await startAuthApp(directory, clock);
  });

  afterAll(async () => {
    await t.close();
    await prisma.$disconnect();
    await ca.close();
    rmSync(recordings, { recursive: true, force: true });
    delete process.env['GW_RECORDING_DIR'];
  });

  async function bearer(user: TestUser): Promise<string> {
    return `Bearer ${await accessToken(t, user, clock)}`;
  }

  /** A LIVE session of a junior user on web01, claimed like the shell does. */
  async function liveSession(): Promise<{
    owner: TestUser;
    sessionId: string;
    certificateId: string;
  }> {
    const owner = await provision(prisma, directory, { roles: ['junior'] });
    const key = ca.newClientKey(`k-${randomBytes(4).toString('hex')}`);
    const req = await t.http
      .post('/api/v1/access/requests')
      .set('Authorization', await bearer(owner))
      .send({ serverId: web01, reason: 'maintenance', publicKey: key.line });
    expect(req.status).toBe(201);
    const cert = (
      req.body as { certificate: { id: string; certificate: string } }
    ).certificate;
    const claim = await t.http
      .post('/api/v1/internal/grants/check')
      .set('Authorization', SERVICE)
      .send({
        certificate: cert.certificate,
        username: owner.uid,
        target: 'web01',
        publicKey: ca.newClientKey(`e-${randomBytes(4).toString('hex')}`).line,
      });
    expect(claim.body).toMatchObject({ allowed: true });
    return {
      owner,
      sessionId: (claim.body as { sessionId: string }).sessionId,
      certificateId: cert.id,
    };
  }

  const internal = (
    id: string,
    what: string,
    body: object,
  ): Promise<SuperResponse> =>
    t.http
      .post(`/api/v1/internal/sessions/${id}/${what}`)
      .set('Authorization', SERVICE)
      .send(body);

  it('heartbeat records liveness and answers terminate=false', async () => {
    const { sessionId } = await liveSession();
    const res = await internal(sessionId, 'heartbeat', {});
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ terminate: false });
    const rows = await prisma.$queryRaw<{ hb: Date | null }[]>`
      SELECT last_heartbeat_at AS hb FROM gateway.sessions
       WHERE id = ${sessionId}::uuid`;
    expect(rows[0]?.hb).toBeInstanceOf(Date);
  });

  it('termination: request once, revoke, confirm via the shell end, receipt; repeat = same receipt', async () => {
    const { owner, sessionId, certificateId } = await liveSession();
    const senior = await provision(prisma, directory, { roles: ['senior'] });
    const auth = await bearer(senior);
    const before = await lastAuditId(prisma);

    const pending = t.http
      .post(`/api/v1/sessions/${sessionId}/terminate`)
      .set('Authorization', auth)
      .send({ reason: '  suspicious activity ' })
      .then((response) => response);

    // The simulated shell: heartbeat until asked, then end after "ssh" exits.
    let asked = false;
    for (let i = 0; i < 40 && !asked; i += 1) {
      await new Promise((r) => setTimeout(r, 100));
      asked = (
        (await internal(sessionId, 'heartbeat', {})).body as {
          terminate: boolean;
        }
      ).terminate;
    }
    expect(asked).toBe(true);
    expect(
      (
        await internal(sessionId, 'end', {
          reason: 'termination_acknowledged',
          bytesIn: 1,
          bytesOut: 2,
        })
      ).status,
    ).toBe(200);

    const res = await pending;
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      sessionId,
      status: 'KILLED',
      requestedBy: senior.uid,
      reason: 'suspicious activity',
      endReason: 'termination_acknowledged',
      certificateRevoked: true,
      confirmation: 'gateway_shell_reported_end',
    });
    const cert = await prisma.$queryRaw<{ revoked: boolean }[]>`
      SELECT revoked FROM gateway.certificates WHERE id = ${certificateId}::uuid`;
    expect(cert[0]?.revoked).toBe(true);

    const actions = (await auditAfter(prisma, before)).map((a) => a.action);
    expect(actions).toEqual(
      expect.arrayContaining([
        'session.terminate_requested',
        'certificate.revoked',
        'session.ended',
      ]),
    );
    const again = await t.http
      .post(`/api/v1/sessions/${sessionId}/terminate`)
      .set('Authorization', auth)
      .send({ reason: 'different text' });
    expect(again.status).toBe(200);
    expect(again.body).toEqual(res.body);
    expect(
      (await auditAfter(prisma, before)).filter(
        (a) => a.action === 'session.terminate_requested',
      ),
    ).toHaveLength(1);
    expect(owner.id).not.toBe(senior.id);
    expect(await chainValid(prisma)).toBe(true);
  });

  it('rechecks senior membership after waiting for the session lock', async () => {
    const { sessionId } = await liveSession();
    const senior = await provision(prisma, directory, { roles: ['senior'] });
    const auth = await bearer(senior);

    let ready!: (pid: number) => void;
    const locked = new Promise<number>((resolve) => {
      ready = resolve;
    });
    let release!: () => void;
    const releaseLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    const held = prisma.$transaction(async (tx) => {
      const rows = await tx.$queryRaw<{ pid: number }[]>`
        SELECT pg_backend_pid() AS pid FROM gateway.sessions
         WHERE id = ${sessionId}::uuid FOR UPDATE`;
      const pid = rows[0]?.pid;
      if (pid === undefined) throw new Error('test session missing');
      ready(pid);
      await releaseLock;
      await tx.$executeRaw`
        DELETE FROM gateway.user_roles ur USING gateway.roles r
         WHERE ur.user_id = ${senior.id}::uuid AND r.id = ur.role_id
           AND r.name = 'senior'`;
    });

    let pending: Promise<SuperResponse> | undefined;
    let waiting = false;
    try {
      const pid = await Promise.race([
        locked,
        held.then(() => {
          throw new Error('test transaction ended early');
        }),
      ]);
      pending = t.http
        .post('/api/v1/sessions/' + sessionId + '/terminate')
        .set('Authorization', auth)
        .send({ reason: 'policy violation' })
        .then((response) => response);
      const deadline = performance.now() + 1_500;
      while (!waiting && performance.now() < deadline) {
        const rows = await prisma.$queryRaw<{ waiting: boolean }[]>`
          SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_stat_activity a
             WHERE ${pid}::int = ANY(pg_catalog.pg_blocking_pids(a.pid))
          ) AS waiting`;
        waiting = rows[0]?.waiting === true;
        if (!waiting) await new Promise((resolve) => setTimeout(resolve, 25));
      }
    } finally {
      release();
      await held;
    }
    const response = await pending;
    expect(waiting).toBe(true);
    expect(response?.status).toBe(403);
    expect((await internal(sessionId, 'heartbeat', {})).body).toEqual({
      terminate: false,
    });
  });

  it('termination of a naturally ended session is 409 and records nothing', async () => {
    const { sessionId } = await liveSession();
    await internal(sessionId, 'end', {
      reason: 'target_exit',
      bytesIn: 0,
      bytesOut: 0,
    });
    const senior = await provision(prisma, directory, { roles: ['senior'] });
    const res = await t.http
      .post(`/api/v1/sessions/${sessionId}/terminate`)
      .set('Authorization', await bearer(senior))
      .send({ reason: 'x' });
    expect(res.status).toBe(409);
    const rows = await prisma.$queryRaw<{ r: Date | null }[]>`
      SELECT terminate_requested_at AS r FROM gateway.sessions
       WHERE id = ${sessionId}::uuid`;
    expect(rows[0]?.r).toBeNull();
  });

  it('disables command ingestion and denies the runtime role access to the reserved table', async () => {
    const { sessionId } = await liveSession();
    const res = await internal(sessionId, 'commands', {
      commands: [
        { seq: 1, text: 'sensitive test fixture', offsetMs: 10, edited: false },
      ],
    });
    expect(res.status).toBe(503);
    expect(JSON.stringify(res.body)).not.toContain('sensitive test fixture');
    const privileges = await prisma.$queryRaw<
      { can_read: boolean; can_insert: boolean }[]
    >`
      SELECT has_table_privilege(current_user, 'gateway.commands', 'SELECT') AS can_read,
             has_table_privilege(current_user, 'gateway.commands', 'INSERT') AS can_insert`;
    expect(privileges[0]).toEqual({ can_read: false, can_insert: false });

    const auditor = await provision(prisma, directory, { roles: ['auditor'] });
    const list = await t.http
      .get('/api/v1/sessions/' + sessionId + '/commands')
      .set('Authorization', await bearer(auditor));
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({
      evidence: 'unavailable',
      commands: [],
    });
  });

  it('refuses a termination acknowledgement without an administrative request', async () => {
    const { sessionId } = await liveSession();
    const end = await internal(sessionId, 'end', {
      reason: 'termination_acknowledged',
      bytesIn: 0,
      bytesOut: 0,
    });
    expect(end.status).toBe(404);
    expect((await internal(sessionId, 'heartbeat', {})).body).toEqual({
      terminate: false,
    });
  });

  it('recording: the end stores path/digest (audited); playback verifies; a modified file is refused', async () => {
    const { sessionId } = await liveSession();
    const cast =
      '{"version":2,"width":80,"height":24,"timestamp":1}\n[0.1,"o","hello"]\n';
    const file = join(recordings, `${sessionId}.cast`);
    writeFileSync(file, cast);
    const sha256 = createHash('sha256').update(cast).digest('hex');
    const before = await lastAuditId(prisma);
    await internal(sessionId, 'end', {
      reason: 'target_exit',
      bytesIn: 5,
      bytesOut: 5,
      recording: {
        sha256,
        bytes: Buffer.byteLength(cast),
        events: 1,
        truncated: false,
      },
      commandsDropped: 0,
    });
    const ended = (await auditAfter(prisma, before)).find(
      (a) => a.action === 'session.ended',
    );
    expect(ended?.details).toMatchObject({ recordingSha256: sha256 });

    const auditor = await provision(prisma, directory, { roles: ['auditor'] });
    const auth = await bearer(auditor);
    const ok = await t.http
      .get(`/api/v1/sessions/${sessionId}/recording`)
      .set('Authorization', auth);
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({
      integrity: 'verified',
      sha256,
      frames: [{ t: 100, data: 'hello' }],
    });
    writeFileSync(file, cast.replace('hello', 'HELLO'));
    const bad = await t.http
      .get(`/api/v1/sessions/${sessionId}/recording`)
      .set('Authorization', auth);
    expect(bad.status).toBe(409);
    expect(JSON.stringify(bad.body)).not.toContain('HELLO');
    const actions = (await auditAfter(prisma, before)).map((a) => a.action);
    expect(actions).toEqual(
      expect.arrayContaining([
        'session.recording_viewed',
        'session.recording_integrity_failed',
      ]),
    );
  });

  it('preserves legacy recording metadata without offering playback', async () => {
    const { sessionId } = await liveSession();
    const legacyPath = '/legacy/path.cast';
    const legacyHash = 'a'.repeat(64);
    await prisma.$executeRaw`
      UPDATE gateway.sessions
         SET recording_path = ${legacyPath}, recording_sha256 = ${legacyHash}
       WHERE id = ${sessionId}::uuid`;
    expect(
      (
        await internal(sessionId, 'end', {
          reason: 'target_exit',
          bytesIn: 0,
          bytesOut: 0,
        })
      ).status,
    ).toBe(200);
    const rows = await prisma.$queryRaw<
      {
        recording_path: string;
        recording_sha256: string;
        recording_bytes: bigint | null;
      }[]
    >`
      SELECT recording_path, recording_sha256, recording_bytes
        FROM gateway.sessions WHERE id = ${sessionId}::uuid`;
    expect(rows[0]).toEqual({
      recording_path: legacyPath,
      recording_sha256: legacyHash,
      recording_bytes: null,
    });
    const auditor = await provision(prisma, directory, { roles: ['auditor'] });
    const res = await t.http
      .get('/api/v1/sessions/' + sessionId + '/recording')
      .set('Authorization', await bearer(auditor));
    expect(res.status).toBe(409);
  });

  it('reconciles an expired session with a pending termination as ENDED', async () => {
    const stale = await liveSession();
    const fresh = await liveSession();
    const senior = await provision(prisma, directory, { roles: ['senior'] });
    await prisma.$executeRaw`
      UPDATE gateway.sessions
         SET started_at = clock_timestamp() - interval '3 hours',
             expires_at = clock_timestamp() - interval '2 hours 30 minutes',
             terminate_requested_at = clock_timestamp(),
             terminate_requested_by = ${senior.id}::uuid,
             terminate_reason = 'pending test request'
       WHERE id = ${stale.sessionId}::uuid`;
    const before = await lastAuditId(prisma);
    const ended = await t.app.get(SessionReconciler).runOnce();
    expect(ended).toBeGreaterThanOrEqual(1);
    const rows = await prisma.$queryRaw<
      { id: string; status: string; end_reason: string | null }[]
    >`
      SELECT id::text AS id, status::text AS status, end_reason
        FROM gateway.sessions
       WHERE id IN (${stale.sessionId}::uuid, ${fresh.sessionId}::uuid)`;
    const byId = new Map(rows.map((r) => [r.id, r]));
    expect(byId.get(stale.sessionId)).toMatchObject({
      status: 'ENDED',
      end_reason: 'reconciled_after_deadline',
    });
    expect(byId.get(fresh.sessionId)?.status).toBe('LIVE');
    const receipt = await t.http
      .post('/api/v1/sessions/' + stale.sessionId + '/terminate')
      .set('Authorization', await bearer(senior))
      .send({ reason: 'retry' });
    expect(receipt.status).toBe(409);
    expect((await auditAfter(prisma, before)).map((a) => a.action)).toContain(
      'session.reconciled',
    );
    expect(await chainValid(prisma)).toBe(true);
  });

  it('pages between sessions started within the same millisecond', async () => {
    const newest = await liveSession();
    const next = await liveSession();
    for (const [id, ts] of [
      [newest.sessionId, '2099-01-01T00:00:00.123456Z'],
      [next.sessionId, '2099-01-01T00:00:00.123455Z'],
    ] as const) {
      await prisma.$executeRaw`
        UPDATE gateway.sessions
           SET started_at = ${ts}::timestamptz,
               expires_at = ${ts}::timestamptz + interval '30 minutes'
         WHERE id = ${id}::uuid`;
    }
    const auditor = await provision(prisma, directory, { roles: ['auditor'] });
    const auth = await bearer(auditor);
    const first = await t.http
      .get('/api/v1/sessions?limit=1')
      .set('Authorization', auth);
    expect(first.status).toBe(200);
    const page = first.body as {
      sessions: { id: string }[];
      nextCursor: string;
    };
    expect(page.sessions[0]?.id).toBe(newest.sessionId);
    expect(page.nextCursor).toEqual(expect.any(String));
    const second = await t.http
      .get('/api/v1/sessions')
      .query({ limit: '1', cursor: page.nextCursor })
      .set('Authorization', auth);
    expect(second.status).toBe(200);
    expect(second.body).toMatchObject({ sessions: [{ id: next.sessionId }] });
  });

  it('auditor lists sessions and audit events; junior gets 403', async () => {
    await liveSession();
    const auditor = await provision(prisma, directory, { roles: ['auditor'] });
    const auth = await bearer(auditor);
    const sessions = await t.http
      .get('/api/v1/sessions?status=live&limit=5')
      .set('Authorization', auth);
    expect(sessions.status).toBe(200);
    expect(
      (sessions.body as { sessions: { status: string }[] }).sessions.every(
        (s) => s.status === 'LIVE',
      ),
    ).toBe(true);
    const audit = await t.http
      .get('/api/v1/audit/logs?limit=3')
      .set('Authorization', auth);
    expect(audit.status).toBe(200);
    expect((audit.body as { events: unknown[] }).events).toHaveLength(3);
    const verify = await t.http
      .get('/api/v1/audit/log/verify')
      .set('Authorization', auth);
    expect(verify.body).toMatchObject({ valid: true });
    const junior = await provision(prisma, directory, { roles: ['junior'] });
    expect(
      (
        await t.http
          .get('/api/v1/sessions')
          .set('Authorization', await bearer(junior))
      ).status,
    ).toBe(403);
  });
});
