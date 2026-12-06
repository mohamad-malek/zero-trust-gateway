/**
 * Manual KRL recovery (README "KRL recovery"), executed end to end: the
 * REAL operator command (compiled `dist/certificates/krl-recovery-cli.js`,
 * run as a separate process), the full HTTP application on the guarded
 * zt_test database, real OpenSSH and a temporary, passphrase-protected,
 * agent-held test CA. No lab CA, VM or zt_dev is used.
 *
 * "Refused" and "accepted" are checked with OpenSSH KRL queries
 * (ssh-keygen -Q), the same check sshd makes against RevokedKeys. No sshd
 * runs here: real sshd enforcement is verified at Gate G integration.
 */
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Response as SuperResponse } from 'supertest';
import { PrismaService } from '../../../src/database/prisma.service';
import type { PrismaClient } from '../../../src/generated/prisma/client';
import {
  SSH_KEYGEN,
  startTestCa,
  type TestCa,
} from '../../support/ssh-test-ca';
import {
  accessToken,
  ensureRoles,
  FakeDirectory,
  newClock,
  newPrisma,
  provision,
  startAuthApp,
  type AuthApp,
  type TestClock,
} from '../auth/auth-harness';

const CLI = join(__dirname, '../../../dist/certificates/krl-recovery-cli.js');

describe('KRL recovery from a stale KRL (real CLI, real database, real OpenSSH)', () => {
  let prisma: PrismaClient;
  let directory: FakeDirectory;
  let clock: TestClock;
  let t: AuthApp;
  let ca: TestCa;
  let serverId: string;

  beforeAll(async () => {
    if (!existsSync(CLI)) {
      throw new Error(
        'build first: npm run build (the test runs the real CLI)',
      );
    }
    ca = await startTestCa();
    Object.assign(process.env, ca.env);
    prisma = newPrisma();
    await ensureRoles(prisma);
    const web01 = await prisma.server.findFirst({
      where: { hostname: 'web01' },
    });
    if (web01 === null) throw new Error('no seed server web01');
    serverId = web01.id;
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

  /** The operator command, as a separate process. */
  function recover(args: string[]): { code: number; out: string; err: string } {
    const run = spawnSync(process.execPath, [CLI, ...args], {
      env: { ...process.env, ...ca.env },
      encoding: 'utf8',
      timeout: 60_000,
    });
    return { code: run.status ?? -1, out: run.stdout, err: run.stderr };
  }

  /** ssh-keygen -Q on the CA public key: is the whole CA refused? */
  function caLockedDown(): boolean {
    return ca.krlRevokes(ca.caPublicKeyFile);
  }

  async function issue(token: string): Promise<{ id: string; file: string }> {
    const key = ca.newClientKey(`k-${randomBytes(4).toString('hex')}`);
    const res = await t.http
      .post('/api/v1/access/requests')
      .set('Authorization', `Bearer ${token}`)
      .send({ serverId, reason: 'maintenance', publicKey: key.line });
    expect(res.status).toBe(201);
    const body = res.body as {
      certificate: { id: string; certificate: string };
    };
    const file = join(ca.dir, `c-${randomBytes(4).toString('hex')}-cert.pub`);
    writeFileSync(file, `${body.certificate.certificate}\n`);
    return { id: body.certificate.id, file };
  }

  function revoke(token: string, id: string): Promise<SuperResponse> {
    return t.http
      .post(`/api/v1/certificates/${id}/revoke`)
      .set('Authorization', `Bearer ${token}`)
      .send({ reason: 'key_compromise' });
  }

  /** The next transaction really rolls back, then reports a lost COMMIT. */
  function loseNextCommitAfterRollback(): void {
    type Work = (tx: unknown) => Promise<unknown>;
    const service = t.app.get(PrismaService);
    const original = service.$transaction.bind(service) as unknown as (
      work: Work,
      options?: unknown,
    ) => Promise<unknown>;
    jest.spyOn(service, '$transaction').mockImplementationOnce(((
      work: Work,
      options?: unknown,
    ) =>
      original(async (tx) => {
        await work(tx);
        throw new Error('test rollback');
      }, options).catch(() =>
        Promise.reject(new Error('connection lost')),
      )) as never);
  }

  it('stale KRL restored over two acknowledged revocations (and a KRL-only one): locked down throughout, then reconciled; revoked stay refused, an unrelated certificate is accepted', async () => {
    const user = await provision(prisma, directory, { roles: ['junior'] });
    const token = await accessToken(t, user, clock);
    // Maintenance login on the Gateway uses a plain key, not this CA.
    const maintenance = ca.newClientKey('maintenance').publicFile;

    const a = await issue(token);
    const b = await issue(token);
    const c = await issue(token); // unrelated, never revoked
    const d = await issue(token); // revoked only in the KRL (unknown COMMIT)

    // Backup taken BEFORE the revocations: it becomes the stale KRL.
    const stale = join(ca.dir, 'krl-backup-stale');
    copyFileSync(ca.krlFile, stale);

    // Two acknowledged revocations.
    expect((await revoke(token, a.id)).status).toBe(200);
    expect((await revoke(token, b.id)).status).toBe(200);
    // A revocation whose COMMIT was lost (rolled back): KRL-only.
    loseNextCommitAfterRollback();
    expect((await revoke(token, d.id)).status).toBe(503);
    expect(
      [a, b, d].map((x) => ca.krlRevokes(x.file)).concat(ca.krlRevokes(c.file)),
    ).toEqual([true, true, true, false]);

    // INCIDENT: the stale backup ends up at SSH_KRL_FILE (for example a
    // system restore). A, B and D would be accepted again: the procedure
    // starts here, before user SSH is allowed.
    copyFileSync(stale, ca.krlFile);
    expect([a, b, d].map((x) => ca.krlRevokes(x.file))).toEqual([
      false,
      false,
      false,
    ]);

    // Step 1: lockdown. Every certificate of the CA is refused; the
    // maintenance key is not affected.
    const lockdown = recover(['lockdown']);
    expect([lockdown.code, lockdown.err]).toEqual([0, '']);
    expect(lockdown.out).toContain('lockdown:');
    const lockedBytes = readFileSync(ca.krlFile);
    const unavailable = (): void => {
      expect(caLockedDown()).toBe(true);
      expect([a, b, c, d].map((x) => ca.krlRevokes(x.file))).toEqual([
        true,
        true,
        true,
        true,
      ]);
      expect(ca.krlRevokes(maintenance)).toBe(false);
    };
    unavailable();

    // Step 2 without accounting for unknown COMMITs: REFUSED (C and D are
    // unrevoked in the database and still valid). Lockdown stays.
    const refused = recover(['reconcile', '--base', stale]);
    expect(refused.code).toBe(1);
    expect(refused.err).toContain('still valid until');
    expect(refused.err).toContain('stays in place');
    expect(readFileSync(ca.krlFile).equals(lockedBytes)).toBe(true);
    unavailable();

    // A locked-down file is not a trusted base: refused, lockdown stays.
    const lockedCopy = join(ca.dir, 'krl-locked-copy');
    copyFileSync(ca.krlFile, lockedCopy);
    const badBase = recover([
      'reconcile',
      '--base',
      lockedCopy,
      '--unknown-commits-complete',
    ]);
    expect(badBase.code).toBe(1);
    expect(badBase.err).toContain('base KRL is itself locked down');
    unavailable();

    // An id that is not a certificate of this CA: refused, lockdown stays.
    const unknownId = recover([
      'reconcile',
      '--base',
      stale,
      '--unknown-commit',
      '0f8fad5b-d9cb-469f-a165-70867728950e',
      '--unknown-commits-complete',
    ]);
    expect(unknownId.code).toBe(1);
    unavailable();

    // Step 2 with the certificate id from the OUTCOME UNKNOWN event (D):
    // database serials (A, B) + KRL-only (D) merged into the trusted base,
    // verified complete, fsynced, installed.
    const done = recover([
      'reconcile',
      '--base',
      stale,
      '--unknown-commit',
      d.id,
      '--unknown-commits-complete',
    ]);
    expect([done.code, done.err]).toEqual([0, '']);
    expect(done.out).toContain('reconciled: serials=3');
    expect(caLockedDown()).toBe(false);
    expect(ca.krlRevokes(a.file)).toBe(true);
    expect(ca.krlRevokes(b.file)).toBe(true);
    expect(ca.krlRevokes(d.file)).toBe(true);
    expect(ca.krlRevokes(c.file)).toBe(false);
    expect(ca.krlRevokes(maintenance)).toBe(false);
    // The unrelated certificate is still a valid certificate of this CA.
    const listing = spawnSync(SSH_KEYGEN, ['-L', '-f', c.file], {
      encoding: 'utf8',
    }).stdout;
    expect(listing).toContain(ca.fingerprint(ca.caPublicKeyFile));

    // Reconcile is only possible from the lockdown state.
    const again = recover(['reconcile', '--base', stale]);
    expect(again.code).toBe(1);
    expect(again.err).toContain('not locked down');

    // The API works normally afterwards.
    expect((await revoke(token, c.id)).status).toBe(200);
    expect([a, b, c, d].map((x) => ca.krlRevokes(x.file))).toEqual([
      true,
      true,
      true,
      true,
    ]);
  });

  it('missing or corrupt KRL: lockdown from the current file fails closed; lockdown from a trusted backup restores maintenance access with certificates refused', async () => {
    const user = await provision(prisma, directory, { roles: ['junior'] });
    const token = await accessToken(t, user, clock);
    const maintenance = ca.newClientKey('maintenance2').publicFile;
    const backup = join(ca.dir, 'krl-backup-2');
    copyFileSync(ca.krlFile, backup);
    const x = await issue(token);
    expect((await revoke(token, x.id)).status).toBe(200);

    writeFileSync(ca.krlFile, 'corrupt');
    const failed = recover(['lockdown']);
    expect(failed.code).toBe(1);
    expect(readFileSync(ca.krlFile, 'utf8')).toBe('corrupt');

    const locked = recover(['lockdown', '--base', backup]);
    expect(locked.code).toBe(0);
    expect(caLockedDown()).toBe(true);
    expect(ca.krlRevokes(x.file)).toBe(true);
    expect(ca.krlRevokes(maintenance)).toBe(false);

    const done = recover([
      'reconcile',
      '--base',
      backup,
      '--unknown-commits-complete',
    ]);
    expect([done.code, done.err]).toEqual([0, '']);
    expect(caLockedDown()).toBe(false);
    expect(ca.krlRevokes(x.file)).toBe(true);
  });
});
