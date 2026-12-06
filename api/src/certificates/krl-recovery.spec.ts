/**
 * Manual KRL recovery: the database rules (fake query function) and the
 * KRL steps with the REAL ssh-keygen and a temporary test CA (no agent key
 * needed: KRLs use only the CA public key). The full procedure with the real
 * CLI and database is in test/db/certificates/krl-recovery.db-spec.ts.
 */
import { spawn } from 'node:child_process';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { startTestCa, type TestCa } from '../../test/support/ssh-test-ca';
import {
  loadCertificateConfig,
  type CertificateConfig,
} from './certificate-config';
import { collectRevocations, type Queryable } from './krl-recovery';
import {
  FLOCK_PATH,
  krlLockFile,
  KrlRecoveryError,
  lockdownKrl,
  publishKrl,
  reconcileKrl,
} from './ssh-keygen';

const CA_FP = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const CERT = '0b8e0f53-1111-4111-8111-111111111111';

class FakeDb implements Queryable {
  revoked: string[] = [];
  named: { id: string; serial: string; ca_fingerprint: string }[] = [];
  open: { serial: string; valid_until: Date }[] = [];
  readonly queries: string[] = [];
  query<R>(text: string): Promise<{ rows: R[] }> {
    this.queries.push(text);
    const rows = text.includes('AND revoked')
      ? this.revoked.map((serial) => ({ serial }))
      : text.includes('ANY(')
        ? this.named
        : this.open;
    return Promise.resolve({ rows: rows as R[] });
  }
}

describe('collectRevocations (database rules)', () => {
  const opts = (
    ids: string[] = [],
    complete = false,
  ): { unknownCommitIds: string[]; unknownCommitsComplete: boolean } => ({
    unknownCommitIds: ids,
    unknownCommitsComplete: complete,
  });
  const later = new Date(Date.now() + 600_000);

  it('committed revocations plus unknown-COMMIT certificates', async () => {
    const db = new FakeDb();
    db.revoked = ['5', '7'];
    db.named = [{ id: CERT, serial: '9', ca_fingerprint: CA_FP }];
    expect(await collectRevocations(db, CA_FP, opts([CERT], true), [])).toEqual(
      [5n, 7n, 9n],
    );
  });

  it('refuses while an unrevoked, unlisted certificate is still valid (unless every unknown COMMIT is accounted for)', async () => {
    const db = new FakeDb();
    db.revoked = ['5'];
    db.open = [{ serial: '11', valid_until: later }];
    await expect(collectRevocations(db, CA_FP, opts(), [])).rejects.toThrow(
      KrlRecoveryError,
    );
    // Listed in a trusted KRL, or named as unknown COMMIT: not at risk.
    expect(await collectRevocations(db, CA_FP, opts(), [[10n, 12n]])).toEqual([
      5n,
    ]);
    db.named = [{ id: CERT, serial: '11', ca_fingerprint: CA_FP }];
    expect(await collectRevocations(db, CA_FP, opts([CERT]), [])).toEqual([
      5n,
      11n,
    ]);
    // Operator statement that every event was supplied.
    db.named = [];
    expect(await collectRevocations(db, CA_FP, opts([], true), [])).toEqual([
      5n,
    ]);
  });

  it('refuses invalid, unknown or foreign-CA certificate ids', async () => {
    const db = new FakeDb();
    await expect(
      collectRevocations(db, CA_FP, opts(['not-a-uuid'], true), []),
    ).rejects.toThrow(KrlRecoveryError);
    await expect(
      collectRevocations(db, CA_FP, opts([CERT], true), []),
    ).rejects.toThrow('not a certificate of this CA');
    db.named = [{ id: CERT, serial: '9', ca_fingerprint: 'SHA256:other' }];
    await expect(
      collectRevocations(db, CA_FP, opts([CERT], true), []),
    ).rejects.toThrow('not a certificate of this CA');
  });
});

describe('lockdownKrl / reconcileKrl (real ssh-keygen)', () => {
  let ca: TestCa;
  let config: CertificateConfig;
  const keep = (): Promise<readonly bigint[]> => Promise.resolve([]);

  beforeAll(async () => {
    ca = await startTestCa({ addKey: false });
    const loaded = loadCertificateConfig(ca.env);
    if (loaded === null) throw new Error('config expected');
    config = loaded;
  });
  afterAll(async () => {
    await ca.close();
  });

  const lockedDown = (): boolean => ca.krlRevokes(ca.caPublicKeyFile);

  it('lockdown from a stale base keeps every serial of the current KRL; reconcile is refused unless locked down', async () => {
    const stale = join(ca.dir, 'stale-1');
    copyFileSync(ca.krlFile, stale);
    await publishKrl(config, [101n, 102n]);
    await expect(
      reconcileKrl(config, { baseFile: stale, collect: keep }),
    ).rejects.toThrow('not locked down');

    await lockdownKrl(config, stale);
    expect(lockedDown()).toBe(true);
    // API publication during lockdown only adds; the lockdown stays.
    expect(await publishKrl(config, [103n])).toBe('updated');
    expect(lockedDown()).toBe(true);

    const summary = await reconcileKrl(config, {
      baseFile: stale,
      collect: keep,
    });
    expect(summary.krlRanges).toBeGreaterThanOrEqual(1);
    expect(lockedDown()).toBe(false);
    // 101-103 survived (taken from the locked-down KRL), via publishKrl's
    // verify-first check: nothing missing.
    expect(await publishKrl(config, [101n, 102n, 103n])).toBe('verified');
  });

  it('a refusal or failure during reconcile leaves the locked-down KRL byte for byte', async () => {
    const stale = join(ca.dir, 'stale-2');
    copyFileSync(ca.krlFile, stale);
    await lockdownKrl(config);
    const locked = readFileSync(ca.krlFile);
    await expect(
      reconcileKrl(config, {
        baseFile: stale,
        collect: () => Promise.reject(new KrlRecoveryError('test refusal')),
      }),
    ).rejects.toThrow('test refusal');
    const corrupt = join(ca.dir, 'corrupt-base');
    writeFileSync(corrupt, 'not a KRL');
    await expect(
      reconcileKrl(config, { baseFile: corrupt, collect: keep }),
    ).rejects.toThrow();
    await expect(
      reconcileKrl(config, {
        baseFile: stale,
        includeFiles: [corrupt],
        collect: keep,
      }),
    ).rejects.toThrow('included KRL');
    expect(readFileSync(ca.krlFile).equals(locked)).toBe(true);
    expect(lockedDown()).toBe(true);
    await reconcileKrl(config, { baseFile: stale, collect: keep });
    expect(lockedDown()).toBe(false);
  });

  it('recovery takes the same KRL lock as the API', async () => {
    const holder = spawn(
      FLOCK_PATH,
      ['--exclusive', krlLockFile(config.krlFile), '/usr/bin/cat'],
      { stdio: ['pipe', 'pipe', 'ignore'] },
    );
    await new Promise<void>((resolve) => {
      holder.stdout.once('data', () => resolve());
      holder.stdin.write('x');
    });
    try {
      await expect(
        lockdownKrl(config, config.krlFile, { lockWaitSeconds: 1 }),
      ).rejects.toMatchObject({ stage: 'krl lock' });
      expect(lockedDown()).toBe(false);
    } finally {
      await new Promise<void>((resolve) => {
        holder.once('close', () => resolve());
        holder.stdin.end();
      });
    }
  }, 20_000);
});
