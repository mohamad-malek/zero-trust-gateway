/**
 * A failed directory fsync after the KRL rename is REPORTED (stage
 * 'krl sync'), never swallowed: the caller then treats the revocation as
 * "not published" and a repeated revocation verifies the KRL again.
 *
 * Real OpenSSH and a temporary test CA; only fs.promises.open is wrapped so
 * that fsync of the KRL directory fails (the file system cannot be made to
 * fail fsync on demand).
 */
import { copyFileSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import type * as FsPromises from 'node:fs/promises';
import { startTestCa, type TestCa } from '../../test/support/ssh-test-ca';
import {
  loadCertificateConfig,
  type CertificateConfig,
} from './certificate-config';
import {
  krlLockFile,
  lockdownKrl,
  publishKrl,
  reconcileKrl,
} from './ssh-keygen';

let failDirectorySync: string | undefined;
/** Per directory fsync, in order: true = fail. Used when defined. */
let dirSyncPlan: boolean[] | undefined;
let dirSyncs = 0;

jest.mock('node:fs/promises', () => {
  const actual = jest.requireActual<typeof FsPromises>('node:fs/promises');
  return {
    ...actual,
    open: async (...args: Parameters<typeof actual.open>) => {
      const handle = await actual.open(...args);
      if (failDirectorySync !== undefined && args[0] === failDirectorySync) {
        const fail = dirSyncPlan === undefined || dirSyncPlan.shift() === true;
        dirSyncs += 1;
        if (fail) {
          handle.sync = () =>
            Promise.reject(Object.assign(new Error('EIO'), { code: 'EIO' }));
        }
      }
      return handle;
    },
  };
});

describe('publishKrl directory fsync failure (real OpenSSH)', () => {
  let ca: TestCa;
  let config: CertificateConfig;

  beforeAll(async () => {
    ca = await startTestCa({ addKey: false });
    const loaded = loadCertificateConfig(ca.env);
    if (loaded === null) throw new Error('config expected');
    config = loaded;
    // A trusted (pre-incident) copy of the KRL, used as the recovery base.
    copyFileSync(config.krlFile, `${config.krlFile}.trusted`);
  });
  afterAll(async () => {
    await ca.close();
  });
  afterEach(() => {
    failDirectorySync = undefined;
    dirSyncPlan = undefined;
    dirSyncs = 0;
  });

  const lockedDown = (): boolean => ca.krlRevokes(ca.caPublicKeyFile);
  const none = (): Promise<readonly bigint[]> => Promise.resolve([]);

  it('after an update and after a verify-only call, the failure is thrown, and the lock is released', async () => {
    failDirectorySync = dirname(config.krlFile);
    await expect(publishKrl(config, [77n])).rejects.toMatchObject({
      stage: 'krl sync',
    });
    // Verify-only path (77 is already listed): still reported.
    await expect(publishKrl(config, [77n])).rejects.toMatchObject({
      stage: 'krl sync',
    });
    failDirectorySync = undefined;
    // A later call succeeds (lock released, KRL lists the serial).
    expect(await publishKrl(config, [77n])).toBe('verified');
    expect(krlLockFile(config.krlFile)).toBe(`${config.krlFile}.lock`);
  });

  it('recovery lockdown: a directory fsync failure is reported, and the lockdown is in place', async () => {
    failDirectorySync = dirname(config.krlFile);
    await expect(lockdownKrl(config)).rejects.toMatchObject({
      stage: 'krl dir sync',
    });
    expect(lockedDown()).toBe(true);
    failDirectorySync = undefined;
    await lockdownKrl(config);
    expect(lockedDown()).toBe(true);
  });

  it('recovery reconcile: fsync fails after the reconciled KRL was renamed -> the complete lockdown KRL is put back; certificates stay refused', async () => {
    const base = `${config.krlFile}.base`;
    await writeFile(base, await readFile(`${config.krlFile}.trusted`));
    await lockdownKrl(config);
    expect(lockedDown()).toBe(true);
    // 1st directory fsync (locked complete KRL) succeeds, 2nd (unlocked)
    // fails, 3rd (re-lock) succeeds.
    failDirectorySync = dirname(config.krlFile);
    dirSyncPlan = [false, true, false];
    await expect(
      reconcileKrl(config, {
        baseFile: base,
        collect: () => Promise.resolve([77n]),
      }),
    ).rejects.toThrow('lockdown KRL was put back');
    expect(dirSyncs).toBe(3);
    expect(lockedDown()).toBe(true);
    // The restored lockdown already holds the complete content.
    failDirectorySync = undefined;
    dirSyncPlan = undefined;
    await reconcileKrl(config, { baseFile: base, collect: none });
    expect(lockedDown()).toBe(false);
    expect(await publishKrl(config, [77n])).toBe('verified');
  });

  it('recovery reconcile: if the re-lock also fails, the error says so; a failure BEFORE the unlock leaves the lockdown', async () => {
    const base = `${config.krlFile}.base`;
    await lockdownKrl(config);
    failDirectorySync = dirname(config.krlFile);
    dirSyncPlan = [false, true, true];
    await expect(
      reconcileKrl(config, { baseFile: base, collect: none }),
    ).rejects.toThrow('could not be restored durably');
    // The re-lock rename itself happened: sshd reads the lockdown KRL.
    expect(lockedDown()).toBe(true);

    failDirectorySync = undefined;
    dirSyncPlan = undefined;
    await lockdownKrl(config);
    // The first (locked) install fails its directory fsync: the unlock is
    // never attempted.
    failDirectorySync = dirname(config.krlFile);
    dirSyncPlan = [true];
    dirSyncs = 0;
    await expect(
      reconcileKrl(config, { baseFile: base, collect: none }),
    ).rejects.toMatchObject({ stage: 'krl dir sync' });
    expect(dirSyncs).toBe(1);
    expect(lockedDown()).toBe(true);
  });
});
