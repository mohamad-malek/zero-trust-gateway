/**
 * Signing and KRL publication with the REAL OpenSSH ssh-keygen and a REAL
 * ssh-agent holding a temporary, passphrase-protected test CA
 * (test/support/ssh-test-ca.ts). No lab key, CA or agent is used.
 *
 * These are KRL query tests (ssh-keygen -Q), not SSH login tests: no sshd
 * runs here.
 */
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  SSH_KEYGEN,
  startTestCa,
  type TestCa,
} from '../../test/support/ssh-test-ca';
import {
  loadCertificateConfig,
  type CertificateConfig,
} from './certificate-config';
import { certificateValidity } from './certificate-profile';
import {
  FLOCK_PATH,
  krlLockFile,
  publishKrl,
  runSshKeygen,
  signCertificate,
  SshKeygenError,
  type SignRequest,
} from './ssh-keygen';
import { parseEd25519PublicKey } from './ssh-public-key';

const KEY_ID = '0b8e0f53-1111-4111-8111-111111111111';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Another process holds the KRL lock (flock(1) running cat). Resolves once
 * the lock is held: cat only starts, and echoes the byte, after flock has
 * the lock. release() ends cat, which releases the lock.
 */
async function holdKrlLock(
  lockFile: string,
): Promise<{ release(): Promise<void> }> {
  const child = spawn(FLOCK_PATH, ['--exclusive', lockFile, '/usr/bin/cat'], {
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  await new Promise<void>((resolve, reject) => {
    child.stdout.once('data', () => resolve());
    child.once('error', reject);
    child.stdin.write('x');
  });
  return {
    release: () =>
      new Promise<void>((resolve) => {
        child.once('close', () => resolve());
        child.stdin.end();
      }),
  };
}

/** Whether another process could take the KRL lock right now. */
function lockIsFree(lockFile: string): boolean {
  return (
    spawnSync(FLOCK_PATH, ['--exclusive', '--nonblock', lockFile, '/bin/true'])
      .status === 0
  );
}

describe('ssh-keygen signing and KRL (real OpenSSH, temporary test CA)', () => {
  let ca: TestCa;
  let config: CertificateConfig;
  let work: string;
  const savedTmp = process.env['TMPDIR'];

  beforeAll(async () => {
    ca = await startTestCa();
    const loaded = loadCertificateConfig(ca.env);
    if (loaded === null) throw new Error('config expected');
    config = loaded;
    // Private TMPDIR so the test can prove temporary files are removed.
    work = mkdtempSync(join(tmpdir(), 'zt-keygen-spec-'));
    process.env['TMPDIR'] = work;
  });

  afterAll(async () => {
    if (savedTmp === undefined) delete process.env['TMPDIR'];
    else process.env['TMPDIR'] = savedTmp;
    rmSync(work, { recursive: true, force: true });
    await ca.close();
  });

  function request(
    name: string,
    serial: bigint,
    minutes = 60,
  ): SignRequest & { files: { publicFile: string } } {
    const files = ca.newClientKey(name);
    const now = new Date();
    const validity = certificateValidity({
      now,
      decidedAt: now,
      approvedMinutes: minutes,
      currentMinutes: minutes,
    });
    if (validity === null) throw new Error('validity expected');
    return {
      subject: parseEd25519PublicKey(files.line),
      serial,
      keyId: KEY_ID,
      principal: 'alice',
      validity,
      files,
    };
  }

  function saveCert(name: string, line: string): string {
    const file = join(ca.dir, `${name}-cert.pub`);
    writeFileSync(file, `${line}\n`);
    return file;
  }

  it('signs through the agent; ssh-keygen -L shows exactly the server profile', async () => {
    const req = request('client1', 9_007_199_254_740_993n);
    const line = await signCertificate(config, req);
    const file = saveCert('client1', line);
    const text = ca.describe(file);
    expect(text).toContain(
      'Type: ssh-ed25519-cert-v01@openssh.com user certificate',
    );
    expect(text).toContain(`Signing CA: ED25519 ${config.ca.fingerprint}`);
    expect(text).toContain(`Key ID: "${KEY_ID}"`);
    expect(text).toContain('Serial: 9007199254740993');
    expect(text).toMatch(
      /Principals: \n\s+alice\n\s+Critical Options: \n\s+force-command \/opt\/gw\/bin\/gw-shell\n\s+Extensions: \n\s+permit-pty\n/,
    );
    const from = req.validity.validFrom.toISOString().slice(0, 19);
    const to = req.validity.validUntil.toISOString().slice(0, 19);
    expect(text).toContain(`Valid: from ${from} to ${to}`);
    // Bound to the submitted key: same fingerprint as the client's .pub.
    expect(ca.fingerprint(file)).toBe(ca.fingerprint(req.files.publicFile));
    expect(ca.fingerprint(file)).toBe(req.subject.fingerprint);
    expect(readdirSync(work)).toEqual([]);
  });

  it('refuses unsafe arguments before running anything', async () => {
    const req = request('client2', 5n);
    for (const bad of [
      { ...req, keyId: '-O' },
      { ...req, principal: 'root' },
      { ...req, principal: '-n' },
      { ...req, serial: 0n },
      { ...req, serial: 1n << 63n },
    ]) {
      await expect(signCertificate(config, bad)).rejects.toThrow(
        SshKeygenError,
      );
    }
  });

  it('fails closed when the agent does not hold the CA key or is absent', async () => {
    const empty = await startTestCa({ addKey: false });
    try {
      const noKey = { ...config, agentSocket: empty.agentSocket };
      await expect(
        signCertificate(noKey, request('client3', 6n)),
      ).rejects.toThrow(SshKeygenError);
      const noAgent = {
        ...config,
        agentSocket: join(empty.dir, 'missing.sock'),
      };
      await expect(
        signCertificate(noAgent, request('client4', 7n)),
      ).rejects.toThrow(SshKeygenError);
    } finally {
      await empty.close();
    }
    expect(readdirSync(work)).toEqual([]);
  });

  it('KRL: revoked serial is REVOKED, others stay ok, earlier entries are preserved', async () => {
    const a = saveCert(
      'ka',
      await signCertificate(config, request('ka', 1001n)),
    );
    const b = saveCert(
      'kb',
      await signCertificate(config, request('kb', 1002n)),
    );
    const c = saveCert(
      'kc',
      await signCertificate(config, request('kc', 1003n)),
    );
    expect([ca.krlRevokes(a), ca.krlRevokes(b), ca.krlRevokes(c)]).toEqual([
      false,
      false,
      false,
    ]);

    await publishKrl(config, [1001n]);
    expect([ca.krlRevokes(a), ca.krlRevokes(b), ca.krlRevokes(c)]).toEqual([
      true,
      false,
      false,
    ]);

    // Only 1003 passed this time: 1001 must still be revoked (merge mode).
    await publishKrl(config, [1003n]);
    expect([ca.krlRevokes(a), ca.krlRevokes(b), ca.krlRevokes(c)]).toEqual([
      true,
      false,
      true,
    ]);

    // No staged files left next to the KRL, nothing left in TMPDIR.
    expect(readdirSync(ca.dir).filter((f) => f.includes('.tmp'))).toEqual([]);
    expect(readdirSync(work)).toEqual([]);
  });

  it('KRL: a missing or corrupt KRL fails closed and is never replaced', async () => {
    const missing = { ...config, krlFile: join(ca.dir, 'no-such-krl') };
    await expect(publishKrl(missing, [5n])).rejects.toMatchObject({
      stage: 'krl read',
    });
    expect(readdirSync(ca.dir)).not.toContain('no-such-krl');

    const corruptFile = join(ca.dir, 'corrupt-krl');
    writeFileSync(corruptFile, 'not a KRL');
    await expect(
      publishKrl({ ...config, krlFile: corruptFile }, [5n]),
    ).rejects.toMatchObject({ stage: 'krl list' });
    expect(readFileSync(corruptFile, 'utf8')).toBe('not a KRL');
    // An empty file is not a KRL either: it is not "repaired" into one.
    const emptyFile = join(ca.dir, 'empty-krl');
    writeFileSync(emptyFile, '');
    await expect(
      publishKrl({ ...config, krlFile: emptyFile }, [5n]),
    ).rejects.toThrow(SshKeygenError);
    expect(readFileSync(emptyFile).length).toBe(0);
    expect(readdirSync(ca.dir).filter((f) => f.includes('.tmp'))).toEqual([]);
    await expect(publishKrl(config, [])).rejects.toThrow(SshKeygenError);
    // The lock is released on every failure path.
    expect(lockIsFree(krlLockFile(corruptFile))).toBe(true);
  });

  it('KRL: verify first; a KRL that already lists every serial is not rewritten', async () => {
    await publishKrl(config, [3001n]);
    const before = statSync(config.krlFile);
    const bytes = readFileSync(config.krlFile);
    expect(await publishKrl(config, [3001n])).toBe('verified');
    const after = statSync(config.krlFile);
    expect(after.ino).toBe(before.ino);
    expect(readFileSync(config.krlFile).equals(bytes)).toBe(true);
  });

  it('KRL: a stale KRL (older copy restored) is repaired from the serial list', async () => {
    const cert = saveCert(
      'stale',
      await signCertificate(config, request('stale', 3101n)),
    );
    const old = join(ca.dir, 'krl-before');
    copyFileSync(config.krlFile, old);
    expect(await publishKrl(config, [3101n])).toBe('updated');
    expect(ca.krlRevokes(cert)).toBe(true);
    // Someone restores the old KRL: the revocation is lost from the file.
    copyFileSync(old, config.krlFile);
    expect(ca.krlRevokes(cert)).toBe(false);
    // The next publication with the database's revoked serials repairs it.
    expect(await publishKrl(config, [1001n, 3101n])).toBe('updated');
    expect(ca.krlRevokes(cert)).toBe(true);
  });

  it('KRL lock: two concurrent writers wait for the lock, then each reads the KRL left by the previous holder (no lost update)', async () => {
    const files: string[] = [];
    for (const serial of [4001n, 4002n, 4003n]) {
      files.push(
        saveCert(
          `w${serial}`,
          await signCertificate(config, request(`w${serial}`, serial)),
        ),
      );
    }
    const lockFile = krlLockFile(config.krlFile);
    const holder = await holdKrlLock(lockFile);
    let writers: Promise<unknown>[] | undefined;
    try {
      const before = readFileSync(config.krlFile);

      let settled = 0;
      writers = [publishKrl(config, [4001n]), publishKrl(config, [4002n])];
      writers.forEach(
        (w) => void w.finally(() => (settled += 1)).catch(() => 0),
      );

      // While another process holds the lock, neither writer can read, write
      // or rename anything.
      await sleep(700);
      expect(settled).toBe(0);
      expect(readFileSync(config.krlFile).equals(before)).toBe(true);

      // The holder publishes its own revocation (4003) before releasing, as
      // a writer that finished first would. A writer that had read the KRL
      // before taking the lock would now overwrite (undo) 4003.
      const spec = join(ca.dir, 'holder.spec');
      writeFileSync(spec, 'serial: 4003\n');
      execFileSync(
        SSH_KEYGEN,
        [
          '-q',
          '-k',
          '-u',
          '-f',
          config.krlFile,
          '-s',
          ca.caPublicKeyFile,
          spec,
        ],
        { env: { LC_ALL: 'C', PATH: '/usr/bin:/bin' }, stdio: 'ignore' },
      );
    } finally {
      await holder.release();
    }

    expect(await Promise.all(writers ?? [])).toEqual(['updated', 'updated']);
    expect(files.map((f) => ca.krlRevokes(f))).toEqual([true, true, true]);
    expect(lockIsFree(lockFile)).toBe(true);
    // The lock file stays (never removed or renamed), private to the API.
    expect(statSync(lockFile).mode & 0o777).toBe(0o600);
    expect(readdirSync(ca.dir).filter((f) => f.includes('.tmp'))).toEqual([]);
  }, 20_000);

  it('KRL lock: a writer that cannot get the lock in time fails closed and changes nothing', async () => {
    const holder = await holdKrlLock(krlLockFile(config.krlFile));
    const before = readFileSync(config.krlFile);
    try {
      await expect(
        publishKrl(config, [4101n], { lockWaitSeconds: 1 }),
      ).rejects.toMatchObject({ stage: 'krl lock' });
      expect(readFileSync(config.krlFile).equals(before)).toBe(true);
    } finally {
      await holder.release();
    }
    expect(await publishKrl(config, [4101n])).toBe('updated');
  }, 20_000);

  describe('subprocess isolation (fake executable)', () => {
    let fakeDir: string;
    beforeAll(() => {
      fakeDir = mkdtempSync(join(ca.dir, 'fake-'));
    });

    function script(name: string, body: string): string {
      const file = join(fakeDir, name);
      writeFileSync(file, `#!/bin/sh\n${body}\n`);
      chmodSync(file, 0o700);
      return file;
    }

    it("does not pass the API's environment (secrets) to ssh-keygen", async () => {
      const out = join(fakeDir, 'env.txt');
      const fake = script('dump-env', `/usr/bin/env > '${out}'`);
      process.env['ZT_SENTINEL_SECRET'] = 'must-not-leak';
      try {
        await expect(
          signCertificate(
            { ...config, sshKeygenPath: fake },
            request('client5', 8n),
          ),
        ).rejects.toThrow(SshKeygenError);
      } finally {
        delete process.env['ZT_SENTINEL_SECRET'];
      }
      const env = readFileSync(out, 'utf8');
      expect(env).not.toContain('must-not-leak');
      expect(env).toContain(`SSH_AUTH_SOCK=${config.agentSocket}`);
      expect(env).not.toMatch(/^(DB_|AUTH_|LDAP_)/m);
    });

    it('kills a hung process at the timeout and caps output', async () => {
      const hang = script('hang', 'exec /bin/sleep 30');
      const started = Date.now();
      await expect(runSshKeygen(hang, [], {}, 200)).rejects.toThrow(
        'ssh-keygen timeout failed',
      );
      expect(Date.now() - started).toBeLessThan(5_000);
      const flood = script('flood', 'exec /usr/bin/yes');
      await expect(runSshKeygen(flood, [], {}, 5_000)).rejects.toThrow(
        'ssh-keygen output limit failed',
      );
    });
  });
});
