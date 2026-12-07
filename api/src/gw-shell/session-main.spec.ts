import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runRecordHook } from './record-main';
import {
  runSessionStage,
  sessionIdentity,
  type SessionStage,
} from './session-main';
import type { AuditContext, RecordStore } from './session-record';

const CERT = 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ';
const COPIED = 'ssh-ed25519-cert-v01@openssh.com AAAAIG90aGVyLWNlcnRpZmljYXRl';
const GOOD = { SUDO_USER: 'alice', SUDO_UID: '1001', GW_USER_CERT: CERT };

describe('session stage identity (what sudo provides)', () => {
  it('accepts the sudo-provided account and certificate', () => {
    expect(sessionIdentity(GOOD, 996)).toEqual({
      username: 'alice',
      uid: '1001',
      certificate: CERT,
    });
  });

  it('refuses root (the stage never runs as root)', () => {
    expect(sessionIdentity(GOOD, 0)).toBeNull();
  });

  it('refuses a direct run without sudo (no SUDO_USER / SUDO_UID)', () => {
    expect(sessionIdentity({ GW_USER_CERT: CERT }, 996)).toBeNull();
    expect(
      sessionIdentity({ GW_USER_CERT: CERT, SUDO_USER: 'alice' }, 996),
    ).toBeNull();
  });

  it.each([
    ['root', { SUDO_USER: 'root' }],
    ['the Ansible principal', { SUDO_USER: 'sna12-test' }],
    ['a second-hop principal', { SUDO_USER: 'hop2:alice' }],
    ['an uppercase name', { SUDO_USER: 'Alice' }],
    ['a name with a space', { SUDO_USER: 'alice bob' }],
    ['an empty name', { SUDO_USER: '' }],
    ['uid 0', { SUDO_UID: '0' }],
    ['a non-numeric uid', { SUDO_UID: '1001; id' }],
    ['no certificate', { GW_USER_CERT: undefined }],
    ['a non-certificate key', { GW_USER_CERT: 'ssh-ed25519 AAAA' }],
    ['a multi-line value', { GW_USER_CERT: `${CERT}\n${CERT}` }],
  ])('refuses %s', (_name, over) => {
    expect(sessionIdentity({ ...GOOD, ...over }, 996)).toBeNull();
  });
});

/**
 * The gate in front of everything the stage can do: `start` is the only path
 * to the configuration, the service token, the API and ssh.
 */
describe('session stage provenance gate', () => {
  const LOGIN: AuditContext = { sessionId: '170', loginUid: '1001' };
  const ENV = { ...GOOD, GW_TARGET: 'web01', TERM: 'xterm' };
  const FAILED = 'Session could not be started.\r\n';
  let work: string;
  let store: RecordStore;
  let output: string;
  let start: jest.Mock<ReturnType<SessionStage['start']>>;

  beforeEach(() => {
    work = mkdtempSync(join(tmpdir(), 'zt-stage-'));
    chmodSync(work, 0o2750);
    store = { directory: work, ownerUid: process.getuid?.() ?? -1 };
    output = '';
    start = jest.fn(() => Promise.resolve(0));
    // What sshd's hook records for a real login of alice with CERT.
    expect(
      runRecordHook(
        {
          PAM_TYPE: 'open_session',
          PAM_USER: 'alice',
          GW_PAM_UID: '1001',
          SSH_AUTH_INFO_0: `publickey ${CERT}\n`,
        },
        LOGIN,
        store,
      ),
    ).toBe(true);
  });

  afterEach(() => {
    rmSync(work, { recursive: true, force: true });
  });

  const run = (
    env: Record<string, string | undefined> = ENV,
    audit: AuditContext | null = LOGIN,
  ): Promise<number> =>
    runSessionStage({
      env,
      processUid: 996,
      audit,
      recordStore: store,
      stderr: { write: (text) => (output += text) },
      start,
    });

  it('starts the session for the authenticated login', async () => {
    await expect(run()).resolves.toBe(0);
    expect(start).toHaveBeenCalledWith(
      { target: 'web01', username: 'alice', certificate: CERT },
      'xterm',
    );
    expect(output).toBe('');
  });

  it.each([
    [
      'direct sudo from another login session of the same account',
      ENV,
      { sessionId: '171', loginUid: '1001' },
    ],
    [
      'direct sudo from an administrator session (other login UID)',
      ENV,
      { sessionId: '170', loginUid: '1000' },
    ],
    ['a process outside any login session', ENV, null],
    [
      'a copied certificate in a session authenticated with another one',
      { ...ENV, GW_USER_CERT: COPIED },
      LOGIN,
    ],
    [
      'another account claiming the record',
      { ...ENV, SUDO_USER: 'bob' },
      LOGIN,
    ],
  ])('refuses before the token, API or ssh: %s', async (_name, env, audit) => {
    await expect(run(env, audit)).resolves.toBe(1);
    expect(start).not.toHaveBeenCalled();
    expect(output).toBe(FAILED);
  });

  it('takes nothing about the record from the environment', async () => {
    // Forged metadata: none of these can point the stage elsewhere.
    const forged = {
      ...ENV,
      GW_USER_CERT: COPIED,
      SSH_USER_AUTH: '/tmp/sshauth.FORGED1234',
      SSH_AUTH_INFO_0: `publickey ${COPIED}\n`,
      PAM_USER: 'alice',
      GW_AUTH_DIR: '/tmp',
    };
    await expect(run(forged)).resolves.toBe(1);
    expect(start).not.toHaveBeenCalled();
  });

  it('refuses after the login session was closed', async () => {
    runRecordHook({ PAM_TYPE: 'close_session' }, LOGIN, store);
    await expect(run()).resolves.toBe(1);
    expect(start).not.toHaveBeenCalled();
  });

  it('still validates the target, without starting anything', async () => {
    await expect(run({ ...ENV, GW_TARGET: 'web01; id' })).resolves.toBe(2);
    expect(start).not.toHaveBeenCalled();
  });
});
