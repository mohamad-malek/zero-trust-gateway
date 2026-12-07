/**
 * The authentication record: written by the PAM hook (record-main.ts), read
 * by the session stage. Real files and permission bits in a temporary
 * directory; the test user stands in for root as the required owner.
 */
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runRecordHook } from './record-main';
import {
  MAX_FUTURE_SKEW_MS,
  MAX_RECORD_AGE_MS,
  RECORD_DIRECTORY,
  SYSTEM_RECORD_STORE,
  readAuditContext,
  verifySessionRecord,
  type AuditContext,
  type RecordStore,
} from './session-record';

const CERT = 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ';
const OTHER = 'ssh-ed25519-cert-v01@openssh.com AAAAIG90aGVyLWNlcnRpZmljYXRl';
const AUDIT: AuditContext = { sessionId: '170', loginUid: '1002' };
const CLAIM = { username: 'alice', uid: '1002', certificate: CERT };
const OPEN = {
  PAM_TYPE: 'open_session',
  PAM_USER: 'alice',
  GW_PAM_UID: '1002',
  SSH_AUTH_INFO_0: `publickey ${CERT}\n`,
};
const CLOSE = { ...OPEN, PAM_TYPE: 'close_session', SSH_AUTH_INFO_0: '' };
const UID = process.getuid?.() ?? -1;

let work: string;
let store: RecordStore;
let file: string;

beforeEach(() => {
  work = mkdtempSync(join(tmpdir(), 'zt-record-'));
  const directory = join(work, 'gw-auth');
  mkdirSync(directory);
  chmodSync(directory, 0o2750);
  store = { directory, ownerUid: UID };
  file = join(directory, AUDIT.sessionId);
});

afterEach(() => {
  rmSync(work, { recursive: true, force: true });
});

const open = (env: Record<string, string | undefined> = OPEN): boolean =>
  runRecordHook(env, AUDIT, store);
const verify = (
  claim: typeof CLAIM = CLAIM,
  audit: AuditContext | null = AUDIT,
  now?: number,
): boolean => verifySessionRecord(claim, audit, store, now);

/** Replaces the record with arbitrary content and mode. */
function plant(content: string, mode = 0o440): void {
  rmSync(file, { force: true });
  writeFileSync(file, content);
  chmodSync(file, mode);
}

function validContent(): string {
  expect(open()).toBe(true);
  return readFileSync(file, 'latin1');
}

describe('record lifecycle', () => {
  it('open_session writes one 0440 record that the session stage accepts', () => {
    expect(open()).toBe(true);
    expect(readdirSync(store.directory)).toEqual(['170']);
    expect(statSync(file).mode & 0o7777).toBe(0o440);
    expect(statSync(file).gid).toBe(statSync(store.directory).gid);
    expect(readFileSync(file, 'latin1')).toBe(
      `gw-auth-record 1\n170\n1002\nalice\npublickey ${CERT}\n`,
    );
    expect(verify()).toBe(true);
  });

  it('keeps the first record (and its age) on identical duplicate calls', () => {
    expect(open()).toBe(true);
    const old = new Date(Date.now() - 20_000);
    utimesSync(file, old, old);
    const before = statSync(file);
    expect(open()).toBe(true);
    expect(open()).toBe(true);
    const after = statSync(file);
    expect(after.ino).toBe(before.ino);
    expect(after.mtimeMs).toBe(before.mtimeMs);
    expect(readdirSync(store.directory)).toEqual(['170']);
    expect(verify()).toBe(true);
  });

  it.each([
    ['another certificate', { SSH_AUTH_INFO_0: `publickey ${OTHER}\n` }],
    ['another account', { PAM_USER: 'bob' }],
    ['no authentication information', { SSH_AUTH_INFO_0: undefined }],
    ['a UID that is not the login UID', { GW_PAM_UID: '1003' }],
  ])(
    'rejects the session for good after a conflicting call: %s',
    (_name, over) => {
      expect(open()).toBe(true);
      expect(open({ ...OPEN, ...over })).toBe(false);
      expect(verify()).toBe(false);
      // The original call again does not bring the record back.
      expect(open()).toBe(false);
      expect(verify()).toBe(false);
      expect(readdirSync(store.directory)).toEqual(['170']);
    },
  );

  it('close_session removes the record and may be repeated', () => {
    expect(open()).toBe(true);
    expect(runRecordHook(CLOSE, AUDIT, store)).toBe(true);
    expect(verify()).toBe(false);
    expect(runRecordHook(CLOSE, AUDIT, store)).toBe(true);
    expect(readdirSync(store.directory)).toEqual([]);
  });

  it('close_session removes only its own audit session', () => {
    expect(open()).toBe(true);
    const other = { sessionId: '172', loginUid: '1002' };
    expect(runRecordHook(OPEN, other, store)).toBe(true);
    expect(runRecordHook(CLOSE, other, store)).toBe(true);
    expect(readdirSync(store.directory)).toEqual(['170']);
    expect(verify()).toBe(true);
  });

  it.each(['auth', 'account', 'password', '', undefined])(
    'ignores the PAM event %s',
    (type) => {
      expect(open({ ...OPEN, PAM_TYPE: type })).toBe(false);
      expect(readdirSync(store.directory)).toEqual([]);
    },
  );

  it('writes nothing without a kernel audit session', () => {
    expect(runRecordHook(OPEN, null, store)).toBe(false);
    expect(readdirSync(store.directory)).toEqual([]);
  });
});

describe('what the hook refuses to record', () => {
  it.each([
    ['empty information', { SSH_AUTH_INFO_0: '' }],
    ['a password login', { SSH_AUTH_INFO_0: 'password\n' }],
    ['a plain key', { SSH_AUTH_INFO_0: 'publickey ssh-ed25519 AAAA\n' }],
    [
      'two authentication methods',
      { SSH_AUTH_INFO_0: `publickey ${CERT}\npublickey ${CERT}\n` },
    ],
    ['root', { PAM_USER: 'root' }],
    ['a second-hop principal', { PAM_USER: 'hop2:alice' }],
    ['no account', { PAM_USER: undefined }],
    ['another account UID', { GW_PAM_UID: '0' }],
  ])('%s', (_name, over) => {
    expect(open({ ...OPEN, ...over })).toBe(false);
    expect(verify()).toBe(false);
  });
});

describe('what the session stage refuses', () => {
  it('a session without a record (direct sudo outside an SSH login)', () => {
    expect(verify()).toBe(false);
  });

  it("another audit session than the record's (copied certificate)", () => {
    expect(open()).toBe(true);
    expect(verify(CLAIM, { ...AUDIT, sessionId: '171' })).toBe(false);
  });

  it('a record moved under another session ID', () => {
    const content = validContent();
    file = join(store.directory, '171');
    plant(content);
    expect(verify(CLAIM, { ...AUDIT, sessionId: '171' })).toBe(false);
  });

  it.each([
    ['another certificate of the same account', { certificate: OTHER }],
    ['another account', { username: 'bob' }],
    ['a SUDO_UID that is not the login UID', { uid: '1003' }],
  ])('%s', (_name, over) => {
    expect(open()).toBe(true);
    expect(verify({ ...CLAIM, ...over })).toBe(false);
  });

  it('a login UID that differs from the record', () => {
    expect(open()).toBe(true);
    expect(
      verify({ ...CLAIM, uid: '1003' }, { ...AUDIT, loginUid: '1003' }),
    ).toBe(false);
  });

  it('a process without a kernel audit session', () => {
    expect(open()).toBe(true);
    expect(verify(CLAIM, null)).toBe(false);
  });

  it('a stale record, and one from the future', () => {
    expect(open()).toBe(true);
    const written = statSync(file).mtimeMs;
    expect(verify(CLAIM, AUDIT, written + MAX_RECORD_AGE_MS)).toBe(true);
    expect(verify(CLAIM, AUDIT, written + MAX_RECORD_AGE_MS + 1)).toBe(false);
    expect(verify(CLAIM, AUDIT, written - MAX_FUTURE_SKEW_MS - 1_000)).toBe(
      false,
    );
  });

  it.each([
    ['empty', () => ''],
    ['truncated', (c: string) => c.slice(0, -1)],
    ['followed by more data', (c: string) => `${c}extra\n`],
    ['with CRLF line ends', (c: string) => c.replace(/\n/g, '\r\n')],
    ['of another version', (c: string) => c.replace('record 1', 'record 2')],
    ['oversized', (c: string) => c + 'A'.repeat(9_000)],
  ])('a record that is %s', (_name, change) => {
    plant(change(validContent()));
    expect(verify()).toBe(false);
  });

  it.each([0o400, 0o444, 0o460, 0o640, 0o442, 0o2440])(
    'a record with mode %s',
    (mode) => {
      expect(open()).toBe(true);
      chmodSync(file, mode);
      expect(verify()).toBe(false);
    },
  );

  it('a record or directory not owned by root', () => {
    expect(open()).toBe(true);
    expect(
      verifySessionRecord(CLAIM, AUDIT, { ...store, ownerUid: UID + 1 }),
    ).toBe(false);
  });

  it('a symbolic link in place of the record, even to a valid one', () => {
    const content = validContent();
    const elsewhere = join(work, 'valid');
    writeFileSync(elsewhere, content);
    chmodSync(elsewhere, 0o440);
    unlinkSync(file);
    symlinkSync(elsewhere, file);
    expect(verify()).toBe(false);
  });

  it('a directory or a FIFO in place of the record (without blocking)', () => {
    mkdirSync(file, { mode: 0o440 });
    expect(verify()).toBe(false);
    rmSync(file, { recursive: true, force: true });
    execFileSync('/usr/bin/mkfifo', ['-m', '0440', file]);
    expect(verify()).toBe(false);
  });
});

describe('unsafe record directory', () => {
  it.each([0o2770, 0o2752, 0o777])('mode %s: no write, no accept', (mode) => {
    expect(open()).toBe(true);
    chmodSync(store.directory, mode);
    expect(verify()).toBe(false);
    expect(runRecordHook(OPEN, { ...AUDIT, sessionId: '9' }, store)).toBe(
      false,
    );
    expect(runRecordHook(CLOSE, AUDIT, store)).toBe(false);
    expect(readdirSync(store.directory)).toEqual(['170']);
  });

  it('a symbolic link to a directory is not the directory', () => {
    expect(open()).toBe(true);
    const link = join(work, 'link');
    symlinkSync(store.directory, link);
    const linked = { directory: link, ownerUid: UID };
    expect(verifySessionRecord(CLAIM, AUDIT, linked)).toBe(false);
    expect(runRecordHook(OPEN, { ...AUDIT, sessionId: '9' }, linked)).toBe(
      false,
    );
  });

  it('a missing directory', () => {
    const missing = { directory: join(work, 'none'), ownerUid: UID };
    expect(runRecordHook(OPEN, AUDIT, missing)).toBe(false);
    expect(verifySessionRecord(CLAIM, AUDIT, missing)).toBe(false);
  });

  it('a symbolic link planted at the record name is replaced, not followed', () => {
    const victim = join(work, 'victim');
    writeFileSync(victim, 'untouched');
    symlinkSync(victim, file);
    expect(open()).toBe(false);
    expect(readFileSync(victim, 'latin1')).toBe('untouched');
    expect(verify()).toBe(false);
  });
});

describe('fixed production values', () => {
  it('uses /run/gw-auth owned by root, with a short lifetime', () => {
    expect(SYSTEM_RECORD_STORE).toEqual({
      directory: RECORD_DIRECTORY,
      ownerUid: 0,
    });
    expect(RECORD_DIRECTORY).toBe('/run/gw-auth');
    expect(MAX_RECORD_AGE_MS).toBe(60_000);
  });
});

describe('kernel audit identity', () => {
  function proc(sessionId: string, loginUid: string): string {
    writeFileSync(join(work, 'sessionid'), sessionId);
    writeFileSync(join(work, 'loginuid'), loginUid);
    return work;
  }

  it('reads the two values the kernel exposes', () => {
    expect(readAuditContext(proc('170', '1002'))).toEqual(AUDIT);
    expect(readAuditContext(proc('170\n', '1002\n'))).toEqual(AUDIT);
  });

  it.each([
    ['unset session', '4294967295', '1002'],
    ['unset login UID', '170', '4294967295'],
    ['session 0', '0', '1002'],
    ['login UID 0 (root)', '170', '0'],
    ['a path', '../170', '1002'],
    ['empty', '', '1002'],
    ['out of range', '9999999999', '1002'],
  ])('refuses %s', (_name, sessionId, loginUid) => {
    expect(readAuditContext(proc(sessionId, loginUid))).toBeNull();
  });

  it('refuses a system without audit files', () => {
    expect(readAuditContext(join(work, 'nothing'))).toBeNull();
  });
});
