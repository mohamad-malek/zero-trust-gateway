/**
 * The root-owned record of what sshd authenticated, one per audit session.
 *
 * Why: the session stage is started through sudo by the connecting account,
 * which also chooses the environment it passes (GW_USER_CERT). Neither that
 * nor sshd's SSH_USER_AUTH file (owned by the user) proves that the caller
 * authenticated with the certificate's private key: a certificate is public
 * and can be copied. This record is the proof the user cannot produce.
 *
 *   writer  a PAM session hook run by sshd as root (record-main.ts), with
 *           the authentication information sshd itself put into the PAM
 *           environment (SSH_AUTH_INFO_0, ExposeAuthInfo yes);
 *   reader  the session stage (session-main.ts), as the service account.
 *
 * Key and content: the file is named by the kernel audit session ID
 * (/proc/self/sessionid) and holds that ID, the login UID
 * (/proc/self/loginuid), the account name and the authenticated certificate.
 * The kernel sets both IDs at login (pam_loginuid); an unprivileged process
 * cannot change them, and they are inherited by every child, through sudo
 * too. Audit session IDs are not reused until a reboot, which also empties
 * /run.
 *
 * What this does NOT do: it binds to the login session, not to one process.
 * Any process of the same audit session can use that session's certificate,
 * and only that one, while the record is fresh.
 *
 * Rules (everything fails closed):
 *   - the directory is a real directory owned by root and not writable by
 *     group or others; production mode 2750 root:gwshell, so the files get
 *     the service account's group and users can neither read nor list them;
 *   - a record is a regular file owned by root, mode exactly 0440, opened
 *     without following links;
 *   - it is created atomically and never overwritten by a second hook call:
 *     an identical call keeps the first record (and its age); a call with
 *     different or unusable data replaces it with a rejection mark that
 *     stays until the session is closed;
 *   - it is accepted only for MAX_RECORD_AGE_MS after it was written (the
 *     forced command runs immediately after login), which bounds a record
 *     left behind when the close hook did not run;
 *   - it is compared as a whole with the expected text; nothing is parsed
 *     leniently.
 */
import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';

export const RECORD_DIRECTORY = '/run/gw-auth';
export const RECORD_MODE = 0o440;
export const MAX_RECORD_AGE_MS = 60_000;
/** Same machine, same clock: only timestamp granularity is tolerated. */
export const MAX_FUTURE_SKEW_MS = 5_000;

const MAX_RECORD_BYTES = 8_192;
const HEADER = 'gw-auth-record 1';
const REJECTED = 'gw-auth-record rejected\n';
/** (u32)-1: the kernel's "no audit session / no login UID". */
const UNSET_ID = 4_294_967_295;

export interface RecordStore {
  readonly directory: string;
  /** Required owner of the directory and the records (root). */
  readonly ownerUid: number;
}

export const SYSTEM_RECORD_STORE: RecordStore = Object.freeze({
  directory: RECORD_DIRECTORY,
  ownerUid: 0,
});

/** The kernel's login identity of a process (decimal strings). */
export interface AuditContext {
  readonly sessionId: string;
  readonly loginUid: string;
}

export interface Authentication {
  readonly username: string;
  /** "ssh-ed25519-cert-v01@openssh.com <base64>" */
  readonly certificate: string;
}

function readId(file: string): string | null {
  const value = readFileSync(file, 'latin1').replace(/\n$/, '');
  return /^[1-9][0-9]{0,9}$/.test(value) && Number(value) < UNSET_ID
    ? value
    : null;
}

/** This process's audit session and login UID, or null if either is unset. */
export function readAuditContext(
  procDirectory = '/proc/self',
): AuditContext | null {
  try {
    const sessionId = readId(join(procDirectory, 'sessionid'));
    const loginUid = readId(join(procDirectory, 'loginuid'));
    return sessionId === null || loginUid === null
      ? null
      : { sessionId, loginUid };
  } catch {
    return null;
  }
}

function formatRecord(audit: AuditContext, auth: Authentication): string {
  return [
    HEADER,
    audit.sessionId,
    audit.loginUid,
    auth.username,
    `publickey ${auth.certificate}`,
    '',
  ].join('\n');
}

function isSafeDirectory(store: RecordStore): boolean {
  try {
    const info = lstatSync(store.directory);
    return (
      info.isDirectory() &&
      info.uid === store.ownerUid &&
      (info.mode & 0o022) === 0
    );
  } catch {
    return false;
  }
}

function readRecord(
  file: string,
  ownerUid: number,
): { readonly content: string; readonly writtenAtMs: number } | null {
  let fd: number | null = null;
  try {
    // O_NONBLOCK: a FIFO in place of the record must not block the reader.
    fd = openSync(
      file,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.uid !== ownerUid ||
      (info.mode & 0o7777) !== RECORD_MODE ||
      info.size > MAX_RECORD_BYTES
    ) {
      return null;
    }
    return {
      content: readFileSync(fd, 'latin1'),
      writtenAtMs: info.mtimeMs,
    };
  } catch {
    return null;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

/** A new private file in the record directory with the final mode. */
function writeTemporary(
  store: RecordStore,
  sessionId: string,
  content: string,
): string {
  const path = join(
    store.directory,
    `.tmp-${sessionId}-${randomBytes(8).toString('hex')}`,
  );
  const fd = openSync(
    path,
    constants.O_WRONLY |
      constants.O_CREAT |
      constants.O_EXCL |
      constants.O_NOFOLLOW,
    0o600,
  );
  try {
    writeFileSync(fd, content, 'latin1');
    fchmodSync(fd, RECORD_MODE);
  } finally {
    closeSync(fd);
  }
  return path;
}

/** Replaces whatever is at the session's name with the rejection mark. */
function markRejected(store: RecordStore, sessionId: string): void {
  const temporary = writeTemporary(store, sessionId, REJECTED);
  try {
    renameSync(temporary, join(store.directory, sessionId));
  } finally {
    rmSync(temporary, { force: true });
  }
}

/**
 * Records an authentication for this audit session. `auth` is null when the
 * hook could not establish one, which rejects the session. True only if the
 * session now has exactly this record.
 */
export function writeSessionRecord(
  audit: AuditContext,
  auth: Authentication | null,
  store: RecordStore = SYSTEM_RECORD_STORE,
): boolean {
  if (!isSafeDirectory(store)) {
    return false;
  }
  if (auth === null) {
    markRejected(store, audit.sessionId);
    return false;
  }
  const file = join(store.directory, audit.sessionId);
  const content = formatRecord(audit, auth);
  const temporary = writeTemporary(store, audit.sessionId, content);
  try {
    // link, not rename: it fails instead of replacing an existing record.
    linkSync(temporary, file);
    return true;
  } catch (error: unknown) {
    if ((error as { code?: unknown }).code !== 'EEXIST') {
      throw error;
    }
  } finally {
    rmSync(temporary, { force: true });
  }
  if (readRecord(file, store.ownerUid)?.content === content) {
    return true;
  }
  markRejected(store, audit.sessionId);
  return false;
}

/** Removes the session's record (close of the PAM session). Repeatable. */
export function removeSessionRecord(
  audit: AuditContext,
  store: RecordStore = SYSTEM_RECORD_STORE,
): boolean {
  if (!isSafeDirectory(store)) {
    return false;
  }
  try {
    unlinkSync(join(store.directory, audit.sessionId));
  } catch (error: unknown) {
    return (error as { code?: unknown }).code === 'ENOENT';
  }
  return true;
}

/**
 * True only if sshd authenticated exactly this certificate for exactly this
 * account in the caller's own audit session, a moment ago.
 */
export function verifySessionRecord(
  claim: Authentication & { readonly uid: string },
  audit: AuditContext | null,
  store: RecordStore = SYSTEM_RECORD_STORE,
  nowMs: number = Date.now(),
): boolean {
  if (
    audit === null ||
    audit.loginUid !== claim.uid ||
    !isSafeDirectory(store)
  ) {
    return false;
  }
  const record = readRecord(
    join(store.directory, audit.sessionId),
    store.ownerUid,
  );
  if (record === null) {
    return false;
  }
  const age = nowMs - record.writtenAtMs;
  return (
    age <= MAX_RECORD_AGE_MS &&
    age >= -MAX_FUTURE_SKEW_MS &&
    record.content === formatRecord(audit, claim)
  );
}
