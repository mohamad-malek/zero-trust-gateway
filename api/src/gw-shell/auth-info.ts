/**
 * The authenticated certificate identity, from sshd's own metadata.
 *
 * sshd runs with `ExposeAuthInfo yes`. After it has verified the client's
 * signature, the CA signature, the principals and the revocation list, it
 * writes the credential it accepted to a private temporary file and sets
 * SSH_USER_AUTH to that file's path in the session environment. The client
 * cannot set this variable at login (sshd sets it; AcceptEnv is not used).
 * Nothing from the access request or the command line is used to identify
 * the caller.
 *
 * This is NOT proof by itself: the file belongs to the session's account, and
 * any code of that account can write one and set the variable. The proof is
 * the root-owned session record, which the session stage compares with the
 * certificate found here (session-record.ts).
 *
 * Defence in depth: the file must be a regular file at an sshd-style path,
 * opened without following links, owned by the current user, not accessible
 * to anyone else, and small; it must hold exactly one line, a "publickey"
 * line with an ssh-ed25519 certificate. The API then verifies that
 * certificate's CA signature itself and binds it to the database.
 *
 * The file location and format are those of OpenSSH 8 to 10; they must be
 * confirmed against the real sshd at integration (Gate G). Anything that
 * does not match fails closed.
 */
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';

export class AuthInfoError extends Error {
  constructor() {
    super('no authenticated certificate available');
    this.name = 'AuthInfoError';
  }
}

const MAX_AUTH_INFO_BYTES = 8_192;
const AUTH_INFO_PATH = /^\/(?:tmp|var\/tmp)\/sshauth\.[A-Za-z0-9]{6,32}$/;
const CERTIFICATE_LINE =
  /^publickey ssh-ed25519-cert-v01@openssh\.com ([A-Za-z0-9+/]{1,4000}={0,2})$/;

/** "ssh-ed25519-cert-v01@openssh.com <base64>" from the file's text. */
export function parseAuthInfo(text: string): string {
  const lines = text.split('\n');
  if (lines.at(-1) === '') {
    lines.pop();
  }
  const encoded =
    lines.length === 1 ? CERTIFICATE_LINE.exec(lines[0] ?? '')?.[1] : undefined;
  if (encoded === undefined) {
    throw new AuthInfoError();
  }
  return `ssh-ed25519-cert-v01@openssh.com ${encoded}`;
}

export function readUserCertificate(
  env: Readonly<Record<string, string | undefined>>,
  uid: number = process.getuid?.() ?? -1,
): string {
  const path = env['SSH_USER_AUTH'];
  if (path === undefined || !AUTH_INFO_PATH.test(path)) {
    throw new AuthInfoError();
  }
  let fd: number | null = null;
  try {
    // O_NOFOLLOW: a symbolic link in place of the file is refused.
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.uid !== uid ||
      (info.mode & 0o077) !== 0 ||
      info.size > MAX_AUTH_INFO_BYTES
    ) {
      throw new AuthInfoError();
    }
    const buffer = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < buffer.length) {
      const read = readSync(fd, buffer, offset, buffer.length - offset, null);
      if (read === 0) break;
      offset += read;
    }
    return parseAuthInfo(buffer.subarray(0, offset).toString('latin1'));
  } catch {
    throw new AuthInfoError();
  } finally {
    if (fd !== null) {
      closeSync(fd);
    }
  }
}
