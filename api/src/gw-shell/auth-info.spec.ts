import {
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  chmodSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuthInfoError, parseAuthInfo, readUserCertificate } from './auth-info';

const BLOB = 'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t';
const LINE = `publickey ssh-ed25519-cert-v01@openssh.com ${BLOB}`;

describe('authenticated certificate identity (SSH_USER_AUTH)', () => {
  describe('parseAuthInfo', () => {
    it('accepts exactly one publickey certificate line', () => {
      const expected = `ssh-ed25519-cert-v01@openssh.com ${BLOB}`;
      expect(parseAuthInfo(`${LINE}\n`)).toBe(expected);
      expect(parseAuthInfo(LINE)).toBe(expected);
    });

    it.each([
      ['empty', ''],
      ['a plain key, not a certificate', 'publickey ssh-ed25519 AAAAC3Nz'],
      ['another method', `password ssh-ed25519-cert-v01@openssh.com ${BLOB}`],
      ['two lines', `${LINE}\n${LINE}\n`],
      ['extra field', `${LINE} comment`],
      ['an rsa certificate', 'publickey ssh-rsa-cert-v01@openssh.com AAAA'],
      ['leading space', ` ${LINE}`],
      ['an embedded newline attack', `${LINE}\npublickey x y`],
      ['non-base64', 'publickey ssh-ed25519-cert-v01@openssh.com !!!'],
    ])('refuses %s', (_name, text) => {
      expect(() => parseAuthInfo(text)).toThrow(AuthInfoError);
    });
  });

  describe('readUserCertificate', () => {
    let dir: string;
    const uid = process.getuid?.() ?? -1;

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), 'zt-authinfo-'));
    });
    afterEach(() => rmSync(dir, { recursive: true, force: true }));

    // The path pattern is /tmp/sshauth.*: the tests use a real file there.
    function authFile(content: string, mode = 0o600): string {
      const path = `/tmp/sshauth.${Math.random().toString(36).slice(2, 12).padEnd(10, 'x')}`;
      writeFileSync(path, content, { mode });
      chmodSync(path, mode);
      created.push(path);
      return path;
    }
    const created: string[] = [];
    afterEach(() => {
      for (const path of created.splice(0)) rmSync(path, { force: true });
    });

    it('reads the certificate from a private file owned by the caller', () => {
      const path = authFile(`${LINE}\n`);
      expect(readUserCertificate({ SSH_USER_AUTH: path }, uid)).toBe(
        `ssh-ed25519-cert-v01@openssh.com ${BLOB}`,
      );
    });

    it('fails closed without the variable (a forged environment is not enough)', () => {
      expect(() => readUserCertificate({}, uid)).toThrow(AuthInfoError);
    });

    it.each([
      '/etc/passwd',
      '/tmp/../etc/passwd',
      '/tmp/sshauth.',
      '/tmp/other.abcdefghij',
      '/home/user/.ssh/id_ed25519',
      'sshauth.abcdefghij',
      '/tmp/sshauth.abc def',
    ])('refuses the path %p', (path) => {
      expect(() => readUserCertificate({ SSH_USER_AUTH: path }, uid)).toThrow(
        AuthInfoError,
      );
    });

    it('refuses a file of another owner', () => {
      const path = authFile(`${LINE}\n`);
      expect(() =>
        readUserCertificate({ SSH_USER_AUTH: path }, uid + 1),
      ).toThrow(AuthInfoError);
    });

    it('refuses a file other users can read or write', () => {
      for (const mode of [0o644, 0o660, 0o606, 0o666]) {
        const path = authFile(`${LINE}\n`, mode);
        expect(() => readUserCertificate({ SSH_USER_AUTH: path }, uid)).toThrow(
          AuthInfoError,
        );
      }
    });

    it('refuses a symbolic link in place of the file', () => {
      const target = authFile(`${LINE}\n`);
      const link = `/tmp/sshauth.link${Math.random().toString(36).slice(2, 8)}`;
      symlinkSync(target, link);
      created.push(link);
      expect(() => readUserCertificate({ SSH_USER_AUTH: link }, uid)).toThrow(
        AuthInfoError,
      );
    });

    it('refuses an oversized or malformed file, and a missing one', () => {
      const big = authFile(`${LINE}${'A'.repeat(9_000)}\n`);
      expect(() => readUserCertificate({ SSH_USER_AUTH: big }, uid)).toThrow(
        AuthInfoError,
      );
      const bad = authFile('publickey ssh-ed25519 AAAA\n');
      expect(() => readUserCertificate({ SSH_USER_AUTH: bad }, uid)).toThrow(
        AuthInfoError,
      );
      expect(() =>
        readUserCertificate(
          { SSH_USER_AUTH: '/tmp/sshauth.doesnotexist' },
          uid,
        ),
      ).toThrow(AuthInfoError);
    });
  });
});
