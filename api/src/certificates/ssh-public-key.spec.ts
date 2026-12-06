import { generateKeyPairSync } from 'node:crypto';
import {
  MAX_PUBLIC_KEY_LENGTH,
  parseEd25519PublicKey,
  PublicKeyFormatError,
  sshFingerprint,
} from './ssh-public-key';

function sshString(value: Buffer | string): Buffer {
  const data = typeof value === 'string' ? Buffer.from(value) : value;
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  return Buffer.concat([length, data]);
}

function ed25519Blob(raw: Buffer): Buffer {
  return Buffer.concat([sshString('ssh-ed25519'), sshString(raw)]);
}

function newRawKey(): Buffer {
  const { publicKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' });
  return Buffer.from(jwk.x ?? '', 'base64url');
}

function line(raw = newRawKey(), comment = ''): string {
  return `ssh-ed25519 ${ed25519Blob(raw).toString('base64')}${comment}`;
}

function rejects(input: unknown): void {
  expect(() => parseEd25519PublicKey(input)).toThrow(PublicKeyFormatError);
}

describe('parseEd25519PublicKey', () => {
  it('accepts a canonical key and returns blob, raw key, fingerprint and comment-free line', () => {
    const raw = newRawKey();
    const blob = ed25519Blob(raw);
    const key = parseEd25519PublicKey(line(raw, ' alice@laptop'));
    expect(key.raw.equals(raw)).toBe(true);
    expect(key.blob.equals(blob)).toBe(true);
    expect(key.line).toBe(`ssh-ed25519 ${blob.toString('base64')}`);
    expect(key.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
    expect(key.fingerprint).toBe(sshFingerprint(blob));
  });

  it('discards the comment (it never reaches the canonical line)', () => {
    const raw = newRawKey();
    expect(parseEd25519PublicKey(line(raw, ' c1')).line).toBe(
      parseEd25519PublicKey(line(raw, ' other-comment')).line,
    );
  });

  it.each([
    ['not a string', 42],
    ['null', null],
    ['empty', ''],
    ['RSA key', `ssh-rsa ${'A'.repeat(372)}`],
    [
      'ECDSA key',
      `ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBB${'A'.repeat(80)}`,
    ],
    ['security-key type', `sk-ssh-ed25519@openssh.com ${'A'.repeat(68)}`],
    ['certificate type', `ssh-ed25519-cert-v01@openssh.com ${'A'.repeat(68)}`],
    [
      'OpenSSH private key',
      '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----',
    ],
    ['PKCS8 private key', '-----BEGIN PRIVATE KEY-----'],
  ])('rejects %s', (_label, input) => {
    rejects(input);
  });

  it('rejects unsafe characters and layout tricks', () => {
    const good = line();
    rejects(`${good}\n`);
    rejects(`${good}\nssh-ed25519 ${line().split(' ')[1] ?? ''}`);
    rejects(`${good} comment\u0000`);
    rejects(`${good} bad;comment`);
    rejects(`${good} $(id)`);
    rejects(`${good} two words`);
    rejects(`${good} café`);
    rejects(` ${good}`);
    rejects(good.replace(' ', '  '));
    rejects(good.replace(' ', '\t'));
    rejects(`${good} `);
  });

  it('rejects oversized input', () => {
    const good = line();
    rejects(`${good} ${'a'.repeat(MAX_PUBLIC_KEY_LENGTH)}`);
    rejects('A'.repeat(MAX_PUBLIC_KEY_LENGTH + 1));
  });

  it('rejects blobs that are not exactly one Ed25519 key', () => {
    const raw = newRawKey();
    // Wrong type string inside the blob, same length.
    const wrongType = Buffer.concat([sshString('ssh-ed25518'), sshString(raw)]);
    rejects(`ssh-ed25519 ${wrongType.toString('base64')}`);
    // Inner length field claims 31 bytes, one byte left over.
    const badLength = ed25519Blob(raw);
    badLength.writeUInt32BE(31, 15);
    rejects(`ssh-ed25519 ${badLength.toString('base64')}`);
    // Truncated (48 bytes -> 64 chars) and extended (54 bytes -> 72 chars).
    rejects(
      `ssh-ed25519 ${ed25519Blob(raw).subarray(0, 48).toString('base64')}`,
    );
    rejects(
      `ssh-ed25519 ${Buffer.concat([ed25519Blob(raw), Buffer.alloc(3)]).toString('base64')}`,
    );
  });

  it('never puts the input into the error message', () => {
    const secret = 'SENTINEL-not-a-key';
    try {
      parseEd25519PublicKey(secret);
      throw new Error('expected a refusal');
    } catch (error: unknown) {
      expect(String(error)).not.toContain(secret);
    }
  });
});
