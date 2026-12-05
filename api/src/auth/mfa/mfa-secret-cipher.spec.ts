import { randomBytes, randomUUID } from 'node:crypto';
import { MfaSecretCipher, MfaSecretError } from './mfa-secret-cipher';

describe('MfaSecretCipher (AES-256-GCM envelope)', () => {
  const key = randomBytes(32);
  const cipher = new MfaSecretCipher(key, 1);
  const userId = randomUUID();
  const secret = Buffer.from('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', 'ascii');

  it('round-trips a secret for the same user', () => {
    const envelope = cipher.encrypt(secret, userId);
    expect(cipher.decrypt(envelope, userId).equals(secret)).toBe(true);
  });

  it('writes a version-1 header with the key id and never stores plaintext', () => {
    const envelope = cipher.encrypt(secret, userId);
    expect(envelope[0]).toBe(1);
    expect(envelope[1]).toBe(1);
    expect(envelope.length).toBe(2 + 12 + secret.length + 16);
    expect(envelope.includes(secret)).toBe(false);
    expect(envelope.toString('latin1')).not.toContain('JBSWY3DP');
  });

  it('uses a fresh random nonce for every encryption', () => {
    const nonces = new Set<string>();
    for (let i = 0; i < 50; i += 1) {
      nonces.add(
        cipher.encrypt(secret, userId).subarray(2, 14).toString('hex'),
      );
    }
    expect(nonces.size).toBe(50);
  });

  it('fails for another user (user-bound AAD)', () => {
    const envelope = cipher.encrypt(secret, userId);
    expect(() => cipher.decrypt(envelope, randomUUID())).toThrow(
      MfaSecretError,
    );
  });

  it('fails with the wrong key', () => {
    const envelope = cipher.encrypt(secret, userId);
    const other = new MfaSecretCipher(randomBytes(32), 1);
    expect(() => other.decrypt(envelope, userId)).toThrow(MfaSecretError);
  });

  it('fails for an envelope written under another key id', () => {
    const envelope = cipher.encrypt(secret, userId);
    const sameKeyOtherId = new MfaSecretCipher(key, 2);
    expect(() => sameKeyOtherId.decrypt(envelope, userId)).toThrow(
      MfaSecretError,
    );
  });

  it.each([
    ['version byte', 0],
    ['key id byte', 1],
    ['nonce', 5],
    ['ciphertext', 20],
    ['authentication tag (last byte)', -1],
  ])('detects a changed %s', (_name, offset) => {
    const envelope = cipher.encrypt(secret, userId);
    const index = offset < 0 ? envelope.length + offset : offset;
    envelope[index] = (envelope[index] ?? 0) ^ 0x01;
    expect(() => cipher.decrypt(envelope, userId)).toThrow(MfaSecretError);
  });

  it('rejects truncated, extended and empty envelopes', () => {
    const envelope = cipher.encrypt(secret, userId);
    expect(() =>
      cipher.decrypt(envelope.subarray(0, envelope.length - 1), userId),
    ).toThrow(MfaSecretError);
    expect(() =>
      cipher.decrypt(Buffer.concat([envelope, Buffer.from([0])]), userId),
    ).toThrow(MfaSecretError);
    expect(() => cipher.decrypt(Buffer.alloc(0), userId)).toThrow(
      MfaSecretError,
    );
    expect(() => cipher.decrypt(Buffer.alloc(30), userId)).toThrow(
      MfaSecretError,
    );
  });

  it('fails closed on invalid keys, key ids and user ids', () => {
    expect(() => new MfaSecretCipher(randomBytes(16), 1)).toThrow(
      MfaSecretError,
    );
    expect(() => new MfaSecretCipher(randomBytes(32), 0)).toThrow(
      MfaSecretError,
    );
    expect(() => new MfaSecretCipher(randomBytes(32), 256)).toThrow(
      MfaSecretError,
    );
    expect(() => cipher.encrypt(secret, 'not-a-uuid')).toThrow(MfaSecretError);
    expect(() => cipher.encrypt(Buffer.alloc(0), userId)).toThrow(
      MfaSecretError,
    );
  });

  it('uses one fixed error message that reveals nothing', () => {
    const envelope = cipher.encrypt(secret, userId);
    try {
      cipher.decrypt(envelope, randomUUID());
      throw new Error('expected failure');
    } catch (error) {
      expect((error as Error).message).toBe(
        'MFA secret could not be processed',
      );
    }
  });
});
