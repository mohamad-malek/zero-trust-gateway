/**
 * Authenticated encryption of TOTP secrets (AES-256-GCM, Node.js crypto).
 *
 * Envelope layout (version 1), stored in users.mfa_secret_enc:
 *
 *   offset  size  field
 *   0       1     format version (0x01)
 *   1       1     key id (1-255; selects the key, allows later rotation)
 *   2       12    nonce (fresh random value for every encryption)
 *   14      n     ciphertext
 *   14+n    16    GCM authentication tag
 *
 * Additional authenticated data (not stored) binds the envelope to its
 * purpose, header and owner:
 *   "zt-gateway/mfa-secret" 0x00 version keyId 0x00 <user UUID, lowercase>
 * An envelope copied to another user's row therefore fails to decrypt.
 *
 * Every failure (unknown version or key, wrong length, wrong user, changed
 * byte, wrong key) raises the same MfaSecretError with a fixed message.
 */
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  type CipherGCM,
  type DecipherGCM,
} from 'node:crypto';

const FORMAT_VERSION = 1;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const HEADER_LENGTH = 2;
const MAX_PLAINTEXT_LENGTH = 128;
const AAD_LABEL = 'zt-gateway/mfa-secret';
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class MfaSecretError extends Error {
  constructor() {
    super('MFA secret could not be processed');
    this.name = 'MfaSecretError';
  }
}

function aad(keyId: number, userId: string): Buffer {
  return Buffer.concat([
    Buffer.from(AAD_LABEL, 'ascii'),
    Buffer.from([0, FORMAT_VERSION, keyId, 0]),
    Buffer.from(userId, 'ascii'),
  ]);
}

export class MfaSecretCipher {
  private readonly key: Buffer;
  private readonly keyId: number;

  constructor(key: Buffer, keyId: number) {
    if (key.length !== 32 || !Number.isInteger(keyId)) {
      throw new MfaSecretError();
    }
    if (keyId < 1 || keyId > 255) {
      throw new MfaSecretError();
    }
    this.key = Buffer.from(key);
    this.keyId = keyId;
  }

  encrypt(plaintext: Buffer, userId: string): Buffer {
    if (
      !UUID_PATTERN.test(userId) ||
      plaintext.length === 0 ||
      plaintext.length > MAX_PLAINTEXT_LENGTH
    ) {
      throw new MfaSecretError();
    }
    const nonce = randomBytes(NONCE_LENGTH);
    const cipher: CipherGCM = createCipheriv('aes-256-gcm', this.key, nonce, {
      authTagLength: TAG_LENGTH,
    });
    cipher.setAAD(aad(this.keyId, userId));
    const ciphertext = Buffer.concat([
      cipher.update(plaintext),
      cipher.final(),
    ]);
    return Buffer.concat([
      Buffer.from([FORMAT_VERSION, this.keyId]),
      nonce,
      ciphertext,
      cipher.getAuthTag(),
    ]);
  }

  decrypt(envelope: Uint8Array, userId: string): Buffer {
    const data = Buffer.from(envelope);
    const minimum = HEADER_LENGTH + NONCE_LENGTH + 1 + TAG_LENGTH;
    const maximum =
      HEADER_LENGTH + NONCE_LENGTH + MAX_PLAINTEXT_LENGTH + TAG_LENGTH;
    if (
      !UUID_PATTERN.test(userId) ||
      data.length < minimum ||
      data.length > maximum ||
      data[0] !== FORMAT_VERSION ||
      data[1] !== this.keyId
    ) {
      throw new MfaSecretError();
    }
    const nonce = data.subarray(HEADER_LENGTH, HEADER_LENGTH + NONCE_LENGTH);
    const ciphertext = data.subarray(
      HEADER_LENGTH + NONCE_LENGTH,
      data.length - TAG_LENGTH,
    );
    const tag = data.subarray(data.length - TAG_LENGTH);
    try {
      const decipher: DecipherGCM = createDecipheriv(
        'aes-256-gcm',
        this.key,
        nonce,
        { authTagLength: TAG_LENGTH },
      );
      decipher.setAAD(aad(this.keyId, userId));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new MfaSecretError();
    }
  }
}
