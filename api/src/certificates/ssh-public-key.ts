/**
 * Strict parsing of OpenSSH Ed25519 public keys (pure functions, no I/O).
 *
 * The client sends its public key as one OpenSSH line:
 *
 *   ssh-ed25519 <base64 key blob> [comment]
 *
 * Accepted only if ALL of these hold:
 *   - a string of at most MAX_PUBLIC_KEY_LENGTH characters, printable ASCII
 *     only (no line breaks, tabs, NUL or non-ASCII);
 *   - key type exactly "ssh-ed25519" (no RSA, ECDSA, security-key or
 *     certificate types, no private keys);
 *   - the base64 text is canonical and decodes to exactly the Ed25519 wire
 *     blob: string "ssh-ed25519", then a 32-byte key, nothing after it;
 *   - an optional comment of safe characters only. The comment is DISCARDED:
 *     it never reaches a file, a log, the database or the certificate.
 *
 * Every refusal is the same PublicKeyFormatError without the input value.
 */
import { createHash, createPublicKey, type KeyObject } from 'node:crypto';

export const ED25519_KEY_TYPE = 'ssh-ed25519';

/** Longest accepted public key line, comment included. */
export const MAX_PUBLIC_KEY_LENGTH = 256;

/** 4 + 11 ("ssh-ed25519") + 4 + 32 bytes. */
const ED25519_BLOB_LENGTH = 51;
const ED25519_RAW_KEY_LENGTH = 32;

/** 51 bytes encode to exactly 68 base64 characters, without padding. */
const LINE_PATTERN =
  /^ssh-ed25519 ([A-Za-z0-9+/]{68})(?: [A-Za-z0-9@._+:-]{1,100})?$/;

/** A validated Ed25519 public key. */
export interface SshPublicKey {
  /** The wire-format key blob (51 bytes). */
  readonly blob: Buffer;
  /** The raw 32-byte Ed25519 public key. */
  readonly raw: Buffer;
  /** OpenSSH SHA-256 fingerprint, "SHA256:<43 base64 characters>". */
  readonly fingerprint: string;
  /** Canonical line without a comment: "ssh-ed25519 <base64>". */
  readonly line: string;
}

/** The input is not an acceptable Ed25519 public key (value withheld). */
export class PublicKeyFormatError extends Error {
  constructor() {
    super('invalid SSH public key');
    this.name = 'PublicKeyFormatError';
  }
}

/** OpenSSH fingerprint of a key blob: SHA-256, unpadded base64. */
export function sshFingerprint(blob: Buffer): string {
  return `SHA256:${createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`;
}

/** Reads one SSH "string" (uint32 length + bytes) at offset. */
export function readSshString(
  buffer: Buffer,
  offset: number,
): { readonly value: Buffer; readonly next: number } | null {
  if (offset < 0 || offset + 4 > buffer.length) {
    return null;
  }
  const length = buffer.readUInt32BE(offset);
  const start = offset + 4;
  if (length > buffer.length - start) {
    return null;
  }
  return {
    value: buffer.subarray(start, start + length),
    next: start + length,
  };
}

/**
 * Parses an Ed25519 key blob (exact layout, nothing trailing). Returns the
 * raw key, or null if the blob is anything else.
 */
export function parseEd25519Blob(blob: Buffer): Buffer | null {
  if (blob.length !== ED25519_BLOB_LENGTH) {
    return null;
  }
  const type = readSshString(blob, 0);
  if (type === null || type.value.toString('latin1') !== ED25519_KEY_TYPE) {
    return null;
  }
  const key = readSshString(blob, type.next);
  if (
    key === null ||
    key.value.length !== ED25519_RAW_KEY_LENGTH ||
    key.next !== blob.length
  ) {
    return null;
  }
  return Buffer.from(key.value);
}

/** Node.js key object for signature checks with a raw Ed25519 key. */
export function ed25519KeyObject(raw: Buffer): KeyObject {
  return createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') },
    format: 'jwk',
  });
}

/**
 * Parses and validates one OpenSSH Ed25519 public key line.
 * @throws PublicKeyFormatError for anything else.
 */
export function parseEd25519PublicKey(input: unknown): SshPublicKey {
  if (typeof input !== 'string' || input.length > MAX_PUBLIC_KEY_LENGTH) {
    throw new PublicKeyFormatError();
  }
  const match = LINE_PATTERN.exec(input);
  const encoded = match?.[1];
  if (encoded === undefined) {
    throw new PublicKeyFormatError();
  }
  const blob = Buffer.from(encoded, 'base64');
  // Canonical encoding only: decoding must round-trip exactly.
  if (blob.toString('base64') !== encoded) {
    throw new PublicKeyFormatError();
  }
  const raw = parseEd25519Blob(blob);
  if (raw === null) {
    throw new PublicKeyFormatError();
  }
  return {
    blob,
    raw,
    fingerprint: sshFingerprint(blob),
    line: `${ED25519_KEY_TYPE} ${encoded}`,
  };
}
