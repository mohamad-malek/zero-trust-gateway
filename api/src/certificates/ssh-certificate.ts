/**
 * Verification of an issued OpenSSH Ed25519 user certificate (pure
 * functions, no I/O).
 *
 * ssh-keygen produces the certificate; this module does NOT trust it. Before
 * a certificate is stored or released, every field is decoded from the wire
 * format (PROTOCOL.certkeys) and compared with what the server asked for,
 * and the CA's Ed25519 signature is verified with Node.js crypto:
 *
 *   string  "ssh-ed25519-cert-v01@openssh.com"
 *   string  nonce
 *   string  public key (32 bytes)          == the client's validated key
 *   uint64  serial                         == the server-chosen serial
 *   uint32  type                           == 1 (user certificate)
 *   string  key id                         == the server-chosen key id
 *   string  valid principals               == exactly the server's list
 *   uint64  valid after / valid before     == the server-chosen window
 *   string  critical options               == exactly the expected options
 *   string  extensions                     == exactly the expected extensions
 *   string  reserved                       == empty
 *   string  signature key                  == the configured CA public key
 *   string  signature                      Ed25519 over all bytes above
 *
 * Any difference is CertificateVerificationError (no values in the message).
 */
import { verify } from 'node:crypto';
import {
  ed25519KeyObject,
  ED25519_KEY_TYPE,
  parseEd25519PublicKey,
  readSshString,
  type SshPublicKey,
} from './ssh-public-key';

export const ED25519_CERT_TYPE = 'ssh-ed25519-cert-v01@openssh.com';
const USER_CERT = 1;

/** Longest certificate line accepted from ssh-keygen. */
export const MAX_CERTIFICATE_LINE_LENGTH = 4_096;

const CERT_LINE_PATTERN =
  /^ssh-ed25519-cert-v01@openssh\.com ([A-Za-z0-9+/]+={0,2})(?: [\x21-\x7e]{1,200})?\n?$/;

export interface ExpectedCertificate {
  readonly ca: SshPublicKey;
  readonly subject: SshPublicKey;
  readonly serial: bigint;
  readonly keyId: string;
  readonly principals: readonly string[];
  /** Seconds since the epoch (UTC). */
  readonly validAfter: bigint;
  readonly validBefore: bigint;
  /** Name/value pairs in wire order (names sorted, as OpenSSH writes them). */
  readonly criticalOptions: readonly (readonly [string, string])[];
  /** Extension names in wire order; extension values are always empty. */
  readonly extensions: readonly string[];
}

export class CertificateVerificationError extends Error {
  constructor(readonly check: string) {
    super(`issued certificate failed verification: ${check}`);
    this.name = 'CertificateVerificationError';
  }
}

class Reader {
  private offset = 0;
  constructor(private readonly buffer: Buffer) {}

  string(check: string): Buffer {
    const result = readSshString(this.buffer, this.offset);
    if (result === null) {
      throw new CertificateVerificationError(check);
    }
    this.offset = result.next;
    return result.value;
  }

  uint32(check: string): number {
    if (this.offset + 4 > this.buffer.length) {
      throw new CertificateVerificationError(check);
    }
    const value = this.buffer.readUInt32BE(this.offset);
    this.offset += 4;
    return value;
  }

  uint64(check: string): bigint {
    if (this.offset + 8 > this.buffer.length) {
      throw new CertificateVerificationError(check);
    }
    const value = this.buffer.readBigUInt64BE(this.offset);
    this.offset += 8;
    return value;
  }

  get position(): number {
    return this.offset;
  }

  get done(): boolean {
    return this.offset === this.buffer.length;
  }
}

/** Packed list of SSH strings (principals). */
function readStringList(packed: Buffer, check: string): string[] {
  const reader = new Reader(packed);
  const out: string[] = [];
  while (!reader.done) {
    out.push(reader.string(check).toString('utf8'));
  }
  return out;
}

/** Packed name/data pairs; each data field is itself an SSH string or empty. */
function readOptions(
  packed: Buffer,
  check: string,
): (readonly [string, string])[] {
  const reader = new Reader(packed);
  const out: (readonly [string, string])[] = [];
  while (!reader.done) {
    const name = reader.string(check).toString('utf8');
    const data = reader.string(check);
    if (data.length === 0) {
      out.push([name, '']);
      continue;
    }
    const inner = new Reader(data);
    const value = inner.string(check).toString('utf8');
    if (!inner.done) {
      throw new CertificateVerificationError(check);
    }
    out.push([name, value]);
  }
  return out;
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

/**
 * Decodes and checks one certificate line against the expected values.
 * Returns the canonical line ("type base64", no comment) on success.
 * @throws CertificateVerificationError on any mismatch.
 */
export function verifyIssuedCertificate(
  line: string,
  expected: ExpectedCertificate,
): string {
  if (line.length > MAX_CERTIFICATE_LINE_LENGTH) {
    throw new CertificateVerificationError('size');
  }
  const encoded = CERT_LINE_PATTERN.exec(line)?.[1];
  if (encoded === undefined) {
    throw new CertificateVerificationError('format');
  }
  const blob = Buffer.from(encoded, 'base64');
  if (blob.toString('base64') !== encoded) {
    throw new CertificateVerificationError('encoding');
  }
  const r = new Reader(blob);
  if (r.string('type').toString('latin1') !== ED25519_CERT_TYPE) {
    throw new CertificateVerificationError('type');
  }
  r.string('nonce');
  if (!r.string('public key').equals(expected.subject.raw)) {
    throw new CertificateVerificationError('public key');
  }
  if (r.uint64('serial') !== expected.serial) {
    throw new CertificateVerificationError('serial');
  }
  if (r.uint32('certificate type') !== USER_CERT) {
    throw new CertificateVerificationError('certificate type');
  }
  if (r.string('key id').toString('utf8') !== expected.keyId) {
    throw new CertificateVerificationError('key id');
  }
  const principals = readStringList(r.string('principals'), 'principals');
  if (!sameList(principals, expected.principals)) {
    throw new CertificateVerificationError('principals');
  }
  if (
    r.uint64('valid after') !== expected.validAfter ||
    r.uint64('valid before') !== expected.validBefore
  ) {
    throw new CertificateVerificationError('validity');
  }
  const critical = readOptions(r.string('critical options'), 'options');
  if (
    critical.length !== expected.criticalOptions.length ||
    critical.some(
      ([name, value], i) =>
        name !== expected.criticalOptions[i]?.[0] ||
        value !== expected.criticalOptions[i]?.[1],
    )
  ) {
    throw new CertificateVerificationError('critical options');
  }
  const extensions = readOptions(r.string('extensions'), 'extensions');
  if (
    extensions.some(([, value]) => value !== '') ||
    !sameList(
      extensions.map(([name]) => name),
      expected.extensions,
    )
  ) {
    throw new CertificateVerificationError('extensions');
  }
  if (r.string('reserved').length !== 0) {
    throw new CertificateVerificationError('reserved');
  }
  if (!r.string('signature key').equals(expected.ca.blob)) {
    throw new CertificateVerificationError('signing CA');
  }
  const signedLength = r.position;
  const signature = new Reader(r.string('signature'));
  if (!r.done) {
    throw new CertificateVerificationError('trailing data');
  }
  if (signature.string('signature').toString('latin1') !== ED25519_KEY_TYPE) {
    throw new CertificateVerificationError('signature type');
  }
  const sig = signature.string('signature');
  if (!signature.done || sig.length !== 64) {
    throw new CertificateVerificationError('signature');
  }
  const valid = verify(
    null,
    blob.subarray(0, signedLength),
    ed25519KeyObject(expected.ca.raw),
    sig,
  );
  if (!valid) {
    throw new CertificateVerificationError('signature');
  }
  return `${ED25519_CERT_TYPE} ${encoded}`;
}

/** Every field of a user certificate whose CA signature has been verified. */
export interface DecodedCertificate {
  /** The certified (client) public key. */
  readonly subject: SshPublicKey;
  readonly serial: bigint;
  readonly keyId: string;
  readonly principals: readonly string[];
  /** Seconds since the epoch (UTC). */
  readonly validAfter: bigint;
  readonly validBefore: bigint;
  readonly criticalOptions: readonly (readonly [string, string])[];
  readonly extensions: readonly string[];
}

/**
 * Decodes a certificate line that someone presented to us (the gateway shell
 * passes the one sshd authenticated) and checks that the configured CA
 * signed it. Unlike verifyIssuedCertificate, nothing is known in advance:
 * the caller compares the decoded fields with its own records. Only
 * ssh-ed25519 user certificates signed by exactly `ca` are accepted.
 * @throws CertificateVerificationError on any malformed or foreign input.
 */
export function decodeUserCertificate(
  line: string,
  ca: SshPublicKey,
): DecodedCertificate {
  if (typeof line !== 'string' || line.length > MAX_CERTIFICATE_LINE_LENGTH) {
    throw new CertificateVerificationError('size');
  }
  const encoded = CERT_LINE_PATTERN.exec(line)?.[1];
  if (encoded === undefined) {
    throw new CertificateVerificationError('format');
  }
  const blob = Buffer.from(encoded, 'base64');
  if (blob.toString('base64') !== encoded) {
    throw new CertificateVerificationError('encoding');
  }
  const r = new Reader(blob);
  if (r.string('type').toString('latin1') !== ED25519_CERT_TYPE) {
    throw new CertificateVerificationError('type');
  }
  r.string('nonce');
  const raw = r.string('public key');
  if (raw.length !== 32) {
    throw new CertificateVerificationError('public key');
  }
  const serial = r.uint64('serial');
  if (r.uint32('certificate type') !== USER_CERT) {
    throw new CertificateVerificationError('certificate type');
  }
  const keyId = r.string('key id').toString('utf8');
  const principals = readStringList(r.string('principals'), 'principals');
  const validAfter = r.uint64('valid after');
  const validBefore = r.uint64('valid before');
  const criticalOptions = readOptions(r.string('critical options'), 'options');
  const extensionPairs = readOptions(r.string('extensions'), 'extensions');
  if (extensionPairs.some(([, value]) => value !== '')) {
    throw new CertificateVerificationError('extensions');
  }
  if (r.string('reserved').length !== 0) {
    throw new CertificateVerificationError('reserved');
  }
  if (!r.string('signature key').equals(ca.blob)) {
    throw new CertificateVerificationError('signing CA');
  }
  const signedLength = r.position;
  const signature = new Reader(r.string('signature'));
  if (!r.done) {
    throw new CertificateVerificationError('trailing data');
  }
  if (signature.string('signature').toString('latin1') !== ED25519_KEY_TYPE) {
    throw new CertificateVerificationError('signature type');
  }
  const sig = signature.string('signature');
  if (!signature.done || sig.length !== 64) {
    throw new CertificateVerificationError('signature');
  }
  if (
    !verify(null, blob.subarray(0, signedLength), ed25519KeyObject(ca.raw), sig)
  ) {
    throw new CertificateVerificationError('signature');
  }
  // Rebuild the client's key blob (string "ssh-ed25519", string key).
  const keyBlob = Buffer.concat([
    Buffer.from([0, 0, 0, ED25519_KEY_TYPE.length]),
    Buffer.from(ED25519_KEY_TYPE, 'latin1'),
    Buffer.from([0, 0, 0, raw.length]),
    raw,
  ]);
  const subject = parseEd25519PublicKey(
    `${ED25519_KEY_TYPE} ${keyBlob.toString('base64')}`,
  );
  return {
    subject,
    serial,
    keyId,
    principals,
    validAfter,
    validBefore,
    criticalOptions,
    extensions: extensionPairs.map(([name]) => name),
  };
}
