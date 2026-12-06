/**
 * The certificate verifier, against certificates built and signed in
 * process (independent of ssh-keygen). The real-ssh-keygen path is covered
 * in ssh-keygen.spec.ts.
 */
import {
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from 'node:crypto';
import {
  CertificateVerificationError,
  verifyIssuedCertificate,
  type ExpectedCertificate,
} from './ssh-certificate';
import { parseEd25519PublicKey, type SshPublicKey } from './ssh-public-key';

function str(value: Buffer | string): Buffer {
  const data = typeof value === 'string' ? Buffer.from(value) : value;
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  return Buffer.concat([length, data]);
}
function u32(value: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value);
  return b;
}
function u64(value: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(value);
  return b;
}

interface KeyPair {
  readonly key: SshPublicKey;
  readonly privateKey: KeyObject;
}

function newKeyPair(): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = Buffer.from(
    publicKey.export({ format: 'jwk' }).x ?? '',
    'base64url',
  );
  const blob = Buffer.concat([str('ssh-ed25519'), str(raw)]);
  return {
    key: parseEd25519PublicKey(`ssh-ed25519 ${blob.toString('base64')}`),
    privateKey,
  };
}

interface Fields {
  type: string;
  subject: Buffer;
  serial: bigint;
  certType: number;
  keyId: string;
  principals: string[];
  validAfter: bigint;
  validBefore: bigint;
  critical: [string, string][];
  extensions: [string, string][];
  reserved: Buffer;
  signatureKey: Buffer;
  trailing: Buffer;
}

function options(pairs: [string, string][]): Buffer {
  return Buffer.concat(
    pairs.map(([name, value]) =>
      Buffer.concat([str(name), value === '' ? str('') : str(str(value))]),
    ),
  );
}

function build(ca: KeyPair, f: Fields, tamper = false): string {
  const body = Buffer.concat([
    str(f.type),
    str(randomBytes(32)),
    str(f.subject),
    u64(f.serial),
    u32(f.certType),
    str(f.keyId),
    str(Buffer.concat(f.principals.map((p) => str(p)))),
    u64(f.validAfter),
    u64(f.validBefore),
    str(options(f.critical)),
    str(options(f.extensions)),
    str(f.reserved),
    str(f.signatureKey),
  ]);
  const signature = sign(null, body, ca.privateKey);
  if (tamper) signature[0] = (signature[0] ?? 0) ^ 1;
  const blob = Buffer.concat([
    body,
    str(Buffer.concat([str('ssh-ed25519'), str(signature)])),
    f.trailing,
  ]);
  return `ssh-ed25519-cert-v01@openssh.com ${blob.toString('base64')} subject.pub\n`;
}

describe('verifyIssuedCertificate', () => {
  const ca = newKeyPair();
  const subject = newKeyPair();
  const expected: ExpectedCertificate = {
    ca: ca.key,
    subject: subject.key,
    serial: 0x7fff_ffff_ffff_fff0n,
    keyId: '0b8e0f53-1111-4111-8111-111111111111',
    principals: ['alice'],
    validAfter: 1_800_000_000n,
    validBefore: 1_800_000_900n,
    criticalOptions: [['force-command', '/opt/gw/bin/gw-shell']],
    extensions: ['permit-pty'],
  };
  const good = (): Fields => ({
    type: 'ssh-ed25519-cert-v01@openssh.com',
    subject: subject.key.raw,
    serial: expected.serial,
    certType: 1,
    keyId: expected.keyId,
    principals: ['alice'],
    validAfter: expected.validAfter,
    validBefore: expected.validBefore,
    critical: [['force-command', '/opt/gw/bin/gw-shell']],
    extensions: [['permit-pty', '']],
    reserved: Buffer.alloc(0),
    signatureKey: ca.key.blob,
    trailing: Buffer.alloc(0),
  });

  it('accepts the exact certificate and returns the canonical line', () => {
    const result = verifyIssuedCertificate(build(ca, good()), expected);
    expect(result).toMatch(
      /^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/]+=*$/,
    );
  });

  it.each<[string, (f: Fields) => void]>([
    ['another subject key', (f) => (f.subject = newKeyPair().key.raw)],
    ['another serial', (f) => (f.serial += 1n)],
    ['a host certificate', (f) => (f.certType = 2)],
    ['another key id', (f) => (f.keyId = 'other')],
    ['an extra principal', (f) => f.principals.push('root')],
    ['no principal (valid for any user)', (f) => (f.principals = [])],
    ['a longer validity', (f) => (f.validBefore += 1n)],
    ['an earlier start', (f) => (f.validAfter -= 1n)],
    ['no force-command', (f) => (f.critical = [])],
    [
      'a different force-command',
      (f) => (f.critical = [['force-command', '/bin/sh']]),
    ],
    [
      'a source-address it did not ask for',
      (f) => f.critical.push(['source-address', '0.0.0.0/0']),
    ],
    [
      'port forwarding',
      (f) => f.extensions.unshift(['permit-port-forwarding', '']),
    ],
    [
      'agent forwarding',
      (f) => f.extensions.unshift(['permit-agent-forwarding', '']),
    ],
    ['no pty', (f) => (f.extensions = [])],
    ['an extension value', (f) => (f.extensions = [['permit-pty', 'x']])],
    ['a non-empty reserved field', (f) => (f.reserved = Buffer.from('x'))],
    ['another signing CA', (f) => (f.signatureKey = newKeyPair().key.blob)],
    ['trailing bytes', (f) => (f.trailing = Buffer.from([0]))],
    [
      'a different certificate type',
      (f) => (f.type = 'ssh-rsa-cert-v01@openssh.com'),
    ],
  ])('rejects %s', (_label, change) => {
    const fields = good();
    change(fields);
    expect(() => verifyIssuedCertificate(build(ca, fields), expected)).toThrow(
      CertificateVerificationError,
    );
  });

  it('rejects a bad signature, and a certificate signed by another key claiming the CA', () => {
    expect(() =>
      verifyIssuedCertificate(build(ca, good(), true), expected),
    ).toThrow(CertificateVerificationError);
    const impostor = newKeyPair();
    expect(() =>
      verifyIssuedCertificate(build(impostor, good()), expected),
    ).toThrow(CertificateVerificationError);
  });

  it('rejects malformed text', () => {
    for (const text of [
      '',
      'ssh-ed25519 AAAA',
      'ssh-ed25519-cert-v01@openssh.com !!!!',
      `ssh-ed25519-cert-v01@openssh.com ${'A'.repeat(5000)}`,
      `${build(ca, good()).trim()}\nsecond line`,
    ]) {
      expect(() => verifyIssuedCertificate(text, expected)).toThrow(
        CertificateVerificationError,
      );
    }
  });
});
