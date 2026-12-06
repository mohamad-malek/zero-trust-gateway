/**
 * Real OpenSSH, temporary test CA: the first-hop certificate decoder and
 * profile check that the gateway uses before it touches the database, and
 * the second-hop signing profile. No sshd is involved.
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  startTestCa,
  SSH_KEYGEN,
  type TestCa,
} from '../../test/support/ssh-test-ca';
import {
  loadCertificateConfig,
  type CertificateConfig,
} from '../certificates/certificate-config';
import {
  certificateValidity,
  FIRST_HOP_PROFILE,
  newSerial,
} from '../certificates/certificate-profile';
import {
  CertificateVerificationError,
  decodeUserCertificate,
} from '../certificates/ssh-certificate';
import { signCertificate } from '../certificates/ssh-keygen';
import { parseEd25519PublicKey } from '../certificates/ssh-public-key';
import { hasFirstHopProfile } from './sessions.service';
import {
  secondHopPrincipal,
  secondHopProfile,
  secondHopValidity,
} from './second-hop-profile';

const REQUEST_ID = '0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f';
const SESSION_ID = '5b6c7d8e-9f01-4a2b-8c3d-4e5f60718293';

describe('certificate binding (real OpenSSH, temporary test CA)', () => {
  let ca: TestCa;
  let other: TestCa;
  let config: CertificateConfig;

  beforeAll(async () => {
    ca = await startTestCa();
    other = await startTestCa();
    const loaded = loadCertificateConfig(ca.env);
    if (loaded === null) throw new Error('config expected');
    config = loaded;
  });
  afterAll(async () => {
    await ca.close();
    await other.close();
  });

  async function firstHop(
    principal = 'alice',
    keyId = REQUEST_ID,
  ): Promise<{ line: string; serial: bigint; keyLine: string }> {
    const key = ca.newClientKey(`u-${randomBytes(3).toString('hex')}`);
    const now = new Date();
    const validity = certificateValidity({
      now,
      decidedAt: now,
      approvedMinutes: 15,
      currentMinutes: 15,
    });
    if (validity === null) throw new Error('validity');
    const serial = newSerial();
    const line = await signCertificate(config, {
      subject: parseEd25519PublicKey(key.line),
      serial,
      keyId,
      principal,
      validity,
    });
    return { line, serial, keyLine: key.line };
  }

  describe('decodeUserCertificate', () => {
    it('returns every field of a genuine first-hop certificate', async () => {
      const issued = await firstHop();
      const decoded = decodeUserCertificate(issued.line, config.ca);
      expect(decoded.serial).toBe(issued.serial);
      expect(decoded.keyId).toBe(REQUEST_ID);
      expect(decoded.principals).toEqual(['alice']);
      expect(decoded.subject.line).toBe(
        parseEd25519PublicKey(issued.keyLine).line,
      );
      expect(decoded.criticalOptions).toEqual([
        ['force-command', '/opt/gw/bin/gw-shell'],
      ]);
      expect(decoded.extensions).toEqual(['permit-pty']);
      expect(decoded.validBefore - decoded.validAfter).toBeLessThanOrEqual(
        900n,
      );
      expect(hasFirstHopProfile(decoded)).toBe(true);
    });

    it('refuses a certificate signed by another CA', async () => {
      const issued = await firstHop();
      const foreign = loadCertificateConfig(other.env);
      if (foreign === null) throw new Error('config expected');
      expect(() => decodeUserCertificate(issued.line, foreign.ca)).toThrow(
        CertificateVerificationError,
      );
    });

    it('refuses a forged or modified certificate (signature)', async () => {
      const issued = await firstHop();
      const blob = Buffer.from(issued.line.split(' ')[1] ?? '', 'base64');
      // Flip one bit in each region: key id / principal, then the signature.
      for (const offset of [60, 100, blob.length - 3]) {
        const forged = Buffer.from(blob);
        forged[offset] = (forged[offset] ?? 0) ^ 0x01;
        const line = `ssh-ed25519-cert-v01@openssh.com ${forged.toString('base64')}`;
        expect(() => decodeUserCertificate(line, config.ca)).toThrow(
          CertificateVerificationError,
        );
      }
    });

    it.each([
      '',
      'ssh-ed25519 AAAA',
      'ssh-ed25519-cert-v01@openssh.com',
      'ssh-ed25519-cert-v01@openssh.com !!!!',
      `ssh-ed25519-cert-v01@openssh.com ${'A'.repeat(6000)}`,
      'ssh-rsa-cert-v01@openssh.com AAAA',
    ])('refuses malformed input %#', (line) => {
      expect(() => decodeUserCertificate(line, config.ca)).toThrow(
        CertificateVerificationError,
      );
    });
  });

  describe('hasFirstHopProfile', () => {
    it('refuses a CA-signed certificate of another purpose (maintenance principal, no force-command)', () => {
      // What the Ansible maintenance certificate looks like: same CA,
      // principal sna12-test, no force-command, signed by hand.
      const key = ca.newClientKey('maintenance');
      const out = join(ca.dir, 'maint');
      writeFileSync(out, `${readFileSync(key.publicFile, 'utf8')}`);
      execFileSync(
        SSH_KEYGEN,
        [
          '-q',
          '-s',
          ca.caPublicKeyFile,
          '-U',
          '-I',
          REQUEST_ID,
          '-n',
          'sna12-test',
          '-V',
          '+5m',
          '-z',
          '123456',
          out,
        ],
        {
          env: {
            SSH_AUTH_SOCK: ca.agentSocket,
            PATH: '/usr/bin:/bin',
            LC_ALL: 'C',
          },
          stdio: 'ignore',
        },
      );
      const line = readFileSync(`${out}-cert.pub`, 'utf8').trim();
      const decoded = decodeUserCertificate(line, config.ca);
      expect(decoded.principals).toEqual(['sna12-test']);
      expect(hasFirstHopProfile(decoded)).toBe(false);
    });

    it('refuses a second-hop certificate presented as a first-hop one', async () => {
      const key = ca.newClientKey('hop');
      const now = new Date();
      const validity = secondHopValidity(
        now,
        new Date(now.getTime() + 600_000),
      );
      if (validity === null) throw new Error('validity');
      const line = await signCertificate(config, {
        subject: parseEd25519PublicKey(key.line),
        serial: newSerial(),
        keyId: SESSION_ID,
        principal: secondHopPrincipal('alice'),
        validity,
        profile: secondHopProfile('10.10.10.20'),
      });
      const decoded = decodeUserCertificate(line, config.ca);
      expect(hasFirstHopProfile(decoded)).toBe(false);
    });
  });

  describe('second-hop signing', () => {
    it('produces a distinct profile that OpenSSH reads back as specified', async () => {
      const key = ca.newClientKey('ephemeral');
      const now = new Date();
      const validity = secondHopValidity(
        now,
        new Date(now.getTime() + 3_600_000),
      );
      if (validity === null) throw new Error('validity');
      const serial = newSerial();
      const line = await signCertificate(config, {
        subject: parseEd25519PublicKey(key.line),
        serial,
        keyId: SESSION_ID,
        principal: secondHopPrincipal('alice'),
        validity,
        profile: secondHopProfile('10.10.10.20'),
      });
      const file = join(ca.dir, 'hop2-cert.pub');
      writeFileSync(file, `${line}\n`);
      const text = ca.describe(file);
      expect(text).toContain(`Key ID: "${SESSION_ID}"`);
      expect(text).toContain(`Serial: ${serial}`);
      expect(text).toMatch(
        /Principals: \n\s+hop2:alice\n\s+Critical Options: \n\s+source-address 10\.10\.10\.20\n\s+Extensions: \n\s+permit-pty\n/,
      );
      expect(text).not.toContain('force-command');
      expect(ca.fingerprint(file)).toBe(ca.fingerprint(key.publicFile));
      const window =
        Date.parse(validity.validUntil.toISOString()) -
        Date.parse(validity.validFrom.toISOString());
      expect(window).toBe(150_000);
    });

    it('refuses a principal outside the profile, and the first-hop principal under it', async () => {
      const key = ca.newClientKey('x');
      const now = new Date();
      const validity = secondHopValidity(
        now,
        new Date(now.getTime() + 600_000),
      );
      if (validity === null) throw new Error('validity');
      for (const principal of [
        'alice',
        'sna12-test',
        'hop2:root',
        'hop2:a,b',
      ]) {
        await expect(
          signCertificate(config, {
            subject: parseEd25519PublicKey(key.line),
            serial: newSerial(),
            keyId: SESSION_ID,
            principal,
            validity,
            profile: secondHopProfile('10.10.10.20'),
          }),
        ).rejects.toThrow();
      }
      // ... and the second-hop principal is not signable as a first-hop one.
      expect(FIRST_HOP_PROFILE.principalAllowed('hop2:alice')).toBe(false);
      await expect(
        signCertificate(config, {
          subject: parseEd25519PublicKey(key.line),
          serial: newSerial(),
          keyId: SESSION_ID,
          principal: 'hop2:alice',
          validity,
        }),
      ).rejects.toThrow();
    });
  });
});
