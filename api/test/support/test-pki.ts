/**
 * Throwaway test PKI made with the openssl CLI in a private temp directory:
 *
 *   trusted CA  ── signs "localhost"           (valid server certificate)
 *               └─ signs "wrong-host.zt.test"  (host name mismatch)
 *   other CA    ── signs "localhost"           (untrusted issuer)
 *
 * Nothing here is used outside tests; keys are deleted by remove().
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export interface ServerCert {
  readonly key: Buffer;
  readonly cert: Buffer;
}

export interface TestPki {
  readonly dir: string;
  /** PEM file of the trusted CA (what LDAP_CA_FILE points to). */
  readonly caFile: string;
  readonly validLocalhost: ServerCert;
  readonly wrongHost: ServerCert;
  readonly untrustedLocalhost: ServerCert;
  remove(): void;
}

function openssl(args: string[], cwd: string): void {
  const result = spawnSync('openssl', args, { cwd, encoding: 'utf8' });
  if (result.status !== 0) {
    throw new Error(`openssl ${args[0] ?? ''} failed`);
  }
}

const EC_KEY = [
  '-newkey',
  'ec',
  '-pkeyopt',
  'ec_paramgen_curve:prime256v1',
  '-nodes',
];

function makeCa(dir: string, name: string): void {
  openssl(
    [
      'req',
      '-x509',
      ...EC_KEY,
      '-keyout',
      `${name}.key`,
      '-out',
      `${name}.crt`,
      '-days',
      '2',
      '-subj',
      `/CN=Zero-Trust Gateway test ${name}`,
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ],
    dir,
  );
}

function makeServer(
  dir: string,
  ca: string,
  name: string,
  host: string,
): ServerCert {
  openssl(
    [
      'req',
      ...EC_KEY,
      '-keyout',
      `${name}.key`,
      '-out',
      `${name}.csr`,
      '-subj',
      `/CN=${host}`,
    ],
    dir,
  );
  writeFileSync(
    join(dir, `${name}.ext`),
    `subjectAltName=DNS:${host}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`,
  );
  openssl(
    [
      'x509',
      '-req',
      '-in',
      `${name}.csr`,
      '-CA',
      `${ca}.crt`,
      '-CAkey',
      `${ca}.key`,
      '-CAcreateserial',
      '-out',
      `${name}.crt`,
      '-days',
      '2',
      '-extfile',
      `${name}.ext`,
    ],
    dir,
  );
  return {
    key: readFileSync(join(dir, `${name}.key`)),
    cert: readFileSync(join(dir, `${name}.crt`)),
  };
}

export function createTestPki(): TestPki {
  const dir = mkdtempSync(join(tmpdir(), 'zt-auth-pki-'));
  try {
    makeCa(dir, 'trusted-ca');
    makeCa(dir, 'other-ca');
    const pki: TestPki = {
      dir,
      caFile: join(dir, 'trusted-ca.crt'),
      validLocalhost: makeServer(dir, 'trusted-ca', 'valid', 'localhost'),
      wrongHost: makeServer(dir, 'trusted-ca', 'wrong', 'wrong-host.zt.test'),
      untrustedLocalhost: makeServer(dir, 'other-ca', 'untrusted', 'localhost'),
      remove: () => rmSync(dir, { recursive: true, force: true }),
    };
    return pki;
  } catch (error) {
    rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}
