import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { CliError, EXIT, PRINCIPAL, UUID, isRecord, isoTime } from './contract.js';

const KEYGEN = '/usr/bin/ssh-keygen';
const SSH = '/usr/bin/ssh';
const CERT_TYPE = 'ssh-ed25519-cert-v01@openssh.com';
const CERT_LINE = /^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/]+={0,2}(?: [A-Za-z0-9@._+:-]+)?$/;
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const SSH_ENV = { LC_ALL: 'C', TZ: 'UTC' };

function keygen(args: string[]): string {
  return execFileSync(KEYGEN, args, {
    env: SSH_ENV,
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    timeout: 5000,
    killSignal: 'SIGKILL',
    maxBuffer: 16 * 1024,
  });
}

export function generateKey(path: string): { publicKey: string; fingerprint: string } {
  try {
    keygen(['-q', '-t', 'ed25519', '-N', '', '-C', 'gw', '-f', path]);
    chmodSync(path + '.pub', 0o600);
    const publicKey = readFileSync(path + '.pub', 'utf8').trimEnd();
    const match = /^ssh-ed25519 ([A-Za-z0-9+/]{68}) gw$/.exec(publicKey);
    if (!match?.[1]) throw new Error('Unexpected key format');
    const blob = Buffer.from(match[1], 'base64');
    const fingerprint = 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
    return { publicKey, fingerprint };
  } catch {
    throw new CliError('Could not generate a temporary Ed25519 key.');
  }
}

export function saveVerifiedCertificate(
  path: string,
  response: Record<string, unknown>,
  serverId: string,
  target: string,
  fingerprint: string,
): string {
  const { certificate, requestId, decidedAt, maxSessionMinutes } = response;
  try {
    if (response.serverId !== serverId || response.hostname !== target ||
        typeof requestId !== 'string' || !UUID.test(requestId) || !isRecord(certificate) ||
        typeof maxSessionMinutes !== 'number' || !Number.isSafeInteger(maxSessionMinutes) || maxSessionMinutes < 1) {
      throw new Error('Invalid approval');
    }
    const { principals, publicKeyFingerprint, keyId, certificate: line, serial, caFingerprint } = certificate;
    const principal: unknown = Array.isArray(principals) && principals.length === 1 ? principals[0] : undefined;
    const from = isoTime(certificate.validFrom);
    const until = isoTime(certificate.validUntil);
    const decisionTime = isoTime(decidedAt);
    const now = Date.now();
    if (typeof line !== 'string' || line.length > 4096 || !CERT_LINE.test(line) || /[\r\n]/.test(line) ||
        typeof principal !== 'string' || !PRINCIPAL.test(principal) || principal === 'root' || principal === 'sna12-test' ||
        keyId !== requestId || publicKeyFingerprint !== fingerprint ||
        typeof serial !== 'string' || !/^[1-9]\d{0,18}$/.test(serial) ||
        typeof caFingerprint !== 'string' || !FINGERPRINT.test(caFingerprint) ||
        !(from <= now && now < until && until - from <= 900_000 &&
          until <= decisionTime + maxSessionMinutes * 60_000) ||
        from % 1000 !== 0 || until % 1000 !== 0) {
      throw new Error('Invalid certificate metadata');
    }

    writeFileSync(path, line + '\n', { flag: 'wx', mode: 0o600 });
    // OpenSSH parses the actual certificate and verifies its embedded signature.
    // Compare the whole first-hop profile, including the actual key and request.
    const details = keygen(['-L', '-E', 'sha256', '-f', path])
      .trimEnd().split('\n').slice(1).map((entry) => entry.trim());
    const sshTime = (time: number) => new Date(time).toISOString().slice(0, 19);
    const expected = [
      `Type: ${CERT_TYPE} user certificate`,
      `Public key: ED25519-CERT ${fingerprint}`,
      `Signing CA: ED25519 ${caFingerprint} (using ssh-ed25519)`,
      `Key ID: "${requestId}"`,
      `Serial: ${serial}`,
      `Valid: from ${sshTime(from)} to ${sshTime(until)}`,
      'Principals:', principal,
      'Critical Options:', 'force-command /opt/gw/bin/gw-shell',
      'Extensions:', 'permit-pty',
    ];
    if (details.length !== expected.length || expected.some((entry, index) => entry !== details[index])) {
      throw new Error('Certificate does not match the first-hop profile');
    }
    return principal;
  } catch {
    throw new CliError('Gateway returned an invalid or mismatched SSH certificate.');
  }
}

export function sshArgs(
  gatewayHost: string, gatewayPort: number, knownHosts: string, key: string,
  certificate: string, principal: string, target: string,
): string[] {
  // The verified certificate must sit next to the key as "<key>-cert.pub".
  // OpenSSH then loads it as the certificate OF the key file "-i <key>", so it
  // signs with that private key. An explicit CertificateFile is NOT used: with
  // PubkeyAcceptedAlgorithms limited to certificates, the plain key is filtered
  // out, the separately listed certificate has no private key paired with it,
  // and ssh tries to read the certificate as a private key ("Load key ...
  // -cert.pub: error in libcrypto"), so authentication fails.
  if (certificate !== key + '-cert.pub') {
    throw new CliError('Internal error: certificate path is not paired with the key.');
  }
  return [
    '-F', '/dev/null', '-tt',
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=yes',
    '-o', `UserKnownHostsFile=${knownHosts}`,
    '-o', 'GlobalKnownHostsFile=none',
    '-o', 'UpdateHostKeys=no',
    '-o', 'IdentitiesOnly=yes',
    '-o', 'IdentityAgent=none',
    '-o', 'PreferredAuthentications=publickey',
    '-o', `PubkeyAcceptedAlgorithms=${CERT_TYPE}`,
    '-o', 'ClearAllForwardings=yes',
    '-o', 'ForwardAgent=no',
    '-o', 'ForwardX11=no',
    '-o', 'EnableEscapeCommandline=no',
    '-o', 'ConnectTimeout=10',
    '-i', key,
    '-l', principal,
    '-p', String(gatewayPort),
    '--', gatewayHost, target,
  ];
}

export function openSsh(args: string[], stop: AbortSignal): Promise<void> {
  stop.throwIfAborted();
  return new Promise((resolve, reject) => {
    const child = spawn(SSH, args, {
      stdio: 'inherit',
      env: { ...SSH_ENV, TERM: process.env.TERM ?? 'dumb' },
    });
    let deadline: NodeJS.Timeout | undefined;
    const terminate = () => {
      child.kill('SIGTERM');
      deadline = setTimeout(() => child.kill('SIGKILL'), 1500);
      deadline.unref();
    };
    stop.addEventListener('abort', terminate, { once: true });
    child.on('error', () => {
      // Wait for close so the key remains available until the child has stopped.
    });
    child.once('close', (code) => {
      stop.removeEventListener('abort', terminate);
      clearTimeout(deadline);
      if (code === 0 && !stop.aborted) resolve();
      else reject(new CliError('SSH connection failed or the session ended with an error.', EXIT.connection));
    });
  });
}
