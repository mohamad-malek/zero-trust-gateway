/**
 * Entry point of the FRONT stage: /opt/gw/bin/gw-shell, the forced command
 * of every user certificate (and ForceCommand in sshd_config).
 *
 * It runs as the connecting user, holds no secret and opens no network
 * connection. It does only what must happen under the user's account:
 *   1. Validate SSH_ORIGINAL_COMMAND: exactly one server name, otherwise a
 *      fixed usage message (this rejects arbitrary commands, scp, sftp).
 *   2. Read the certificate sshd authenticated (SSH_USER_AUTH, a file only
 *      this user can read; see auth-info.ts).
 *   3. Start the SESSION stage as the service account with sudo, passing the
 *      target and the certificate in two environment variables, and
 *      relaying the terminal (stdio is inherited) and the signals.
 *
 * sudo must be configured (deployment, Gate G) so that users of the gateway
 * group may run exactly /opt/gw/libexec/gw-session as the service account,
 * without a password and without extra arguments, and keep only GW_TARGET,
 * GW_USER_CERT and TERM from the environment. See gw-shell/README.md.
 */
import { spawn } from 'node:child_process';
import { AuthInfoError, readUserCertificate } from './auth-info';
import { UsageError, parseTarget } from './target';

export const SUDO_PATH = '/usr/bin/sudo';
export const SERVICE_ACCOUNT = 'gwshell';
export const SESSION_PROGRAM = '/opt/gw/libexec/gw-session';
const TERM_PATTERN = /^[A-Za-z0-9._+-]{1,32}$/;

/** sudo arguments: no prompt, the service account, nothing else. */
export const SUDO_ARGS: readonly string[] = Object.freeze([
  '-n',
  '-u',
  SERVICE_ACCOUNT,
  '--',
  SESSION_PROGRAM,
]);

export function sessionEnvironment(
  target: string,
  certificate: string,
  term: string | undefined,
): Record<string, string> {
  return {
    PATH: '/usr/bin:/bin',
    GW_TARGET: target,
    GW_USER_CERT: certificate,
    ...(term !== undefined && TERM_PATTERN.test(term) ? { TERM: term } : {}),
  };
}

function main(): void {
  let target: string;
  let certificate: string;
  try {
    target = parseTarget(process.env['SSH_ORIGINAL_COMMAND']);
  } catch (error: unknown) {
    process.stderr.write(
      `${error instanceof UsageError ? error.message : 'Session could not be started.'}\r\n`,
    );
    process.exit(2);
  }
  try {
    certificate = readUserCertificate(process.env);
  } catch (error: unknown) {
    process.stderr.write(
      `${error instanceof AuthInfoError ? 'Authentication information is not available.' : 'Session could not be started.'}\r\n`,
    );
    process.exit(1);
  }
  const child = spawn(SUDO_PATH, [...SUDO_ARGS], {
    shell: false,
    stdio: 'inherit',
    env: sessionEnvironment(target, certificate, process.env['TERM']),
  });
  // sudo relays these to the session stage; the front stage only waits.
  for (const signal of ['SIGHUP', 'SIGTERM', 'SIGQUIT'] as const) {
    process.on(signal, () => child.kill(signal));
  }
  child.on('error', () => {
    process.stderr.write('Session could not be started.\r\n');
    process.exit(1);
  });
  child.on('close', (code) => process.exit(code ?? 1));
}

if (require.main === module) {
  main();
}
