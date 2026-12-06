/**
 * Entry point of the SESSION stage: /opt/gw/libexec/gw-session, started by
 * the front stage through sudo as the gateway shell's service account.
 *
 * This is the only code that holds the internal service credential, and it
 * runs under a different Unix account than the user, so the user cannot read
 * it, trace this process or read the throw-away key. It never runs as root
 * and never reads the CA key or the CA agent socket: signing is done by the
 * API.
 *
 * Inputs and where they come from:
 *   SUDO_USER / SUDO_UID   the Unix account of the SSH session. sudo sets
 *                          them from the real caller and overwrites any
 *                          value the caller supplied.
 *   GW_TARGET              the validated target name (front stage)
 *   GW_USER_CERT           the certificate sshd authenticated (front stage)
 *   TERM                   the terminal type (pattern-checked)
 * Only GW_TARGET, GW_USER_CERT and TERM are kept by sudo (env_keep); the
 * API checks the certificate's signature, serial and owner itself, and the
 * certificate's principal must equal SUDO_USER, so these values can name
 * nothing but the caller's own certificate. All settings come from the
 * root-owned configuration file, never from the environment.
 */
import { isAllowedPrincipal } from '../certificates/certificate-profile';
import { loadShellConfig, readToken } from './shell-config';
import { runGatewaySession } from './session-runner';
import { UsageError, parseTarget } from './target';

const CERTIFICATE_LINE =
  /^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/]{1,4000}={0,2}$/;
const TERM_PATTERN = /^[A-Za-z0-9._+-]{1,32}$/;

export interface SessionIdentity {
  readonly username: string;
  readonly certificate: string;
}

/**
 * The caller's identity from what sudo provides, or null (fail closed). Root
 * is refused: the stage must run as the service account, never as root, and
 * never directly without sudo (a direct run has no SUDO_USER and, as the
 * user, cannot read the service token anyway).
 */
export function sessionIdentity(
  env: Readonly<Record<string, string | undefined>>,
  processUid: number,
): SessionIdentity | null {
  const username = env['SUDO_USER'];
  const uid = env['SUDO_UID'];
  const certificate = env['GW_USER_CERT'];
  if (
    processUid === 0 ||
    typeof username !== 'string' ||
    !isAllowedPrincipal(username) ||
    typeof uid !== 'string' ||
    !/^[1-9][0-9]{0,9}$/.test(uid) ||
    typeof certificate !== 'string' ||
    !CERTIFICATE_LINE.test(certificate)
  ) {
    return null;
  }
  return { username, certificate };
}

async function main(): Promise<number> {
  const env = process.env;
  const identity = sessionIdentity(env, process.getuid?.() ?? 0);
  if (identity === null) {
    process.stderr.write('Session could not be started.\r\n');
    return 1;
  }
  const { username, certificate } = identity;
  let target: string;
  try {
    target = parseTarget(env['GW_TARGET']);
  } catch (error: unknown) {
    process.stderr.write(
      `${error instanceof UsageError ? error.message : 'Session could not be started.'}\r\n`,
    );
    return 2;
  }
  const term = env['TERM'];
  const config = loadShellConfig();
  const token = readToken(config.tokenFile);
  return runGatewaySession(
    { target, username, certificate },
    {
      config,
      token,
      stdin: process.stdin,
      stdout: process.stdout,
      stderr: process.stderr,
      signals: process,
      ...(term !== undefined && TERM_PATTERN.test(term) ? { term } : {}),
    },
  );
}

if (require.main === module) {
  main().then(
    (code) => process.exit(code),
    () => {
      process.stderr.write('Session could not be started.\r\n');
      process.exit(1);
    },
  );
}
