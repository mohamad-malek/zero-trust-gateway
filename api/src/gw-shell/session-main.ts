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
 *   GW_USER_CERT           a CLAIM of the certificate sshd authenticated
 *   TERM                   the terminal type (pattern-checked)
 * The account may run this program directly through sudo with any value in
 * the kept variables, and a certificate is public. So GW_USER_CERT is only
 * accepted if it equals the one in the root-owned record that sshd's PAM
 * hook wrote for THIS process's kernel audit session and login UID
 * (session-record.ts). Without that, nothing else happens: the configuration
 * and the token are not read, the API is not called and ssh is not started.
 * The API then verifies the certificate's signature, serial and owner, and
 * its principal against SUDO_USER. All settings come from the root-owned
 * configuration file, never from the environment.
 */
import { isAllowedPrincipal } from '../certificates/certificate-profile';
import { loadShellConfig, readToken } from './shell-config';
import {
  SYSTEM_RECORD_STORE,
  readAuditContext,
  verifySessionRecord,
  type AuditContext,
  type RecordStore,
} from './session-record';
import { runGatewaySession, type SessionRequest } from './session-runner';
import { UsageError, parseTarget } from './target';

const CERTIFICATE_LINE =
  /^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/]{1,4000}={0,2}$/;
const TERM_PATTERN = /^[A-Za-z0-9._+-]{1,32}$/;

export interface SessionIdentity {
  readonly username: string;
  readonly uid: string;
  readonly certificate: string;
}

/**
 * The caller's identity from what sudo provides, or null (fail closed). Root
 * is refused: the stage must run as the service account, never as root, and
 * never directly without sudo (a direct run has no SUDO_USER and, as the
 * user, cannot read the service token anyway). The certificate is still only
 * claimed here; runSessionStage checks it against the session record.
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
  return { username, uid, certificate };
}

export interface SessionStage {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly processUid: number;
  /** Kernel audit identity of this process (never from the environment). */
  readonly audit: AuditContext | null;
  readonly recordStore: RecordStore;
  readonly stderr: { write(text: string): unknown };
  /** Reads the settings and the token, calls the API and runs the relay. */
  readonly start: (
    request: SessionRequest,
    term: string | undefined,
  ) => Promise<number>;
}

export async function runSessionStage(stage: SessionStage): Promise<number> {
  const { env, stderr } = stage;
  const identity = sessionIdentity(env, stage.processUid);
  if (
    identity === null ||
    !verifySessionRecord(identity, stage.audit, stage.recordStore)
  ) {
    stderr.write('Session could not be started.\r\n');
    return 1;
  }
  const { username, certificate } = identity;
  let target: string;
  try {
    target = parseTarget(env['GW_TARGET']);
  } catch (error: unknown) {
    stderr.write(
      `${error instanceof UsageError ? error.message : 'Session could not be started.'}\r\n`,
    );
    return 2;
  }
  const term = env['TERM'];
  return stage.start(
    { target, username, certificate },
    term !== undefined && TERM_PATTERN.test(term) ? term : undefined,
  );
}

function startSession(
  request: SessionRequest,
  term: string | undefined,
): Promise<number> {
  const config = loadShellConfig();
  const token = readToken(config.tokenFile);
  return runGatewaySession(request, {
    config,
    token,
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    signals: process,
    ...(term !== undefined ? { term } : {}),
  });
}

async function main(): Promise<number> {
  return runSessionStage({
    env: process.env,
    processUid: process.getuid?.() ?? 0,
    audit: readAuditContext(),
    recordStore: SYSTEM_RECORD_STORE,
    stderr: process.stderr,
    start: startSession,
  });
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
