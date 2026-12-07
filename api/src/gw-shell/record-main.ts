/**
 * Entry point of the PAM session hook: /opt/gw/libexec/gw-auth-record, run
 * by pam_exec inside sshd, as root, for members of the gateway group only
 * (the launcher checks membership and passes a clean environment).
 *
 *   PAM_TYPE         open_session or close_session
 *   PAM_USER         the account sshd authenticated
 *   GW_PAM_UID       that account's UID (from `id`, set by the launcher)
 *   SSH_AUTH_INFO_0  what sshd accepted; it must be exactly one publickey
 *                    line with an ssh-ed25519 certificate
 *
 * open_session writes the record (session-record.ts), close_session removes
 * it. It may be called more than once per session. It prints nothing; a
 * failure only means that the gateway shell will refuse the session (the PAM
 * line is "optional", so no login depends on it).
 */
import { isAllowedPrincipal } from '../certificates/certificate-profile';
import { parseAuthInfo } from './auth-info';
import {
  SYSTEM_RECORD_STORE,
  readAuditContext,
  removeSessionRecord,
  writeSessionRecord,
  type AuditContext,
  type Authentication,
  type RecordStore,
} from './session-record';

function authentication(
  env: Readonly<Record<string, string | undefined>>,
  audit: AuditContext,
): Authentication | null {
  const username = env['PAM_USER'];
  // The login UID the kernel holds must be the authenticated account's own.
  if (!isAllowedPrincipal(username) || env['GW_PAM_UID'] !== audit.loginUid) {
    return null;
  }
  try {
    return {
      username,
      certificate: parseAuthInfo(env['SSH_AUTH_INFO_0'] ?? ''),
    };
  } catch {
    return null;
  }
}

/** True if the event was applied; false means no usable record. */
export function runRecordHook(
  env: Readonly<Record<string, string | undefined>>,
  audit: AuditContext | null,
  store: RecordStore = SYSTEM_RECORD_STORE,
): boolean {
  if (audit === null) {
    return false;
  }
  switch (env['PAM_TYPE']) {
    case 'open_session':
      return writeSessionRecord(audit, authentication(env, audit), store);
    case 'close_session':
      return removeSessionRecord(audit, store);
    default:
      return false;
  }
}

if (require.main === module) {
  try {
    process.exit(runRecordHook(process.env, readAuditContext()) ? 0 : 1);
  } catch {
    process.exit(1);
  }
}
