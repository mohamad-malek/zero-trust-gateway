/**
 * First factor: directory password, resolved to a provisioned local account.
 *
 * Order of checks (inside one LDAPS session):
 *   1. directory lookup by username (service account, escaped filter); an
 *      unknown, ambiguous, incomplete, disabled or identity-less result is
 *      refused;
 *   2. local account by the stable directory id (ipaUniqueID → users.ldap_id),
 *      never by username; no account is ever created here;
 *   3. attempt admission (AttemptAdmission): the account's attempt lock
 *      (one credential check per account at a time, across all processes),
 *      then administrative LOCKED, temporary lockout and the per-window
 *      limit of confirmed failures, all BEFORE the password is tried;
 *   4. only then: bind as the user with the submitted password.
 * No user bind is ever made for a refused identity (unknown, filtered,
 * unprovisioned, disabled, locked or not admitted): such binds would reach
 * real directory accounts and could count against their directory password
 * policy. Response-time differences are reduced by bounded pacing in the
 * controller, not removed.
 *
 * A verified or invalid_password outcome carries its Attempt, which still
 * holds the account's attempt lock: the caller records the result
 * (recordFailure or completeLogin) and must call attempt.end() in a finally
 * block. Every other outcome has already released the lock.
 */
import { Injectable } from '@nestjs/common';
import {
  AccountStateRepository,
  type AccountState,
} from './account-state.repository';
import { AttemptAdmission, type Attempt } from './attempt-admission';
import { AttemptLockLostError } from './attempt-lock';
import { LdapDirectory } from './ldap/ldap-directory';

export type DenialReason =
  | 'unknown_user'
  | 'ambiguous_identity'
  | 'incomplete_directory_result'
  | 'invalid_identity'
  | 'directory_disabled'
  | 'not_provisioned'
  | 'account_locked'
  | 'temporarily_locked'
  | 'attempt_limit'
  | 'attempt_in_progress'
  | 'directory_rejected';

export type PrimaryOutcome =
  /** Refused; not counted as a password failure. */
  | {
      readonly kind: 'denied';
      readonly reason: DenialReason;
      readonly userId: string | null;
    }
  /** Wrong password for an admitted attempt: the caller records it. */
  | {
      readonly kind: 'invalid_password';
      readonly userId: string;
      readonly attempt: Attempt;
    }
  | {
      readonly kind: 'verified';
      readonly account: AccountState;
      readonly attempt: Attempt;
    };

const LOOKUP_DENIALS = {
  not_found: 'unknown_user',
  ambiguous: 'ambiguous_identity',
  incomplete: 'incomplete_directory_result',
  disabled: 'directory_disabled',
  invalid_identity: 'invalid_identity',
} as const satisfies Record<string, DenialReason>;

@Injectable()
export class PrimaryAuthenticator {
  constructor(
    private readonly directory: LdapDirectory,
    private readonly accounts: AccountStateRepository,
    private readonly admission: AttemptAdmission,
  ) {}

  /**
   * @throws LdapUnavailableError, AttemptLockLostError, or database errors
   * (the caller fails closed).
   */
  verify(username: string, password: string): Promise<PrimaryOutcome> {
    return this.directory.withSession(async (session) => {
      const entry = await session.lookup(username);
      if (entry.kind !== 'found') {
        return {
          kind: 'denied',
          reason: LOOKUP_DENIALS[entry.kind],
          userId: null,
        };
      }
      const account = await this.accounts.findByLdapId(entry.ldapId);
      if (account === null) {
        return { kind: 'denied', reason: 'not_provisioned', userId: null };
      }
      const admitted = await this.admission.admit(account.id);
      if (admitted.kind === 'refused') {
        return {
          kind: 'denied',
          reason:
            admitted.reason === 'not_found'
              ? 'not_provisioned'
              : admitted.reason,
          userId: admitted.reason === 'not_found' ? null : account.id,
        };
      }
      const attempt = admitted.attempt;
      // If the attempt loses its lock while the bind is in flight, close
      // the directory connection: the pending bind is rejected and its
      // result is never used.
      const cancel = (): void => session.abort();
      attempt.signal.addEventListener('abort', cancel, { once: true });
      let check;
      try {
        attempt.assertHeld();
        check = await session.verifyPassword(entry.dn, password);
        attempt.assertHeld();
      } catch (error: unknown) {
        // Directory failure or lost lock during the bind: no usable result,
        // nothing is recorded.
        const lost = !attempt.held;
        await attempt.end();
        throw lost ? new AttemptLockLostError() : error;
      } finally {
        attempt.signal.removeEventListener('abort', cancel);
      }
      if (check === 'invalid') {
        return { kind: 'invalid_password', userId: account.id, attempt };
      }
      if (check === 'rejected') {
        await attempt.end();
        return {
          kind: 'denied',
          reason: 'directory_rejected',
          userId: account.id,
        };
      }
      return { kind: 'verified', account, attempt };
    });
  }
}
