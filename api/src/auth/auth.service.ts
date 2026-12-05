/**
 * POST /auth/login: directory password + TOTP → 30-minute access token.
 *
 *   1. first factor (PrimaryAuthenticator): LDAPS lookup, provisioned
 *      account, then ATTEMPT ADMISSION (the account's attempt lock, then
 *      ACTIVE, not temporarily locked, under the limit of confirmed
 *      failures), and only then the user's password bind;
 *   2. MFA must be enabled; the stored envelope is decrypted (user-bound);
 *   3. the code must match the previous, current or next 30 s step, and that
 *      step must be newer than the last accepted step;
 *   4. one conditional UPDATE on the locked row re-checks everything
 *      (including that the failure state is still the admitted one),
 *      stores the step and resets the failure state; the success audit
 *      event is in the same transaction;
 *   5. only after that commit is the token signed and returned.
 * The attempt lock is held from admission until the result is written and
 * is always released (finally). The result is written on the lock session,
 * so a request that lost its lock can neither log in nor change the
 * failure state (no token; 503). A wrong password or a wrong code is
 * recorded as one confirmed failure (recordFailure); a replayed step, a
 * lost race, MFA not enabled, or any error records nothing. Every refusal
 * returns the same 401.
 */
import { Inject, Injectable } from '@nestjs/common';
import {
  AccountStateRepository,
  type FailureDetails,
} from './account-state.repository';
import type { Attempt } from './attempt-admission';
import { authFailed, authUnavailable } from './auth-errors';
import { AUTH_CLOCK, type Clock } from './clock';
import type { LoginRequest } from './dto/auth-requests';
import { LdapUnavailableError } from './ldap/ldap-directory';
import { MfaSecretCipher, MfaSecretError } from './mfa/mfa-secret-cipher';
import { verifyTotp } from './mfa/totp';
import { PrimaryAuthenticator } from './primary-authenticator';
import { TokenService, type IssuedToken } from './tokens/token.service';

const FAILED = 'auth.login.failed';

@Injectable()
export class AuthService {
  constructor(
    private readonly primary: PrimaryAuthenticator,
    private readonly accounts: AccountStateRepository,
    private readonly cipher: MfaSecretCipher,
    private readonly tokens: TokenService,
    @Inject(AUTH_CLOCK) private readonly clock: Clock,
  ) {}

  async login(request: LoginRequest, source: string): Promise<IssuedToken> {
    let outcome;
    try {
      outcome = await this.primary.verify(request.username, request.password);
    } catch (error: unknown) {
      if (error instanceof LdapUnavailableError) {
        await this.accounts
          .audit(FAILED, null, null, {
            reason: 'directory_unavailable',
            source,
          })
          .catch(() => undefined);
      }
      throw authUnavailable(error);
    }

    if (outcome.kind === 'denied') {
      await this.accounts.audit(FAILED, outcome.userId, null, {
        reason: outcome.reason,
        source,
      });
      throw authFailed();
    }
    const { attempt } = outcome;
    try {
      if (outcome.kind === 'invalid_password') {
        await this.failed(attempt, 'invalid_password', source);
        throw authFailed();
      }
      const { account } = outcome;
      if (!account.mfaEnabled || account.mfaSecretEnc === null) {
        await this.accounts.audit(FAILED, account.id, null, {
          reason: 'mfa_not_enabled',
          source,
        });
        throw authFailed();
      }

      let secret: string;
      try {
        secret = this.cipher
          .decrypt(account.mfaSecretEnc, account.id)
          .toString('ascii');
      } catch (error: unknown) {
        if (error instanceof MfaSecretError) {
          await this.accounts.audit(FAILED, account.id, null, {
            reason: 'mfa_secret_unreadable',
            source,
          });
        }
        throw authUnavailable();
      }

      attempt.assertHeld(); // no new check once the lock is known lost
      const step = verifyTotp(secret, request.totp, this.clock.nowMs());
      if (step === null) {
        // A wrong code is a guess against the secret: a confirmed failure.
        await this.failed(attempt, 'invalid_totp', source);
        throw authFailed();
      }
      const last = account.mfaLastUsedStep;
      if (last !== null && BigInt(step) <= last) {
        // A correct code for an already accepted (or older) step: refused
        // and audited, not counted (it is not a guess, and counting it
        // would let a double-submitted code lock the account).
        await this.accounts.audit(FAILED, account.id, null, {
          reason: 'totp_replay',
          source,
        });
        throw authFailed();
      }

      const committed = await this.accounts.completeLogin(
        attempt,
        account.mfaSecretEnc,
        step,
        { source, totpStep: step },
      );
      if (!committed) {
        // The row changed after it was read: the step was accepted by a
        // concurrent request, the account was locked, its failure state or
        // MFA changed. Refused and audited (not counted: the credentials
        // were correct).
        await this.accounts.audit(FAILED, account.id, null, {
          reason: 'state_changed_or_replay',
          source,
        });
        throw authFailed();
      }
      // Signed only after the success transaction has committed.
      return this.tokens.issueAccessToken(account.id);
    } finally {
      await attempt.end();
    }
  }

  private async failed(
    attempt: Attempt,
    reason: FailureDetails['reason'],
    source: string,
  ): Promise<void> {
    await this.accounts.recordFailure(attempt, FAILED, { reason, source });
  }
}
