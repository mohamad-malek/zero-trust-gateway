/**
 * MFA activation issuance and enrollment.
 *
 * Issuance (POST /auth/mfa/activations, access token required):
 *   an ACTIVE, MFA-enabled holder of the senior role creates a random
 *   256-bit activation code for ANOTHER active account that has no enabled
 *   MFA. Only SHA-256(code) is stored; it expires after 15 minutes and
 *   replaces any earlier unused code. The code is returned once (no-store)
 *   and handed to the user out of band. The issuer's status, lockout and
 *   role are re-checked in the database after the issuer and target rows
 *   are locked (see AccountStateRepository.issueActivation).
 *
 * Enrollment start (POST /auth/mfa/enroll, no token):
 *   directory password + activation code. One conditional UPDATE consumes
 *   the code and stores the new encrypted secret as PENDING (mfa_enabled
 *   stays false). Returns the secret, otpauth URI, QR code and a 10-minute
 *   enrollment token bound to this exact pending secret.
 *
 * Enrollment confirmation (POST /auth/mfa/verify, enrollment token):
 *   a valid code for the pending secret enables MFA and records the step,
 *   so the same code cannot then be used to log in.
 *
 * Every password or code check runs inside an admitted attempt (see
 * AttemptAdmission), which holds the account's attempt lock: wrong
 * passwords and wrong codes are recorded as confirmed failures towards the
 * lockout; nothing else changes the failure state. Enrollment start and
 * confirmation are written on the attempt's lock session, so they cannot
 * take effect after the lock is lost. The attempt is always ended
 * (finally), which releases the lock.
 *
 * There is no public reset: enrollment refuses accounts whose MFA is
 * enabled, and issuance refuses them too. Interrupted enrollment is
 * recovered by issuing a new activation code (which also cancels the
 * unfinished one); a password alone never (re)enrolls MFA.
 */
import { createHash, randomBytes } from 'node:crypto';
import {
  ConflictException,
  ForbiddenException,
  Inject,
  Injectable,
} from '@nestjs/common';
import { toDataURL } from 'qrcode';
import {
  AccountStateRepository,
  type CurrentUser,
} from '../account-state.repository';
import { AttemptAdmission } from '../attempt-admission';
import { authFailed, authUnavailable } from '../auth-errors';
import { AUTH_CLOCK, type Clock } from '../clock';
import type {
  ActivationRequest,
  EnrollRequest,
  VerifyRequest,
} from '../dto/auth-requests';
import { LdapUnavailableError } from '../ldap/ldap-directory';
import { PrimaryAuthenticator } from '../primary-authenticator';
import { TokenService } from '../tokens/token.service';
import { MfaSecretCipher } from './mfa-secret-cipher';
import { generateTotpSecret, otpauthUri, verifyTotp } from './totp';

const ENROLL_FAILED = 'mfa.enrollment.failed';
export const NOT_PERMITTED_MESSAGE = 'Not permitted';
export const NOT_ELIGIBLE_MESSAGE =
  'Activation cannot be issued for this account';

export interface ActivationIssued {
  readonly activationCode: string;
  readonly expiresAt: string;
}

export interface EnrollmentMaterial {
  readonly secret: string;
  readonly otpauthUri: string;
  readonly qrCodeDataUrl: string;
  readonly enrollmentToken: string;
  readonly expiresIn: number;
}

function sha256(value: string | Uint8Array): Buffer {
  return createHash('sha256').update(value).digest();
}

/** base64url SHA-256 of an envelope: binds an enrollment token to it. */
export function envelopeFingerprint(envelope: Uint8Array): string {
  return sha256(envelope).toString('base64url');
}

@Injectable()
export class MfaService {
  constructor(
    private readonly primary: PrimaryAuthenticator,
    private readonly accounts: AccountStateRepository,
    private readonly admission: AttemptAdmission,
    private readonly cipher: MfaSecretCipher,
    private readonly tokens: TokenService,
    @Inject(AUTH_CLOCK) private readonly clock: Clock,
  ) {}

  async issueActivation(
    issuer: CurrentUser,
    request: ActivationRequest,
    source: string,
  ): Promise<ActivationIssued> {
    const code = randomBytes(32).toString('base64url');
    const result = await this.accounts.issueActivation(
      issuer.id,
      request.userId,
      sha256(code),
      { source },
    );
    if (result.kind === 'not_authorized') {
      throw new ForbiddenException(NOT_PERMITTED_MESSAGE);
    }
    if (result.kind === 'not_eligible') {
      throw new ConflictException(NOT_ELIGIBLE_MESSAGE);
    }
    return { activationCode: code, expiresAt: result.expiresAt.toISOString() };
  }

  async enroll(
    request: EnrollRequest,
    source: string,
  ): Promise<EnrollmentMaterial> {
    let outcome;
    try {
      outcome = await this.primary.verify(request.username, request.password);
    } catch (error: unknown) {
      if (error instanceof LdapUnavailableError) {
        await this.accounts
          .audit(ENROLL_FAILED, null, null, {
            reason: 'directory_unavailable',
            source,
          })
          .catch(() => undefined);
      }
      throw authUnavailable(error);
    }
    if (outcome.kind === 'denied') {
      await this.accounts.audit(ENROLL_FAILED, outcome.userId, null, {
        reason: outcome.reason,
        source,
      });
      throw authFailed();
    }
    const { attempt } = outcome;
    try {
      if (outcome.kind === 'invalid_password') {
        await this.accounts.recordFailure(attempt, ENROLL_FAILED, {
          reason: 'invalid_password',
          source,
        });
        throw authFailed();
      }
      // The password was right: nothing below is a guess, so nothing below
      // changes the failure state.
      const { account } = outcome;
      if (account.mfaEnabled) {
        // No replacement of enabled MFA through this endpoint.
        await this.accounts.audit(ENROLL_FAILED, account.id, null, {
          reason: 'mfa_already_enabled',
          source,
        });
        throw authFailed();
      }

      // Prepare everything that can fail BEFORE consuming the credential.
      const secret = generateTotpSecret();
      const uri = otpauthUri(account.username, secret);
      const qrCodeDataUrl = await toDataURL(uri, {
        errorCorrectionLevel: 'M',
      });
      const envelope = this.cipher.encrypt(
        Buffer.from(secret, 'ascii'),
        account.id,
      );

      attempt.assertHeld();
      const consumed = await this.accounts.consumeActivation(
        attempt,
        sha256(request.activationCode),
        envelope,
        { source },
      );
      if (!consumed) {
        // Wrong, expired, reused or revoked code, or a lost race for the
        // same code. Audited, not counted: a 256-bit code cannot be
        // guessed, and counting would let a duplicate submission lock the
        // account.
        await this.accounts.audit(ENROLL_FAILED, account.id, null, {
          reason: 'invalid_activation',
          source,
        });
        throw authFailed();
      }
      const token = this.tokens.issueEnrollmentToken(
        account.id,
        envelopeFingerprint(envelope),
      );
      return {
        secret,
        otpauthUri: uri,
        qrCodeDataUrl,
        enrollmentToken: token.token,
        expiresIn: token.expiresIn,
      };
    } finally {
      await attempt.end();
    }
  }

  async confirm(
    enrollmentToken: string | undefined,
    request: VerifyRequest,
    source: string,
  ): Promise<{ readonly mfaEnabled: true }> {
    let claims;
    try {
      claims = this.tokens.verifyEnrollmentToken(enrollmentToken);
    } catch {
      await this.accounts.audit(ENROLL_FAILED, null, null, {
        reason: 'invalid_enrollment_token',
        source,
      });
      throw authFailed();
    }
    const account = await this.accounts.findById(claims.userId);
    if (
      account === null ||
      account.status !== 'ACTIVE' ||
      account.temporarilyLocked ||
      account.mfaEnabled ||
      account.activationPending ||
      account.mfaSecretEnc === null ||
      !TokenService.fingerprintsEqual(
        envelopeFingerprint(account.mfaSecretEnc),
        claims.secretFingerprint,
      )
    ) {
      await this.accounts.audit(ENROLL_FAILED, account?.id ?? null, null, {
        reason: 'enrollment_state_invalid',
        source,
      });
      throw authFailed();
    }
    const envelope = account.mfaSecretEnc;
    const admitted = await this.admission.admit(account.id);
    if (admitted.kind === 'refused') {
      await this.accounts.audit(ENROLL_FAILED, account.id, null, {
        reason: admitted.reason,
        source,
      });
      throw authFailed();
    }
    const { attempt } = admitted;
    try {
      let secret: string;
      try {
        secret = this.cipher.decrypt(envelope, account.id).toString('ascii');
      } catch {
        await this.accounts.audit(ENROLL_FAILED, account.id, null, {
          reason: 'mfa_secret_unreadable',
          source,
        });
        throw authUnavailable();
      }
      attempt.assertHeld(); // no new check once the lock is known lost
      const step = verifyTotp(secret, request.totp, this.clock.nowMs());
      if (step === null) {
        // A wrong code is a guess: a confirmed failure.
        await this.accounts.recordFailure(attempt, ENROLL_FAILED, {
          reason: 'invalid_totp',
          source,
        });
        throw authFailed();
      }
      const enabled = await this.accounts.confirmEnrollment(
        attempt,
        envelope,
        step,
        { source, totpStep: step },
      );
      if (!enabled) {
        await this.accounts.audit(ENROLL_FAILED, account.id, null, {
          reason: 'enrollment_state_changed',
          source,
        });
        throw authFailed();
      }
    } finally {
      await attempt.end();
    }
    return { mfaEnabled: true };
  }
}
