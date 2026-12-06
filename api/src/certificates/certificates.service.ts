/**
 * SSH certificate issuance (called by the access-request flow) and
 * revocation (POST /certificates/:id/revoke).
 *
 * HTTP outcomes:
 *   issuance    401 account no longer usable; 403 "Certificate not issued"
 *               when the fresh recheck refuses (authorization changed,
 *               stale or already-used approval, principal not allowed, no
 *               time left); 503 when certificates are not configured, or on
 *               any signing, database, audit or unknown-COMMIT failure.
 *   revocation  401 actor no longer usable; 404 missing OR not the caller's
 *               and the caller is not a revoker (same body); 409 already
 *               revoked; 503 not configured, KRL or database failure.
 */
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import type { CurrentUser } from '../auth/account-state.repository';
import { authRequired } from '../auth/auth-errors';
import { accessUnavailable, notFound } from '../access/access-errors';
import { INVALID_REQUEST_MESSAGE } from '../access/dto/access-requests';
import {
  CertificatesRepository,
  type IssuedCertificate,
  type RevocationReason,
} from './certificates.repository';
import { SshCertificateAuthority } from './ssh-certificate-authority';
import type { SshPublicKey } from './ssh-public-key';

export const CERTIFICATE_NOT_ISSUED_MESSAGE = 'Certificate not issued';
export const ALREADY_REVOKED_MESSAGE = 'Certificate already revoked';

/** Response shape of an issued certificate (all public data). */
export interface CertificateView {
  readonly id: string;
  readonly serial: string;
  readonly keyId: string;
  readonly principals: readonly string[];
  readonly caFingerprint: string;
  readonly publicKeyFingerprint: string;
  readonly validFrom: string;
  readonly validUntil: string;
  /** OpenSSH certificate line for ssh -o CertificateFile=... */
  readonly certificate: string;
}

export interface RevocationView {
  readonly certificateId: string;
  readonly serial: string;
  readonly caFingerprint: string;
  readonly revoked: true;
  readonly revokedAt: string;
  readonly revocationReason: RevocationReason;
}

function toView(certificate: IssuedCertificate): CertificateView {
  return {
    id: certificate.id,
    serial: certificate.serial.toString(10),
    keyId: certificate.keyId,
    principals: [...certificate.principals],
    caFingerprint: certificate.caFingerprint,
    publicKeyFingerprint: certificate.publicKeyFingerprint,
    validFrom: certificate.validFrom.toISOString(),
    validUntil: certificate.validUntil.toISOString(),
    certificate: certificate.certificate,
  };
}

@Injectable()
export class CertificatesService {
  constructor(
    private readonly repository: CertificatesRepository,
    private readonly authority: SshCertificateAuthority,
  ) {}

  /**
   * Checks, BEFORE anything is recorded, that a certificate could be issued
   * for this key: certificates are configured (else 503) and the key is not
   * the CA's own key (400).
   */
  assertIssuable(subject: SshPublicKey): void {
    if (!this.authority.enabled) {
      throw accessUnavailable();
    }
    if (subject.blob.equals(this.authority.ca.blob)) {
      throw new BadRequestException(INVALID_REQUEST_MESSAGE);
    }
  }

  /** Issues the certificate of a just-approved request (see repository). */
  async issueForRequest(
    user: CurrentUser,
    requestId: string,
    subject: SshPublicKey,
  ): Promise<CertificateView> {
    const result = await this.repository.issue({
      requestId,
      userId: user.id,
      subject,
    });
    switch (result.kind) {
      case 'account_ineligible':
        throw authRequired();
      case 'refused':
        throw new ForbiddenException(CERTIFICATE_NOT_ISSUED_MESSAGE);
      case 'issued':
        return toView(result.certificate);
    }
  }

  async revoke(
    user: CurrentUser,
    certificateId: string,
    reason: RevocationReason,
  ): Promise<RevocationView> {
    if (!this.authority.enabled) {
      throw accessUnavailable();
    }
    const result = await this.repository.revoke({
      certificateId,
      actorId: user.id,
      reason,
    });
    switch (result.kind) {
      case 'account_ineligible':
        throw authRequired();
      case 'not_found':
        throw notFound();
      case 'already_revoked':
        throw new ConflictException(ALREADY_REVOKED_MESSAGE);
      case 'revoked':
        return {
          certificateId: result.certificate.id,
          serial: result.certificate.serial.toString(10),
          caFingerprint: result.certificate.caFingerprint,
          revoked: true,
          revokedAt: result.certificate.revokedAt.toISOString(),
          revocationReason: result.certificate.reason,
        };
    }
  }
}
