/**
 * The API's view of the SSH user CA: sign through the agent, publish the
 * KRL. Disabled (null configuration) means every operation fails closed.
 */
import { Inject, Injectable } from '@nestjs/common';
import {
  CERTIFICATE_CONFIG,
  type CertificateConfig,
} from './certificate-config';
import {
  publishKrl,
  signCertificate,
  type KrlOutcome,
  type SignRequest,
} from './ssh-keygen';
import type { SshPublicKey } from './ssh-public-key';

/** Certificates are not configured on this server (fail closed: 503). */
export class CertificatesDisabledError extends Error {
  constructor() {
    super('SSH certificates are not configured');
    this.name = 'CertificatesDisabledError';
  }
}

@Injectable()
export class SshCertificateAuthority {
  constructor(
    @Inject(CERTIFICATE_CONFIG)
    private readonly config: CertificateConfig | null,
  ) {}

  get enabled(): boolean {
    return this.config !== null;
  }

  /** The CA public key (fingerprint is stored with every certificate). */
  get ca(): SshPublicKey {
    return this.configured().ca;
  }

  /** Signs and fully verifies one user certificate. */
  sign(request: SignRequest): Promise<string> {
    return signCertificate(this.configured(), request);
  }

  /**
   * Makes the published KRL list these revoked serials of this CA (verify
   * first, merge only what is missing, never remove), under the KRL lock.
   */
  publishRevocations(serials: readonly bigint[]): Promise<KrlOutcome> {
    return publishKrl(this.configured(), serials);
  }

  private configured(): CertificateConfig {
    if (this.config === null) {
      throw new CertificatesDisabledError();
    }
    return this.config;
  }
}
