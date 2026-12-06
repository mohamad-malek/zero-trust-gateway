import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { DatabaseModule } from '../database/database.module';
import { AccessRequestAdmission } from '../access/access-request-admission';
import { AccessRequestAdmissionGuard } from '../access/access-request-admission.guard';
import { AccessWriteAdmission } from '../access/access-write-admission';
import {
  CERTIFICATE_CONFIG,
  loadCertificateConfig,
} from './certificate-config';
import { CertificatesController } from './certificates.controller';
import { CertificatesRepository } from './certificates.repository';
import { CertificatesService } from './certificates.service';
import { SshCertificateAuthority } from './ssh-certificate-authority';

/**
 * SSH user certificates: issuance (used by the access-request flow) and
 * revocation with an OpenSSH KRL. Owns the two shared admission limits:
 *   - AccessRequestAdmission: one set of per-process permits for BOTH
 *     write routes (POST /access/requests and POST /certificates/:id/revoke),
 *     taken before the account lookup;
 *   - AccessWriteAdmission: decision, issuance and revocation transactions
 *     together stay within the same limit of the shared database pool.
 */
@Module({
  imports: [DatabaseModule, AuthModule],
  controllers: [CertificatesController],
  providers: [
    {
      provide: CERTIFICATE_CONFIG,
      useFactory: () => loadCertificateConfig(process.env),
    },
    AccessRequestAdmission,
    AccessRequestAdmissionGuard,
    AccessWriteAdmission,
    SshCertificateAuthority,
    CertificatesRepository,
    CertificatesService,
  ],
  exports: [
    CertificatesService,
    AccessRequestAdmission,
    AccessWriteAdmission,
    SshCertificateAuthority,
  ],
})
export class CertificatesModule {}
