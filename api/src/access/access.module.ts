import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { CertificatesModule } from '../certificates/certificates.module';
import { DatabaseModule } from '../database/database.module';
import {
  AccessRequestsController,
  ServersController,
} from './access.controller';
import { AccessRepository } from './access.repository';
import { AccessService } from './access.service';
import { AccessRequestAdmissionGuard } from './access-request-admission.guard';

/**
 * RBAC authorization and access requests. Uses the authentication module's
 * access token guard, the shared database module and the certificates
 * module (issuance for approved requests that carry a public key, and the
 * shared request and write admission). Opens no sessions.
 */
@Module({
  imports: [DatabaseModule, AuthModule, CertificatesModule],
  controllers: [ServersController, AccessRequestsController],
  providers: [AccessRequestAdmissionGuard, AccessRepository, AccessService],
})
export class AccessModule {}
