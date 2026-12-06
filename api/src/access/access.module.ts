import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { DatabaseModule } from '../database/database.module';
import {
  AccessRequestsController,
  ServersController,
} from './access.controller';
import { AccessRepository } from './access.repository';
import { AccessService } from './access.service';
import { AccessWriteAdmission } from './access-write-admission';
import { AccessRequestAdmission } from './access-request-admission';
import { AccessRequestAdmissionGuard } from './access-request-admission.guard';

/**
 * RBAC authorization and access requests. Uses the authentication module's
 * access token guard and the shared database module. Issues no
 * certificates and opens no sessions.
 */
@Module({
  imports: [DatabaseModule, AuthModule],
  controllers: [ServersController, AccessRequestsController],
  providers: [
    AccessRequestAdmission,
    AccessRequestAdmissionGuard,
    AccessWriteAdmission,
    AccessRepository,
    AccessService,
  ],
})
export class AccessModule {}
