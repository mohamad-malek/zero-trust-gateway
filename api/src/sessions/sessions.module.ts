import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { CertificatesModule } from '../certificates/certificates.module';
import { DatabaseModule } from '../database/database.module';
import { InternalController } from './internal.controller';
import { InternalServiceGuard } from './internal-service.guard';
import {
  AuditController,
  SessionAdminController,
} from './session-admin.controller';
import { SessionAdminRepository } from './session-admin.repository';
import { SessionAdminService } from './session-admin.service';
import { SessionReconciler } from './session-reconciler';
import { SESSION_CONFIG, loadSessionConfig } from './session-config';
import { SessionsRepository } from './sessions.repository';
import { SessionsService } from './sessions.service';

/**
 * Gateway sessions: the internal grant check (with the atomic session claim
 * and the second-hop certificate), heartbeat and session
 * end, used only by the gateway shell on this host (disabled, 503, unless
 * the session settings are set); and the dashboard-facing session, audit,
 * recording and termination endpoints, plus the stale-row reconciler.
 */
@Module({
  imports: [DatabaseModule, AuthModule, CertificatesModule],
  controllers: [InternalController, SessionAdminController, AuditController],
  providers: [
    {
      provide: SESSION_CONFIG,
      useFactory: () => loadSessionConfig(process.env),
    },
    InternalServiceGuard,
    SessionsRepository,
    SessionsService,
    SessionAdminRepository,
    SessionAdminService,
    SessionReconciler,
  ],
})
export class SessionsModule {}
