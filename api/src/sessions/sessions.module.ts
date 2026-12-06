import { Module } from '@nestjs/common';
import { CertificatesModule } from '../certificates/certificates.module';
import { DatabaseModule } from '../database/database.module';
import { InternalController } from './internal.controller';
import { InternalServiceGuard } from './internal-service.guard';
import { SESSION_CONFIG, loadSessionConfig } from './session-config';
import { SessionsRepository } from './sessions.repository';
import { SessionsService } from './sessions.service';

/**
 * Gateway sessions: the internal grant check (with the atomic session claim
 * and the second-hop certificate) and session end, used only by the gateway
 * shell on this host. Disabled (503) unless the session settings are set.
 */
@Module({
  imports: [DatabaseModule, CertificatesModule],
  controllers: [InternalController],
  providers: [
    {
      provide: SESSION_CONFIG,
      useFactory: () => loadSessionConfig(process.env),
    },
    InternalServiceGuard,
    SessionsRepository,
    SessionsService,
  ],
})
export class SessionsModule {}
