import { Module } from '@nestjs/common';
import { AccessModule } from './access/access.module';
import { AuthModule } from './auth/auth.module';
import { HealthModule } from './health/health.module';
import { SessionsModule } from './sessions/sessions.module';

/**
 * Root module of the modular monolith. Each feature lives in its own module
 * and is imported here when it is implemented.
 */
@Module({
  imports: [HealthModule, AuthModule, AccessModule, SessionsModule],
})
export class AppModule {}
