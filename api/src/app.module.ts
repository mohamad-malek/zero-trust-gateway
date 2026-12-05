import { Module } from '@nestjs/common';
import { HealthModule } from './health/health.module';

/**
 * Root module of the modular monolith. Each feature lives in its own module
 * and is imported here when it is implemented.
 */
@Module({
  imports: [HealthModule],
})
export class AppModule {}
