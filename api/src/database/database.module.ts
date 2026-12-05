import { Module } from '@nestjs/common';
import { loadDatabaseConfig } from './database-config';
import { DATABASE_CONFIG, PrismaService } from './prisma.service';

/**
 * Database access for feature modules. Configuration is validated when the
 * module is created; invalid settings stop startup.
 *
 * Imported by the authentication module (the first feature that needs it),
 * which also uses the validated configuration for its attempt-lock pool.
 */
@Module({
  providers: [
    {
      provide: DATABASE_CONFIG,
      useFactory: () => loadDatabaseConfig(process.env),
    },
    PrismaService,
  ],
  exports: [PrismaService, DATABASE_CONFIG],
})
export class DatabaseModule {}
