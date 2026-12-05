import { Module } from '@nestjs/common';
import { loadDatabaseConfig } from './database-config';
import { DATABASE_CONFIG, PrismaService } from './prisma.service';

/**
 * Database access for feature modules. Configuration is validated when the
 * module is created; invalid settings stop startup.
 *
 * Not imported by AppModule yet: the first feature that needs the database
 * (authentication) will import it.
 */
@Module({
  providers: [
    {
      provide: DATABASE_CONFIG,
      useFactory: () => loadDatabaseConfig(process.env),
    },
    PrismaService,
  ],
  exports: [PrismaService],
})
export class DatabaseModule {}
