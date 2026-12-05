import { Inject, Injectable, type OnModuleDestroy } from '@nestjs/common';
import { PrismaClient } from '../generated/prisma/client';
import { createPrismaAdapter } from './database-client';
import type { DatabaseConfig } from './database-config';

export const DATABASE_CONFIG = Symbol('DATABASE_CONFIG');

/**
 * Nest provider for the Prisma Client. It connects lazily on the first
 * query and closes its pool when the application shuts down.
 */
@Injectable()
export class PrismaService extends PrismaClient implements OnModuleDestroy {
  constructor(@Inject(DATABASE_CONFIG) config: DatabaseConfig) {
    super({ adapter: createPrismaAdapter(config) });
  }

  async onModuleDestroy(): Promise<void> {
    await this.$disconnect();
  }
}
