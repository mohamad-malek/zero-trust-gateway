/**
 * Prisma Client construction over the verified-TLS `pg` pool.
 */
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from '../generated/prisma/client';
import { DATABASE_SCHEMA, type DatabaseConfig } from './database-config';
import { createPoolConfig } from './pg-connection';

/** pg driver adapter bound to the "gateway" schema. */
export function createPrismaAdapter(config: DatabaseConfig): PrismaPg {
  return new PrismaPg(createPoolConfig(config), { schema: DATABASE_SCHEMA });
}

/** Standalone Prisma Client (scripts and tests; Nest uses PrismaService). */
export function createPrismaClient(config: DatabaseConfig): PrismaClient {
  return new PrismaClient({ adapter: createPrismaAdapter(config) });
}
