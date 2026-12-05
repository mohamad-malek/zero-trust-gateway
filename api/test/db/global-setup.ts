/**
 * Runs once before the real-database tests: empties the isolated test
 * schema and applies all migrations with the Prisma CLI, exactly as a
 * deployment would (migration role, verified TLS).
 */
import { loadTestEnv, resetTestSchema, runPrisma } from './db-test-env';

export default async function globalSetup(): Promise<void> {
  loadTestEnv();
  await resetTestSchema();
  const result = runPrisma(['migrate', 'deploy']);
  process.stdout.write(
    `\n[db-setup] prisma migrate deploy:\n${result.output}\n`,
  );
  if (result.status !== 0) {
    throw new Error('prisma migrate deploy failed (see output above)');
  }
}
