/**
 * Command-line entry for the seed: `npm run db:seed`.
 *
 * Reads DB_* settings from the environment, or from the file named by
 * ZT_ENV_FILE (variables already set in the environment win). Prints only
 * counts and fixed messages; connection details and errors are not echoed.
 */
import { createPrismaClient } from './database-client';
import { DatabaseConfigError, loadDatabaseConfig } from './database-config';
import { runSeed } from './seed';

async function main(): Promise<number> {
  const envFile = process.env['ZT_ENV_FILE'];
  if (envFile !== undefined && envFile !== '') {
    try {
      process.loadEnvFile(envFile);
    } catch {
      process.stderr.write('Could not read the file named by ZT_ENV_FILE.\n');
      return 1;
    }
  }
  const prisma = createPrismaClient(loadDatabaseConfig(process.env));
  try {
    const summary = await runSeed(prisma);
    process.stdout.write(
      `Seed complete: ${summary.rolesCreated} roles, ` +
        `${summary.serversCreated} servers, ` +
        `${summary.grantsCreated} grants created.\n`,
    );
    return 0;
  } finally {
    await prisma.$disconnect();
  }
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    const message =
      error instanceof DatabaseConfigError
        ? error.message
        : 'Seed failed (database error; details withheld).';
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  },
);
