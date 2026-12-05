/**
 * Operator command for the audit outbox: `npm run audit:outbox -- <command>`.
 *
 *   status                      number of pending events
 *   list [limit]                pending events (ids and fixed fields only)
 *   deliver [limit]             deliver pending events, oldest first
 *   inspect <id> [backend-pid]  committed evidence for an attempt/event id
 *
 * Connects with the DB_* settings from the environment, or from the file
 * named by ZT_ENV_FILE, as the OPERATOR role (the schema owner); the
 * runtime role is refused by the database. Verified TLS, as everywhere.
 * Prints only ids, counts and outcomes; errors are not echoed.
 */
import { Client } from 'pg';
import { DatabaseConfigError, loadDatabaseConfig } from './database-config';
import { createPoolConfig } from './pg-connection';
import {
  deliverPending,
  inspect,
  listPending,
  pendingCount,
} from './audit-outbox-operator';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const USAGE =
  'Usage: audit:outbox -- status | list [limit] | deliver [limit] | inspect <id> [backend-pid]\n';

function limitOf(raw: string | undefined): number | null {
  if (raw === undefined) return 100;
  return /^[0-9]{1,4}$/.test(raw) && Number(raw) >= 1 ? Number(raw) : null;
}

async function main(args: string[]): Promise<number> {
  const [command, first, second] = args;
  const envFile = process.env['ZT_ENV_FILE'];
  if (envFile !== undefined && envFile !== '') {
    try {
      process.loadEnvFile(envFile);
    } catch {
      process.stderr.write('Could not read the file named by ZT_ENV_FILE.\n');
      return 1;
    }
  }
  const out = (line: string): void => void process.stdout.write(`${line}\n`);
  const limit = limitOf(first);
  if (
    (command === 'list' || command === 'deliver') &&
    (limit === null || second !== undefined)
  ) {
    process.stderr.write(USAGE);
    return 2;
  }
  if (
    command === 'inspect' &&
    (first === undefined ||
      !UUID.test(first) ||
      (second !== undefined && !/^[0-9]{1,10}$/.test(second)))
  ) {
    process.stderr.write(USAGE);
    return 2;
  }
  if (!['status', 'list', 'deliver', 'inspect'].includes(command ?? '')) {
    process.stderr.write(USAGE);
    return 2;
  }
  const client = new Client(createPoolConfig(loadDatabaseConfig(process.env)));
  await client.connect();
  try {
    switch (command) {
      case 'status':
        out(`pending=${await pendingCount(client)}`);
        return 0;
      case 'list':
        for (const e of await listPending(client, limit ?? 100)) {
          out(
            `${e.eventId} ${e.createdAt.toISOString()} ${e.action} ${e.reason} actor=${e.actorId}`,
          );
        }
        return 0;
      case 'deliver': {
        const outcomes = await deliverPending(client, limit ?? 100);
        for (const [outcome, n] of Object.entries(outcomes)) {
          out(`${outcome}=${n}`);
        }
        out(`pending=${await pendingCount(client)}`);
        return Object.keys(outcomes).some((o) => o.startsWith('failed:'))
          ? 1
          : 0;
      }
      default: {
        const e = await inspect(
          client,
          first ?? '',
          second === undefined ? undefined : Number(second),
        );
        out(
          `outbox=${e.outboxState} auditEntries=${e.auditEntries} ` +
            `originalSessionAlive=${e.originalSessionAlive ?? 'not_checked'} ` +
            `conclusion=${e.conclusion}`,
        );
        return 0;
      }
    }
  } finally {
    await client.end();
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    const message =
      error instanceof DatabaseConfigError
        ? error.message
        : 'audit:outbox failed (database error; details withheld).';
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  },
);
