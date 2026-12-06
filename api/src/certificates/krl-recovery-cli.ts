/**
 * Operator command for manual KRL recovery: `npm run krl:recover -- ...`
 * (README "KRL recovery"). Never copy an older KRL over SSH_KRL_FILE
 * directly: use these two steps.
 *
 *   lockdown [--base <krl>]
 *       Certificate authentication for the user CA is refused from here on
 *       (the CA key is listed as revoked). Plain keys and other CAs, such as
 *       the maintenance login, are not affected. Default base: the current
 *       KRL. No database access.
 *
 *   reconcile --base <trusted-krl> [--include <krl>]...
 *             [--unknown-commit <certificate-id>]... [--unknown-commits-complete]
 *       Only from the lockdown state. Rebuilds the KRL from the trusted base
 *       with every revoked serial (current KRL, included KRLs, database,
 *       unknown-COMMIT certificates), verifies it is complete, fsyncs and
 *       installs it in two steps: first the complete KRL still locked down
 *       (rename + directory fsync), then the complete KRL without the lock.
 *       If the last directory fsync fails, the locked-down KRL is put back.
 *       Certificates are accepted again only after every step succeeded;
 *       any refusal or failure keeps the lockdown.
 *
 * Settings: SSH_CA_PUBLIC_KEY_FILE, SSH_CA_AGENT_SOCKET, SSH_KRL_FILE (as
 * for the API) and, for reconcile, DB_* (any role that can read
 * gateway.certificates), from the environment or the file named by
 * ZT_ENV_FILE. Prints only counts, fixed reasons and outcomes.
 * Exit codes: 0 done, 1 refused or failed (KRL unchanged), 2 usage.
 */
import { Client } from 'pg';
import {
  DatabaseConfigError,
  loadDatabaseConfig,
} from '../database/database-config';
import { createPoolConfig } from '../database/pg-connection';
import {
  CertificateConfigError,
  loadCertificateConfig,
} from './certificate-config';
import { collectRevocations } from './krl-recovery';
import {
  KrlRecoveryError,
  lockdownKrl,
  reconcileKrl,
  SshKeygenError,
} from './ssh-keygen';

const USAGE =
  'Usage: krl:recover -- lockdown [--base <krl>]\n' +
  '       krl:recover -- reconcile --base <trusted-krl> [--include <krl>]...\n' +
  '                      [--unknown-commit <certificate-id>]... [--unknown-commits-complete]\n';

interface Parsed {
  readonly command: 'lockdown' | 'reconcile';
  readonly base: string | undefined;
  readonly include: string[];
  readonly unknownCommit: string[];
  readonly complete: boolean;
}

function parse(args: readonly string[]): Parsed | null {
  const [command, ...rest] = args;
  if (command !== 'lockdown' && command !== 'reconcile') return null;
  let base: string | undefined;
  const include: string[] = [];
  const unknownCommit: string[] = [];
  let complete = false;
  for (let i = 0; i < rest.length; i += 1) {
    const flag = rest[i];
    if (flag === '--unknown-commits-complete' && command === 'reconcile') {
      complete = true;
      continue;
    }
    const value = rest[i + 1];
    if (value === undefined || value.startsWith('--')) return null;
    i += 1;
    if (flag === '--base' && base === undefined) base = value;
    else if (flag === '--include' && command === 'reconcile')
      include.push(value);
    else if (flag === '--unknown-commit' && command === 'reconcile')
      unknownCommit.push(value);
    else return null;
  }
  if (command === 'reconcile' && base === undefined) return null;
  return { command, base, include, unknownCommit, complete };
}

async function main(args: string[]): Promise<number> {
  const parsed = parse(args);
  if (parsed === null) {
    process.stderr.write(USAGE);
    return 2;
  }
  const envFile = process.env['ZT_ENV_FILE'];
  if (envFile !== undefined && envFile !== '') {
    try {
      process.loadEnvFile(envFile);
    } catch {
      process.stderr.write('Could not read the file named by ZT_ENV_FILE.\n');
      return 1;
    }
  }
  const config = loadCertificateConfig(process.env);
  if (config === null) {
    process.stderr.write('SSH certificate settings are not configured.\n');
    return 1;
  }
  if (parsed.command === 'lockdown') {
    await lockdownKrl(config, parsed.base);
    process.stdout.write(
      'lockdown: the KRL now revokes the user CA key; every certificate of this CA is refused.\n',
    );
    return 0;
  }
  const client = new Client(createPoolConfig(loadDatabaseConfig(process.env)));
  await client.connect();
  try {
    const summary = await reconcileKrl(config, {
      baseFile: parsed.base ?? '',
      includeFiles: parsed.include,
      collect: (ranges) =>
        collectRevocations(
          client,
          config.ca.fingerprint,
          {
            unknownCommitIds: parsed.unknownCommit,
            unknownCommitsComplete: parsed.complete,
          },
          ranges,
        ),
    });
    process.stdout.write(
      `reconciled: serials=${summary.serials} krlRanges=${summary.krlRanges}; ` +
        'the KRL is complete and fsynced; certificate authentication is allowed again.\n',
    );
    return 0;
  } finally {
    await client.end();
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    let message = 'krl:recover failed (details withheld).';
    if (
      error instanceof KrlRecoveryError ||
      error instanceof SshKeygenError ||
      error instanceof DatabaseConfigError ||
      error instanceof CertificateConfigError
    ) {
      message = error.message;
    }
    const after =
      error instanceof SshKeygenError && error.stage === 'krl dir sync'
        ? 'The lockdown KRL is installed but may not survive a power loss: run lockdown again.'
        : 'Certificates are not allowed again by this step: a lockdown in place stays in place (check: ssh-keygen -Q -f <KRL> <CA public key> reports REVOKED).';
    process.stderr.write(`${message}\n${after}\n`);
    process.exitCode = 1;
  },
);
