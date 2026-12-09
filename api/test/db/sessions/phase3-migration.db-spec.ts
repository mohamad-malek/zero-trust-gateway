import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { AccessWriteAdmission } from '../../../src/access/access-write-admission';
import { PrismaService } from '../../../src/database/prisma.service';
import { SessionAdminRepository } from '../../../src/sessions/session-admin.repository';
import {
  API_DIR,
  appConfig,
  expectedFixture,
  loadTestEnv,
  migratorConfig,
  resetTestSchema,
  runPrisma,
  verifyFixtureIdentity,
  withClient,
} from '../db-test-env';

const BASELINE = [
  '20261205190000_initial_schema',
  '20261205230000_audit_hash_v2_and_mfa_limits',
  '20261205233000_mfa_bootstrap_audit_after_trigger',
  '20261206120000_audit_outbox',
];
const PHASE3 = '20261209120000_session_recording_commands';
const LEGACY_RECORDING = '/old/phase2-recording.log';
const LEGACY_DIGEST = 'a'.repeat(64);

function migration(name: string): string {
  return readFileSync(
    join(API_DIR, 'prisma', 'migrations', name, 'migration.sql'),
    'utf8',
  );
}

describe('Phase 3 upgrade from a populated Phase 2 schema', () => {
  it('preserves legacy evidence and reconciles only stale Phase 2 LIVE sessions', async () => {
    loadTestEnv();
    await resetTestSchema();
    try {
      const rows = await withClient(migratorConfig(), async (client) => {
        await verifyFixtureIdentity(client, expectedFixture());
        await client.query('SET search_path = gateway');
        for (const name of BASELINE) {
          await client.query(migration(name));
        }

        const seeded = await client.query<{ id: string; serial: string }>(
          `
          WITH account AS (
            INSERT INTO gateway.users (ldap_id, username)
            VALUES ('phase3-upgrade-fixture', 'phase3-upgrade') RETURNING id
          ), host AS (
            INSERT INTO gateway.servers (hostname, ip, environment, sensitivity)
            VALUES ('phase3-upgrade', '192.0.2.15', 'LAB', 1) RETURNING id
          ), request AS (
            INSERT INTO gateway.access_requests (user_id, server_id, reason, source_ip)
            SELECT account.id, host.id, 'test fixture', '192.0.2.16'
              FROM account, host
            RETURNING id
          ), cert AS (
            INSERT INTO gateway.certificates
                 (request_id, ca_fingerprint, serial, key_id, public_key_fingerprint,
                  principals, valid_from, valid_until)
            SELECT request.id, $1, series, 'test fixture', $1, ARRAY['phase3-upgrade'],
                   now() - interval '1 hour', now() + interval '1 hour'
              FROM request CROSS JOIN generate_series(1, 3) AS series
            RETURNING id, request_id, serial
          ), inserted AS (
            INSERT INTO gateway.sessions
                 (request_id, certificate_id, started_at, expires_at, ended_at,
                  status, recording_path, recording_sha256)
            SELECT request_id, id, now() - interval '30 minutes',
                   CASE serial WHEN 3 THEN now() - interval '30 seconds'
                                      ELSE now() - interval '10 minutes' END,
                   CASE WHEN serial = 1 THEN now() - interval '12 minutes' END,
                   CASE WHEN serial = 1 THEN 'ENDED'::gateway.session_status
                                        ELSE 'LIVE'::gateway.session_status END,
                   CASE WHEN serial = 1 THEN $2::text END,
                   CASE WHEN serial = 1 THEN $3::text END
              FROM cert
            RETURNING id, certificate_id
          )
          SELECT inserted.id, cert.serial::text FROM inserted
            JOIN cert ON cert.id = inserted.certificate_id ORDER BY cert.serial`,
          ['SHA256:' + 'A'.repeat(43), LEGACY_RECORDING, LEGACY_DIGEST],
        );
        const evidence = await client.query<{ id: string; hash: string }>(
          `INSERT INTO gateway.audit_log (action, target)
           VALUES ('session.ended', $1) RETURNING id::text, hash`,
          [seeded.rows[0]?.id],
        );

        await client.query(migration(PHASE3));

        const current = await client.query<{ id: string; hash: string }>(
          'SELECT id::text, hash FROM gateway.audit_log ORDER BY id',
        );
        expect(current.rows).toEqual(evidence.rows);
        return seeded.rows;
      });

      const prisma = new PrismaService(appConfig());
      try {
        const repository = new SessionAdminRepository(
          prisma,
          new AccessWriteAdmission(),
        );
        const [legacy, overdue, withinGrace] = rows;
        if (!legacy || !overdue || !withinGrace) {
          throw new Error('Expected three Phase 2 session fixtures');
        }
        await expect(repository.findSession(legacy.id)).resolves.toMatchObject({
          status: 'ENDED',
          recording_path: LEGACY_RECORDING,
          recording_sha256: LEGACY_DIGEST,
          recording_bytes: null,
        });
        await expect(repository.findSession(overdue.id)).resolves.toMatchObject(
          {
            status: 'LIVE',
            last_heartbeat_at: null,
            heartbeat_stale: true,
          },
        );
        await expect(repository.reconcileStale()).resolves.toBe(1);
        await expect(repository.findSession(overdue.id)).resolves.toMatchObject(
          {
            status: 'ENDED',
            end_reason: 'reconciled_after_deadline',
            recording_sha256: null,
          },
        );
        await expect(
          repository.findSession(withinGrace.id),
        ).resolves.toMatchObject({
          status: 'LIVE',
          last_heartbeat_at: null,
        });
        await expect(repository.verifyAudit()).resolves.toMatchObject({
          valid: true,
          checkedEntries: 2,
        });
      } finally {
        await prisma.$disconnect();
      }
    } finally {
      // Leave the shared fixture in its ordinary fully migrated state.
      await resetTestSchema();
      const result = runPrisma(['migrate', 'deploy']);
      expect(result).toMatchObject({ status: 0 });
    }
  });
});
