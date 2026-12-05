/**
 * Integrity rules, written as the runtime role. Every case runs in a
 * transaction that is rolled back, and each negative case must be rejected
 * by the named constraint (one rule per case).
 */
import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import {
  appConfig,
  inRollback,
  loadTestEnv,
  migratorConfig,
  newPool,
  one,
  setting,
  violation,
} from './db-test-env';

loadTestEnv();

const FP_A = `SHA256:${'A'.repeat(43)}`;
const FP_B = `SHA256:${'B'.repeat(43)}`;
const FP_KEY = `SHA256:${'k'.repeat(42)}+`;

let app: Pool;
let migrator: Pool;
beforeAll(() => {
  app = newPool(appConfig(), 2);
  migrator = newPool(migratorConfig(), 1);
});
afterAll(async () => {
  await app.end();
  await migrator.end();
});

let hostCounter = 0;
async function insertUser(c: PoolClient): Promise<string> {
  const row = await one<{ id: string }>(
    c,
    `INSERT INTO gateway.users (ldap_id, username) VALUES ($1, 'tester') RETURNING id`,
    [randomUUID()],
  );
  return row.id;
}
async function insertServer(c: PoolClient): Promise<string> {
  hostCounter += 1;
  const row = await one<{ id: string }>(
    c,
    `INSERT INTO gateway.servers (hostname, ip, environment, sensitivity)
     VALUES ($1, $2, 'LAB', 1) RETURNING id`,
    [`probe${hostCounter}`, `192.0.2.${hostCounter}`],
  );
  return row.id;
}
async function insertApprovedRequest(c: PoolClient): Promise<string> {
  const userId = await insertUser(c);
  const serverId = await insertServer(c);
  const row = await one<{ id: string }>(
    c,
    `INSERT INTO gateway.access_requests
       (user_id, server_id, reason, source_ip, decision, decided_at,
        decision_method, max_session_minutes)
     VALUES ($1, $2, 'maintenance', '10.10.10.10', 'APPROVED', now(), 'RBAC', 30)
     RETURNING id`,
    [userId, serverId],
  );
  return row.id;
}
async function insertCertificate(
  c: PoolClient,
  requestId: string,
  serial: number,
  caFingerprint = FP_A,
): Promise<string> {
  const row = await one<{ id: string }>(
    c,
    `INSERT INTO gateway.certificates
       (request_id, ca_fingerprint, serial, key_id, public_key_fingerprint,
        principals, valid_from, valid_until)
     VALUES ($1, $2, $3, 'zt-test', $4, ARRAY['snaadmin'], now(),
             now() + interval '15 minutes')
     RETURNING id`,
    [requestId, caFingerprint, serial, FP_KEY],
  );
  return row.id;
}

/**
 * INSERT of one user with an MFA activation credential issued by a new
 * admin user. `values` lists ldap_id, username, hash, issued_at and
 * expires_at; the issuer is appended. (INSERT ... SELECT keeps untyped
 * literals such as NULL and 'infinity' typed by the target columns.)
 */
function withIssuer(values: string): string {
  return `WITH admin AS (
      INSERT INTO gateway.users (ldap_id, username)
      VALUES (gen_random_uuid()::text, 'admin') RETURNING id)
    INSERT INTO gateway.users (ldap_id, username, mfa_activation_hash,
      mfa_activation_issued_at, mfa_activation_expires_at, mfa_activation_issued_by)
    SELECT ${values}, id FROM admin`;
}

const CREDENTIAL = `mfa_activation_hash = sha256('x'),
  mfa_activation_issued_at = now(),
  mfa_activation_expires_at = now() + interval '10 minutes'`;

describe('users', () => {
  it('defaults new accounts to LOCKED with MFA disabled', async () => {
    await inRollback(app, async (c) => {
      const id = await insertUser(c);
      const row = await one<{ status: string; mfa_enabled: boolean }>(
        c,
        'SELECT status, mfa_enabled FROM gateway.users WHERE id = $1',
        [id],
      );
      expect(row).toEqual({ status: 'LOCKED', mfa_enabled: false });
    });
  });

  it('accepts a complete MFA activation credential issued by another user (15 minutes)', async () => {
    await inRollback(app, async (c) => {
      const admin = await insertUser(c);
      const user = await insertUser(c);
      await c.query(
        `UPDATE gateway.users SET mfa_activation_hash = sha256('x'),
           mfa_activation_issued_at = now(),
           mfa_activation_expires_at = now() + interval '15 minutes',
           mfa_activation_issued_by = $2
         WHERE id = $1`,
        [user, admin],
      );
    });
  });

  it.each([
    [
      'users_username_not_blank',
      `INSERT INTO gateway.users (ldap_id, username) VALUES ('x1', ' ')`,
    ],
    [
      'users_ldap_id_not_blank',
      `INSERT INTO gateway.users (ldap_id, username) VALUES ('', 'u')`,
    ],
    [
      'users_mfa_enabled_requires_secret',
      `INSERT INTO gateway.users (ldap_id, username, mfa_enabled) VALUES ('x2', 'u', true)`,
    ],
    [
      'users_mfa_last_used_step_non_negative',
      `INSERT INTO gateway.users (ldap_id, username, mfa_last_used_step) VALUES ('x3', 'u', -1)`,
    ],
    [
      'users_failed_login_count_non_negative',
      `INSERT INTO gateway.users (ldap_id, username, failed_login_count, failed_login_window_start)
       VALUES ('x4', 'u', -1, now())`,
    ],
    [
      'users_failed_login_window_present',
      `INSERT INTO gateway.users (ldap_id, username, failed_login_count) VALUES ('x5', 'u', 2)`,
    ],
    [
      'users_mfa_activation_complete',
      withIssuer(`'x6', 'u', sha256('x'), NULL, NULL`),
    ],
    [
      'users_mfa_activation_hash_sha256',
      withIssuer(`'x7', 'u', '\\x0102', now(), now() + interval '10 minutes'`),
    ],
    [
      'users_mfa_activation_expiry_after_issue',
      withIssuer(`'x8', 'u', sha256('x'), now(), now() - interval '1 second'`),
    ],
    [
      'users_mfa_activation_lifetime_max',
      withIssuer(
        `'x9', 'u', sha256('x'), now(), now() + interval '15 minutes 1 microsecond'`,
      ),
    ],
    [
      'users_mfa_activation_finite_times',
      withIssuer(`'x10', 'u', sha256('x'), '-infinity', now()`),
    ],
    [
      'users_mfa_activation_finite_times',
      withIssuer(`'x11', 'u', sha256('x'), now(), 'infinity'`),
    ],
    [
      'users_locked_until_finite',
      `INSERT INTO gateway.users (ldap_id, username, locked_until) VALUES ('x12', 'u', 'infinity')`,
    ],
    [
      'users_locked_until_finite',
      `INSERT INTO gateway.users (ldap_id, username, locked_until) VALUES ('x13', 'u', '-infinity')`,
    ],
    [
      'users_failed_login_window_finite',
      `INSERT INTO gateway.users (ldap_id, username, failed_login_count, failed_login_window_start)
       VALUES ('x14', 'u', 1, '-infinity')`,
    ],
  ])('rejects a row that breaks %s', async (constraint, sql) => {
    await inRollback(app, async (c) => {
      const error = await violation(c, sql);
      expect(error.code).toBe('23514');
      expect(error.constraint).toBe(constraint);
    });
  });

  it('rejects a duplicate LDAP identity', async () => {
    await inRollback(app, async (c) => {
      await c.query(
        `INSERT INTO gateway.users (ldap_id, username) VALUES ('dup', 'a')`,
      );
      const error = await violation(
        c,
        `INSERT INTO gateway.users (ldap_id, username) VALUES ('dup', 'b')`,
      );
      expect(error.code).toBe('23505');
      expect(error.constraint).toBe('users_ldap_id_key');
    });
  });

  it('rejects a self-issued MFA activation credential', async () => {
    await inRollback(app, async (c) => {
      const user = await insertUser(c);
      const error = await violation(
        c,
        `UPDATE gateway.users SET mfa_activation_hash = sha256('x'),
           mfa_activation_issued_at = now(),
           mfa_activation_expires_at = now() + interval '10 minutes',
           mfa_activation_issued_by = id
         WHERE id = $1`,
        [user],
      );
      expect(error.constraint).toBe('users_mfa_activation_not_self_issued');
    });
  });
});

describe('MFA activation issuance', () => {
  it('the runtime role cannot issue a credential without an issuer', async () => {
    await inRollback(app, async (c) => {
      const user = await insertUser(c);
      const error = await violation(
        c,
        `UPDATE gateway.users SET ${CREDENTIAL} WHERE id = $1`,
        [user],
      );
      expect(error.code).toBe('42501');
      expect(error.message).toContain('needs an issuer');
      const insert = await violation(
        c,
        `INSERT INTO gateway.users (ldap_id, username, mfa_activation_hash,
           mfa_activation_issued_at, mfa_activation_expires_at)
         VALUES ('nb1', 'u', sha256('x'), now(), now() + interval '10 minutes')`,
      );
      expect(insert.code).toBe('42501');
    });
  });

  it('the runtime role cannot remove the issuer from an existing credential', async () => {
    await inRollback(app, async (c) => {
      const admin = await insertUser(c);
      const user = await insertUser(c);
      await c.query(
        `UPDATE gateway.users SET ${CREDENTIAL}, mfa_activation_issued_by = $2 WHERE id = $1`,
        [user, admin],
      );
      const error = await violation(
        c,
        'UPDATE gateway.users SET mfa_activation_issued_by = NULL WHERE id = $1',
        [user],
      );
      expect(error.code).toBe('42501');
    });
  });

  it('the runtime role can consume (clear) a credential', async () => {
    await inRollback(app, async (c) => {
      const admin = await insertUser(c);
      const user = await insertUser(c);
      await c.query(
        `UPDATE gateway.users SET ${CREDENTIAL}, mfa_activation_issued_by = $2 WHERE id = $1`,
        [user, admin],
      );
      await c.query(
        `UPDATE gateway.users SET mfa_activation_hash = NULL,
           mfa_activation_issued_at = NULL, mfa_activation_expires_at = NULL,
           mfa_activation_issued_by = NULL
         WHERE id = $1`,
        [user],
      );
    });
  });

  it('operator bootstrap (table owner) may omit the issuer and is audited', async () => {
    await inRollback(migrator, async (c) => {
      const user = await insertUser(c);
      await c.query(`UPDATE gateway.users SET ${CREDENTIAL} WHERE id = $1`, [
        user,
      ]);
      const event = await one<{
        action: string;
        actor_id: string | null;
        db_role: string;
        hash_version: number;
      }>(
        c,
        `SELECT action, actor_id, details->>'db_role' AS db_role, hash_version
           FROM gateway.audit_log WHERE target = $1`,
        [user],
      );
      expect(event).toEqual({
        action: 'mfa.activation.bootstrap_issued',
        actor_id: null,
        db_role: setting('DB_MIGRATION_USER'),
        hash_version: 2,
      });
      // Unrelated updates of the same user are not audited again.
      await c.query(
        'UPDATE gateway.users SET failed_login_count = 0 WHERE id = $1',
        [user],
      );
      const count = await one<{ n: string }>(
        c,
        'SELECT count(*) AS n FROM gateway.audit_log WHERE target = $1',
        [user],
      );
      expect(count.n).toBe('1');
      const chain = await one<{ valid: boolean }>(
        c,
        'SELECT valid FROM gateway.audit_log_verify()',
      );
      expect(chain.valid).toBe(true);
    });
  });

  const ISSUER_LESS = `INSERT INTO gateway.users (ldap_id, username, mfa_activation_hash,
       mfa_activation_issued_at, mfa_activation_expires_at)
     VALUES ($1, 'tester', sha256('x'), now(), now() + interval '10 minutes')`;

  /** All audit events, and bootstrap events (optionally for one target). */
  async function events(
    c: Pool | PoolClient,
    target: string | null = null,
  ): Promise<{ all: string; bootstrap: string }> {
    return one(
      c,
      `SELECT (SELECT count(*) FROM gateway.audit_log) AS all,
              (SELECT count(*) FROM gateway.audit_log
                WHERE action = 'mfa.activation.bootstrap_issued'
                  AND ($1::text IS NULL OR target = $1)) AS bootstrap`,
      [target],
    );
  }

  it('a bootstrap INSERT skipped by ON CONFLICT DO NOTHING records no event', async () => {
    await inRollback(migrator, async (c) => {
      const ldap = randomUUID();
      const existing = await one<{ id: string }>(
        c,
        `INSERT INTO gateway.users (ldap_id, username) VALUES ($1, 'tester') RETURNING id`,
        [ldap],
      );
      const before = await events(c);
      const skipped = await c.query(
        `${ISSUER_LESS} ON CONFLICT (ldap_id) DO NOTHING`,
        [ldap],
      );
      expect(skipped.rowCount).toBe(0);
      expect(await events(c)).toEqual(before);
      const row = await one<{ hash: Buffer | null }>(
        c,
        'SELECT mfa_activation_hash AS hash FROM gateway.users WHERE id = $1',
        [existing.id],
      );
      expect(row.hash).toBeNull();

      // The same statement without a conflict records exactly one event.
      const written = await one<{ id: string }>(
        c,
        `${ISSUER_LESS} ON CONFLICT (ldap_id) DO NOTHING RETURNING id`,
        [randomUUID()],
      );
      expect(await events(c, written.id)).toEqual({
        all: String(Number(before.all) + 1),
        bootstrap: '1',
      });
    });
  });

  it('a bootstrap through ON CONFLICT DO UPDATE records exactly one event', async () => {
    await inRollback(migrator, async (c) => {
      const ldap = randomUUID();
      await c.query(
        `INSERT INTO gateway.users (ldap_id, username) VALUES ($1, 'tester')`,
        [ldap],
      );
      const before = await events(c);
      const row = await one<{ id: string }>(
        c,
        `${ISSUER_LESS} ON CONFLICT (ldap_id) DO UPDATE
           SET mfa_activation_hash = EXCLUDED.mfa_activation_hash,
               mfa_activation_issued_at = EXCLUDED.mfa_activation_issued_at,
               mfa_activation_expires_at = EXCLUDED.mfa_activation_expires_at
         RETURNING id`,
        [ldap],
      );
      expect(await events(c, row.id)).toEqual({
        all: String(Number(before.all) + 1),
        bootstrap: '1',
      });
    });
  });

  it('a rejected issuance records no event', async () => {
    await inRollback(migrator, async (c) => {
      const before = await events(c);
      const tooLong = await violation(
        c,
        `INSERT INTO gateway.users (ldap_id, username, mfa_activation_hash,
           mfa_activation_issued_at, mfa_activation_expires_at)
         VALUES ($1, 'tester', sha256('x'), now(), now() + interval '16 minutes')`,
        [randomUUID()],
      );
      expect(tooLong.code).toBe('23514');
      expect(await events(c)).toEqual(before);
    });
    const before = await events(migrator);
    await inRollback(app, async (c) => {
      const denied = await violation(c, ISSUER_LESS, [randomUUID()]);
      expect(denied.code).toBe('42501');
    });
    expect(await events(migrator)).toEqual(before);
  });

  it('a rolled-back issuance leaves no event', async () => {
    const before = await events(migrator);
    await inRollback(migrator, async (c) => {
      const row = await one<{ id: string }>(c, `${ISSUER_LESS} RETURNING id`, [
        randomUUID(),
      ]);
      expect((await events(c, row.id)).bootstrap).toBe('1');
    });
    expect(await events(migrator)).toEqual(before);
  });
});

describe('roles, servers and permissions', () => {
  it('defaults a new server to disabled', async () => {
    await inRollback(app, async (c) => {
      const id = await insertServer(c);
      const row = await one<{ enabled: boolean; ssh_port: number }>(
        c,
        'SELECT enabled, ssh_port FROM gateway.servers WHERE id = $1',
        [id],
      );
      expect(row).toEqual({ enabled: false, ssh_port: 22 });
    });
  });

  it.each([
    [
      'roles_name_format',
      `INSERT INTO gateway.roles (name) VALUES ('Bad Name')`,
    ],
    [
      'servers_ip_single_host',
      `INSERT INTO gateway.servers (hostname, ip, environment, sensitivity)
       VALUES ('net', '10.10.10.0/24', 'LAB', 1)`,
    ],
    [
      'servers_sensitivity_range',
      `INSERT INTO gateway.servers (hostname, ip, environment, sensitivity)
       VALUES ('s4', '192.0.2.200', 'LAB', 4)`,
    ],
    [
      'servers_ssh_port_range',
      `INSERT INTO gateway.servers (hostname, ip, environment, sensitivity, ssh_port)
       VALUES ('p0', '192.0.2.201', 'LAB', 1, 0)`,
    ],
    [
      'servers_hostname_format',
      `INSERT INTO gateway.servers (hostname, ip, environment, sensitivity)
       VALUES ('Web01', '192.0.2.202', 'LAB', 1)`,
    ],
  ])('rejects a row that breaks %s', async (constraint, sql) => {
    await inRollback(app, async (c) => {
      const error = await violation(c, sql);
      expect(error.code).toBe('23514');
      expect(error.constraint).toBe(constraint);
    });
  });

  it('rejects a second server on the same address and port', async () => {
    await inRollback(app, async (c) => {
      await c.query(`INSERT INTO gateway.servers (hostname, ip, environment, sensitivity)
                     VALUES ('a1', '192.0.2.250', 'LAB', 1)`);
      const error = await violation(
        c,
        `INSERT INTO gateway.servers (hostname, ip, environment, sensitivity)
         VALUES ('a2', '192.0.2.250', 'LAB', 1)`,
      );
      expect(error.constraint).toBe('servers_ip_ssh_port_key');
    });
  });

  it.each([0, 61])(
    'rejects a session duration of %i minutes',
    async (minutes) => {
      await inRollback(app, async (c) => {
        const role = await one<{ id: string }>(
          c,
          `INSERT INTO gateway.roles (name) VALUES ('probe') RETURNING id`,
        );
        const server = await insertServer(c);
        const error = await violation(
          c,
          `INSERT INTO gateway.role_permissions (role_id, server_id, can_ssh, max_session_minutes)
         VALUES ($1, $2, true, $3)`,
          [role.id, server, minutes],
        );
        expect(error.constraint).toBe(
          'role_permissions_max_session_minutes_range',
        );
      });
    },
  );

  it('restricts deleting a role or server that still has grants', async () => {
    await inRollback(migrator, async (c) => {
      const role = await one<{ id: string }>(
        c,
        `INSERT INTO gateway.roles (name) VALUES ('probe') RETURNING id`,
      );
      const server = await insertServer(c);
      await c.query(
        `INSERT INTO gateway.role_permissions (role_id, server_id, can_ssh, max_session_minutes)
         VALUES ($1, $2, true, 30)`,
        [role.id, server],
      );
      const roleError = await violation(
        c,
        'DELETE FROM gateway.roles WHERE id = $1',
        [role.id],
      );
      expect(roleError.code).toBe('23503');
      expect(roleError.constraint).toBe('role_permissions_role_id_fkey');
      const serverError = await violation(
        c,
        'DELETE FROM gateway.servers WHERE id = $1',
        [server],
      );
      expect(serverError.constraint).toBe('role_permissions_server_id_fkey');
    });
  });
});

describe('access requests', () => {
  async function requestCase(
    columns: string,
    values: string,
    constraint: string,
  ): Promise<void> {
    await inRollback(app, async (c) => {
      const user = await insertUser(c);
      const other = await insertUser(c);
      const server = await insertServer(c);
      const error = await violation(
        c,
        `INSERT INTO gateway.access_requests (user_id, server_id, reason, source_ip${columns})
         VALUES ($1, $2, 'maintenance', '10.10.10.10'${values})`.replace(
          /\$OTHER/g,
          `'${other}'`,
        ),
        [user, server],
      );
      expect(error.code).toBe('23514');
      expect(error.constraint).toBe(constraint);
    });
  }

  it('accepts an approved RBAC decision with a duration snapshot', async () => {
    await inRollback(app, async (c) => {
      await insertApprovedRequest(c);
    });
  });

  it.each([
    ['access_requests_decision_time_consistent', ', decided_at', ', now()'],
    [
      'access_requests_decision_method_consistent',
      ', decision, decided_at',
      `, 'DENIED', now()`,
    ],
    ['access_requests_pending_has_no_decider', ', decided_by', ', $OTHER'],
    [
      'access_requests_no_self_decision',
      ', decision, decided_at, decision_method, decided_by',
      `, 'DENIED', now(), 'MANUAL_APPROVAL', $1`,
    ],
    [
      'access_requests_approved_has_duration',
      ', decision, decided_at, decision_method',
      `, 'APPROVED', now(), 'RBAC'`,
    ],
    [
      'access_requests_approved_has_duration',
      ', decision, decided_at, decision_method, max_session_minutes',
      `, 'DENIED', now(), 'RBAC', 30`,
    ],
    [
      'access_requests_max_session_minutes_range',
      ', decision, decided_at, decision_method, max_session_minutes',
      `, 'APPROVED', now(), 'RBAC', 61`,
    ],
    [
      'access_requests_rbac_has_no_risk_data',
      ', decision, decided_at, decision_method, max_session_minutes, risk_score',
      `, 'APPROVED', now(), 'RBAC', 30, 10`,
    ],
    [
      'access_requests_decided_after_request',
      ', decision, decided_at, decision_method',
      `, 'DENIED', now() - interval '1 minute', 'RBAC'`,
    ],
  ])(
    'rejects a request that breaks %s',
    async (constraint, columns, values) => {
      await requestCase(columns, values, constraint);
    },
  );

  it('rejects a blank reason and a network source address', async () => {
    await inRollback(app, async (c) => {
      const user = await insertUser(c);
      const server = await insertServer(c);
      const blank = await violation(
        c,
        `INSERT INTO gateway.access_requests (user_id, server_id, reason, source_ip)
         VALUES ($1, $2, '  ', '10.10.10.10')`,
        [user, server],
      );
      expect(blank.constraint).toBe('access_requests_reason_not_blank');
      const network = await violation(
        c,
        `INSERT INTO gateway.access_requests (user_id, server_id, reason, source_ip)
         VALUES ($1, $2, 'maintenance', '10.10.10.0/24')`,
        [user, server],
      );
      expect(network.constraint).toBe('access_requests_source_ip_single_host');
    });
  });
});

describe('certificates', () => {
  it('allows several certificates per request and the same serial under another CA', async () => {
    await inRollback(app, async (c) => {
      const request = await insertApprovedRequest(c);
      await insertCertificate(c, request, 1, FP_A);
      await insertCertificate(c, request, 2, FP_A);
      await insertCertificate(c, request, 1, FP_B);
    });
  });

  it('rejects a duplicate serial from the same CA', async () => {
    await inRollback(app, async (c) => {
      const request = await insertApprovedRequest(c);
      await insertCertificate(c, request, 7, FP_A);
      const other = await insertApprovedRequest(c);
      const error = await failureOf(c, () =>
        insertCertificate(c, other, 7, FP_A),
      );
      expect(error.code).toBe('23505');
      expect(error.constraint).toBe('certificates_ca_fingerprint_serial_key');
    });
  });

  it.each([
    ['certificates_ca_fingerprint_format', `ca_fingerprint = 'md5:abc'`],
    [
      'certificates_public_key_fingerprint_format',
      `public_key_fingerprint = 'SHA256:short'`,
    ],
    ['certificates_serial_non_negative', 'serial = -1'],
    ['certificates_key_id_not_blank', `key_id = ''`],
    ['certificates_principals_present', `principals = '{}'`],
    ['certificates_principals_present', `principals = ARRAY['a', NULL]`],
    ['certificates_validity_order', 'valid_until = valid_from'],
    ['certificates_revocation_consistent', 'revoked = true'],
    ['certificates_revocation_consistent', 'revoked_at = now()'],
    [
      'certificates_revocation_reason_only_when_revoked',
      `revocation_reason = 'lost'`,
    ],
  ])(
    'rejects an update that breaks %s (%s)',
    async (constraint, assignment) => {
      await inRollback(app, async (c) => {
        const request = await insertApprovedRequest(c);
        const cert = await insertCertificate(c, request, 11);
        const error = await violation(
          c,
          `UPDATE gateway.certificates SET ${assignment} WHERE id = $1`,
          [cert],
        );
        expect(error.code).toBe('23514');
        expect(error.constraint).toBe(constraint);
      });
    },
  );

  it('rejects missing principals', async () => {
    await inRollback(app, async (c) => {
      const request = await insertApprovedRequest(c);
      const cert = await insertCertificate(c, request, 12);
      const error = await violation(
        c,
        'UPDATE gateway.certificates SET principals = NULL WHERE id = $1',
        [cert],
      );
      expect(error.code).toBe('23502');
    });
  });
});

describe('sessions', () => {
  async function liveSession(
    c: PoolClient,
  ): Promise<{ request: string; cert: string; session: string }> {
    const request = await insertApprovedRequest(c);
    const cert = await insertCertificate(
      c,
      request,
      Math.floor(Math.random() * 1e9),
    );
    const row = await one<{ id: string }>(
      c,
      `INSERT INTO gateway.sessions (request_id, certificate_id, expires_at)
       VALUES ($1, $2, now() + interval '30 minutes') RETURNING id`,
      [request, cert],
    );
    return { request, cert, session: row.id };
  }

  it('accepts a live session whose certificate belongs to the same request', async () => {
    await inRollback(app, async (c) => {
      await liveSession(c);
    });
  });

  it("rejects a session that uses another request's certificate", async () => {
    await inRollback(app, async (c) => {
      const first = await liveSession(c);
      const otherRequest = await insertApprovedRequest(c);
      const error = await violation(
        c,
        `INSERT INTO gateway.sessions (request_id, certificate_id, expires_at)
         VALUES ($1, $2, now() + interval '10 minutes')`,
        [otherRequest, first.cert],
      );
      expect(error.code).toBe('23503');
      expect(error.constraint).toBe('sessions_certificate_id_request_id_fkey');
    });
  });

  it.each([
    [
      'sessions_expiry_window',
      `expires_at = started_at + interval '61 minutes'`,
    ],
    ['sessions_expiry_window', 'expires_at = started_at'],
    ['sessions_live_has_no_end', 'ended_at = now()'],
    ['sessions_live_has_no_end', `status = 'ENDED'`],
    ['sessions_end_reason_only_when_ended', `end_reason = 'x'`],
    ['sessions_recording_sha256_format', `recording_sha256 = 'abc'`],
    ['sessions_bytes_non_negative', 'bytes_in = -1'],
  ])(
    'rejects an update that breaks %s (%s)',
    async (constraint, assignment) => {
      await inRollback(app, async (c) => {
        const { session } = await liveSession(c);
        const error = await violation(
          c,
          `UPDATE gateway.sessions SET ${assignment} WHERE id = $1`,
          [session],
        );
        expect(error.code).toBe('23514');
        expect(error.constraint).toBe(constraint);
      });
    },
  );

  it('accepts ending a session with an end time and reason', async () => {
    await inRollback(app, async (c) => {
      const { session } = await liveSession(c);
      await c.query(
        `UPDATE gateway.sessions SET status = 'KILLED', ended_at = now(),
           end_reason = 'revoked by administrator' WHERE id = $1`,
        [session],
      );
    });
  });
});

/** Like violation(), for a helper that issues its own statement. */
async function failureOf(
  c: PoolClient,
  fn: () => Promise<unknown>,
): Promise<{ code?: string; constraint?: string }> {
  await c.query('SAVEPOINT probe');
  try {
    await fn();
  } catch (error) {
    await c.query('ROLLBACK TO SAVEPOINT probe');
    return error as { code?: string; constraint?: string };
  }
  throw new Error('Expected the operation to fail, but it succeeded');
}
