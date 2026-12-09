/**
 * Migrations, transport security and the Prisma integration path.
 */
import { Test } from '@nestjs/testing';
import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  mkdirSync,
  readdirSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { Client } from 'pg';
import { createPoolConfig } from '../../src/database/pg-connection';
import { DatabaseModule } from '../../src/database/database.module';
import { PrismaService } from '../../src/database/prisma.service';
import {
  appConfig,
  failure,
  loadTestEnv,
  migratorConfig,
  one,
  runPrisma,
  runPrismaAsync,
  setting,
  withClient,
} from './db-test-env';
import {
  createAlternateRoot,
  startFakeServer,
  type AlternateRoot,
  type FakeServer,
} from './fake-pg-server';

loadTestEnv();

const TLS_VERIFY_ERRORS = [
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_SIGNATURE_FAILURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
];

/** A client with exactly the given connection settings (no TLS defaults). */
async function connectRaw(options: {
  user: string;
  password: string;
  ssl: boolean;
}): Promise<void> {
  const base = createPoolConfig(appConfig());
  const client = new Client({
    host: base.host,
    port: base.port,
    database: base.database,
    user: options.user,
    password: options.password,
    ssl: options.ssl ? base.ssl : false,
  });
  try {
    await client.connect();
  } finally {
    await client.end().catch(() => undefined);
  }
}

describe('migrations', () => {
  it('reports every migration as applied', () => {
    const result = runPrisma(['migrate', 'status']);
    expect(result.output).toContain('Database schema is up to date');
    expect(result.status).toBe(0);
  });

  it('shows no drift between the live database and schema.prisma', () => {
    const result = runPrisma([
      'migrate',
      'diff',
      '--from-config-datasource',
      '--to-schema',
      'prisma/schema.prisma',
      '--exit-code',
    ]);
    // Asserting the text as well: an engine start failure can exit 0 silently.
    expect(result.output).toContain('No difference detected');
    expect(result.status).toBe(0);
  });

  it('created exactly the eleven application tables, owned by the migration role', async () => {
    const rows = await withClient(migratorConfig(), async (client) =>
      client.query<{ tablename: string; tableowner: string }>(
        `SELECT tablename, tableowner FROM pg_tables
          WHERE schemaname = 'gateway' ORDER BY tablename`,
      ),
    );
    expect(rows.rows.map((r) => r.tablename)).toEqual([
      '_prisma_migrations',
      'access_requests',
      'audit_log',
      'audit_outbox',
      'certificates',
      'commands',
      'role_permissions',
      'roles',
      'servers',
      'sessions',
      'user_roles',
      'users',
    ]);
    for (const row of rows.rows) {
      expect(row.tableowner).toBe(setting('DB_MIGRATION_USER'));
    }
  });
});

describe('runtime connection security', () => {
  it('connects as the runtime role over verified TLS 1.3', async () => {
    const row = await withClient(appConfig(), (client) =>
      one<{ user: string; ssl: boolean; version: string }>(
        client,
        `SELECT current_user AS user, ssl, version
           FROM pg_stat_ssl WHERE pid = pg_backend_pid()`,
      ),
    );
    expect(row).toEqual({ user: 'sna12_app', ssl: true, version: 'TLSv1.3' });
  });

  it('rejects a server certificate that does not chain to the trusted CA', async () => {
    const config = appConfig({
      DB_SSL_CA_FILE: setting('ZT_TEST_WRONG_CA_FILE'),
    });
    const error = await failure(withClient(config, () => Promise.resolve()));
    expect(TLS_VERIFY_ERRORS).toContain(error.code);
  });

  it('rejects a host name that the certificate does not cover', async () => {
    const config = appConfig({ DB_HOST: '127.0.0.1' });
    const error = await failure(withClient(config, () => Promise.resolve()));
    expect(error.code).toBe('ERR_TLS_CERT_ALTNAME_INVALID');
  });

  it('server rejects connections without TLS for both application roles', async () => {
    for (const [user, password] of [
      [setting('DB_USER'), setting('DB_PASSWORD')],
      [setting('DB_MIGRATION_USER'), setting('DB_MIGRATION_PASSWORD')],
    ] as const) {
      const error = await failure(connectRaw({ user, password, ssl: false }));
      expect(error.code).toBe('28000');
      expect(error.message).toContain('no encryption');
    }
  });

  it('server rejects the superuser over the network, even with TLS', async () => {
    const error = await failure(
      connectRaw({ user: 'postgres', password: 'not-the-password', ssl: true }),
    );
    expect(error.code).toBe('28000');
  });

  it('server rejects a wrong password (SCRAM-SHA-256)', async () => {
    const error = await failure(
      connectRaw({ user: setting('DB_USER'), password: 'wrong', ssl: true }),
    );
    expect(error.code).toBe('28P01');
    const row = await withClient(appConfig(), (client) =>
      one<{ password_encryption: string }>(client, 'SHOW password_encryption'),
    );
    expect(row.password_encryption).toBe('scram-sha-256');
  });
});

describe('migration CLI connection security', () => {
  it('rejects a server certificate from an untrusted CA', () => {
    const result = runPrisma(['migrate', 'status'], {
      DB_SSL_CA_FILE: setting('ZT_TEST_WRONG_CA_FILE'),
    });
    expect(result.status).not.toBe(0);
    expect(result.output).not.toContain('Database schema is up to date');
    expect(result.output).toContain('P1011');
    expect(result.output).toContain('unable to get local issuer certificate');
  });

  it('rejects a host name that the certificate does not cover', () => {
    const result = runPrisma(['migrate', 'status'], { DB_HOST: '127.0.0.1' });
    expect(result.status).not.toBe(0);
    expect(result.output).not.toContain('Database schema is up to date');
    expect(result.output).toContain('P1011');
    expect(result.output).toContain('IP address mismatch');
  });
});

describe('TLS against isolated fake servers (fake credentials only)', () => {
  // "System trust" is simulated per process with SSL_CERT_FILE/SSL_CERT_DIR,
  // the variables OpenSSL uses for its default store. Global trust is never
  // changed.
  let alt: AlternateRoot;
  beforeAll(() => {
    alt = createAlternateRoot();
  });
  afterAll(() => {
    alt.remove();
  });

  const FAKE_LOGIN = {
    DB_HOST: 'localhost',
    DB_MIGRATION_USER: 'fake_user',
    DB_MIGRATION_PASSWORD: 'fake-not-a-secret',
  };

  async function withFake<T>(
    mode: 'tls' | 'plain',
    fn: (server: FakeServer) => Promise<T>,
    onSslRequest?: () => void,
  ): Promise<T> {
    const server = await startFakeServer(
      mode,
      { key: alt.serverKey, cert: alt.serverCert },
      onSslRequest,
    );
    try {
      return await fn(server);
    } finally {
      await server.close();
    }
  }

  function verifyCert(caFile: string): number | null {
    return spawnSync(
      'openssl',
      [
        'verify',
        '-CAfile',
        caFile,
        '-verify_hostname',
        'localhost',
        join(alt.dir, 'server.crt'),
      ],
      { encoding: 'utf8' },
    ).status;
  }

  /**
   * A real copy of the approved CA at "<alt>/certs:/approved-ca.pem". As a
   * colon-separated list this path names the alternate root's hashed
   * directory first.
   */
  function colonCaPath(): string {
    const dir = join(alt.dir, 'certs:');
    mkdirSync(dir, { recursive: true });
    const path = join(dir, 'approved-ca.pem');
    copyFileSync(setting('DB_SSL_CA_FILE'), path);
    expect(path.split(':')[0]).toBe(alt.caDir);
    return path;
  }

  /** A Prisma config without the trust pin (the URL the CLI would build). */
  function unpinnedConfig(port: number, caFile: string): string {
    const url = new URL(`postgresql://localhost:${port}/zt_test`);
    url.username = FAKE_LOGIN.DB_MIGRATION_USER;
    url.password = FAKE_LOGIN.DB_MIGRATION_PASSWORD;
    url.searchParams.set('sslmode', 'require');
    url.searchParams.set('sslcert', caFile);
    url.searchParams.set('sslaccept', 'strict');
    const config = join(alt.dir, 'unpinned.config.mjs');
    writeFileSync(
      config,
      `export default ${JSON.stringify({
        schema: join(__dirname, '..', '..', 'prisma', 'schema.prisma'),
        datasource: { url: url.toString() },
      })};\n`,
    );
    return config;
  }

  it('fixture: the certificate matches localhost under the alternate root, not the approved CA', () => {
    expect(verifyCert(alt.caFile)).toBe(0);
    expect(verifyCert(setting('DB_SSL_CA_FILE'))).not.toBe(0);
  });

  it('control: without the trust pin, the engine accepts the alternate system root', async () => {
    await withFake('tls', async (server) => {
      const config = unpinnedConfig(server.port, setting('DB_SSL_CA_FILE'));
      await runPrismaAsync(['migrate', 'status', '--config', config], {
        SSL_CERT_DIR: alt.caDir,
      });
      expect(server.events.handshake).toBe(true);
    });
  });

  it('control: SSL_CERT_DIR set to a CA path with ":" trusts the alternate root', async () => {
    // This was the previous pin (SSL_CERT_DIR = DB_SSL_CA_FILE).
    const caPath = colonCaPath();
    await withFake('tls', async (server) => {
      const config = unpinnedConfig(server.port, caPath);
      await runPrismaAsync(['migrate', 'status', '--config', config], {
        SSL_CERT_FILE: caPath,
        SSL_CERT_DIR: caPath,
      });
      expect(server.events.handshake).toBe(true);
    });
  });

  it('migration CLI rejects the alternate root when the CA path contains ":"', async () => {
    const caPath = colonCaPath();
    await withFake('tls', async (server) => {
      const result = await runPrismaAsync(['migrate', 'status'], {
        ...FAKE_LOGIN,
        DB_PORT: String(server.port),
        DB_SSL_CA_FILE: caPath,
      });
      expect(result.status).not.toBe(0);
      expect(result.output).toContain('P1011');
      expect(result.output).toContain('unable to get local issuer certificate');
      expect(server.events).toEqual({
        sslRequest: true,
        handshake: false,
        bytesAfter: 0,
      });
    });
  });

  it('migration CLI uses a private empty SSL_CERT_DIR and removes it on exit', async () => {
    const tmp = join(alt.dir, 'cli-tmp');
    mkdirSync(tmp);
    let seen: { names: string[]; contents: string[]; mode: number }[] = [];
    await withFake(
      'plain',
      async (server) => {
        const result = await runPrismaAsync(['migrate', 'status'], {
          ...FAKE_LOGIN,
          DB_PORT: String(server.port),
          TMPDIR: tmp,
        });
        expect(result.output).toContain('P1011');
      },
      () => {
        const names = readdirSync(tmp);
        seen = names.map((name) => ({
          names,
          contents: readdirSync(join(tmp, name)),
          mode: statSync(join(tmp, name)).mode & 0o777,
        }));
      },
    );
    expect(seen).toHaveLength(1);
    expect(seen[0]?.names[0]).toMatch(/^zt-prisma-no-ca-/);
    expect(seen[0]?.contents).toEqual([]);
    expect(seen[0]?.mode).toBe(0o700);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it('migration CLI refuses to start when the temporary directory path contains ":"', async () => {
    const tmp = join(alt.dir, 'tmp:with-colon');
    mkdirSync(tmp);
    await withFake('tls', async (server) => {
      const result = await runPrismaAsync(['migrate', 'status'], {
        ...FAKE_LOGIN,
        DB_PORT: String(server.port),
        TMPDIR: tmp,
      });
      expect(result.status).not.toBe(0);
      expect(result.output).toContain('contains ":"');
      expect(server.events.sslRequest).toBe(false);
      expect(readdirSync(tmp)).toEqual([]);
    });
  });

  it('migration CLI rejects a matching-host certificate from an alternate system root', async () => {
    await withFake('tls', async (server) => {
      const result = await runPrismaAsync(['migrate', 'status'], {
        ...FAKE_LOGIN,
        DB_PORT: String(server.port),
        SSL_CERT_FILE: alt.caFile,
        SSL_CERT_DIR: alt.caDir,
      });
      expect(result.status).not.toBe(0);
      expect(result.output).toContain('P1011');
      expect(result.output).toContain('unable to get local issuer certificate');
      expect(server.events).toEqual({
        sslRequest: true,
        handshake: false,
        bytesAfter: 0,
      });
    });
  });

  it('migration CLI refuses a plaintext-only server with a TLS error and sends nothing', async () => {
    await withFake('plain', async (server) => {
      const result = await runPrismaAsync(['migrate', 'status'], {
        ...FAKE_LOGIN,
        DB_PORT: String(server.port),
      });
      expect(result.status).not.toBe(0);
      expect(result.output).toContain('P1011');
      expect(result.output).toContain('server does not support TLS');
      expect(server.events).toEqual({
        sslRequest: true,
        handshake: false,
        bytesAfter: 0,
      });
    });
  });

  it('runtime adapter rejects the alternate-root certificate and sends nothing', async () => {
    await withFake('tls', async (server) => {
      const config = appConfig({
        DB_PORT: String(server.port),
        DB_USER: 'fake_user',
        DB_PASSWORD: 'fake-not-a-secret',
      });
      const error = await failure(withClient(config, () => Promise.resolve()));
      expect(TLS_VERIFY_ERRORS).toContain(error.code);
      expect(server.events.bytesAfter).toBe(0);
      expect(server.events.handshake).toBe(false);
    });
  });

  it('runtime adapter refuses a plaintext-only server with a TLS error and sends nothing', async () => {
    await withFake('plain', async (server) => {
      const config = appConfig({
        DB_PORT: String(server.port),
        DB_USER: 'fake_user',
        DB_PASSWORD: 'fake-not-a-secret',
      });
      const error = await failure(withClient(config, () => Promise.resolve()));
      expect(error.message).toContain('does not support SSL');
      expect(server.events).toEqual({
        sslRequest: true,
        handshake: false,
        bytesAfter: 0,
      });
    });
  });
});

describe('Prisma Client through the Nest DatabaseModule', () => {
  it('queries as the runtime role over TLS and closes its pool on shutdown', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [DatabaseModule],
    }).compile();
    const prisma = moduleRef.get(PrismaService);
    try {
      const rows = await prisma.$queryRaw<{ user: string; ssl: boolean }[]>`
        SELECT current_user::text AS "user",
               (SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()) AS ssl`;
      expect(rows).toEqual([{ user: 'sna12_app', ssl: true }]);
      expect(await prisma.role.count()).toBeGreaterThanOrEqual(0);
    } finally {
      await moduleRef.close();
    }
  });
});
