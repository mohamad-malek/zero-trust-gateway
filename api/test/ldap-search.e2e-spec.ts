/**
 * Directory search completeness and "no user bind for refused identities",
 * with the REAL ldapts client over real TLS against a scripted local LDAP
 * server (test/support/fake-ldap-server.ts). Not a FreeIPA test.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Client } from 'ldapts';
import type {
  AccountState,
  AccountStateRepository,
} from '../src/auth/account-state.repository';
import {
  Attempt,
  type AdmissionResult,
  type AttemptAdmission,
} from '../src/auth/attempt-admission';
import { loadAuthConfig } from '../src/auth/auth-config';
import {
  createLdapsClient,
  LdapDirectory,
  LdapUnavailableError,
} from '../src/auth/ldap/ldap-directory';
import { PrimaryAuthenticator } from '../src/auth/primary-authenticator';
import {
  authTestEnv,
  sharedTestPki,
  TEST_LDAP_BIND_DN,
  TEST_LDAP_USER_BASE_DN,
} from './support/auth-test-env';
import {
  ldapMessage as m,
  startFakeLdapServer,
  type FakeLdapServer,
  type LdapRequest,
} from './support/fake-ldap-server';
import { FakeAttemptLock } from './support/fake-attempt-lock';

const SERVICE_PASSWORD = 'SENTINEL_SVC_SEARCH_3e9d';
const ALICE_DN = `uid=alice,${TEST_LDAP_USER_BASE_DN}`;

type SearchScript = (id: number, searchIndex: number) => Buffer[];

describe('directory search completeness (real ldapts client, scripted LDAP server over TLS)', () => {
  const pki = sharedTestPki();
  let server: FakeLdapServer | undefined;

  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  async function serve(
    search: SearchScript,
    userBindCode = 49,
  ): Promise<FakeLdapServer> {
    server = await startFakeLdapServer(
      pki.validLocalhost,
      (request: LdapRequest, searchIndex) => {
        if (request.op === 0x60) {
          return [
            m.bindResponse(
              request.id,
              request.bindDn === TEST_LDAP_BIND_DN ? 0 : userBindCode,
            ),
          ];
        }
        if (request.op === 0x63) {
          return search(request.id, searchIndex);
        }
        return [];
      },
    );
    return server;
  }

  function directory(port: number): LdapDirectory {
    return new LdapDirectory(
      loadAuthConfig(
        authTestEnv({
          LDAP_URL: `ldaps://localhost:${port}`,
          LDAP_BIND_PASSWORD: SERVICE_PASSWORD,
        }),
      ),
      createLdapsClient,
    );
  }

  const alice = (id: number, ldapId = randomUUID()): Buffer =>
    m.entry(id, ALICE_DN, { ipaUniqueID: [ldapId] });

  it('baseline: one entry and a success status → the identity is accepted', async () => {
    const ldapId = randomUUID();
    const s = await serve((id) => [alice(id, ldapId), m.done(id, 0)]);
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'found', dn: ALICE_DN, ldapId });
  });

  it('root cause: with sizeLimit, the pinned ldapts returns a truncated result as success', async () => {
    const s = await serve((id) => [alice(id), m.done(id, 4)]);
    const client = new Client({
      url: `ldaps://localhost:${s.port}`,
      tlsOptions: { ca: [readFileSync(pki.caFile)], rejectUnauthorized: true },
    });
    try {
      await client.bind(TEST_LDAP_BIND_DN, SERVICE_PASSWORD);
      const result = await client.search(TEST_LDAP_USER_BASE_DN, {
        filter: '(uid=alice)',
        sizeLimit: 2,
      });
      // No error: the truncated result looks like one unique match.
      expect(result.searchEntries).toHaveLength(1);
    } finally {
      await client.unbind().catch(() => undefined);
    }
  });

  it('one entry followed by sizeLimitExceeded → refused as incomplete', async () => {
    const s = await serve((id) => [alice(id), m.done(id, 4)]);
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'incomplete' });
  });

  it('one entry plus an unresolved search reference → refused as incomplete', async () => {
    const s = await serve((id) => [
      alice(id),
      m.reference(id, 'ldaps://other.zt.test/cn=users,dc=zt,dc=test'),
      m.done(id, 0),
    ]);
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'incomplete' });
  });

  it('a non-success final status → fails closed (directory unavailable)', async () => {
    const s = await serve((id) => [alice(id), m.done(id, 50)]);
    await expect(
      directory(s.port).withSession((x) => x.lookup('alice')),
    ).rejects.toBeInstanceOf(LdapUnavailableError);
  });

  it('paged results: a second entry on the next page → ambiguous; an empty next page → still incomplete', async () => {
    let s = await serve((id, index) =>
      index === 0
        ? [alice(id), m.done(id, 0, 'more')]
        : [alice(id), m.done(id, 0, '')],
    );
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'ambiguous' });
    expect(s.searches).toBe(2);
    await s.close();

    // The first page carried a cookie: the result did not fit in one page.
    // Proving it complete would need a third request, which is never sent.
    s = await serve((id, index) =>
      index === 0 ? [alice(id), m.done(id, 0, 'more')] : [m.done(id, 0, '')],
    );
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'incomplete' });
    expect(s.searches).toBe(2);
  });

  it('paged results: a server that keeps sending cookies gets exactly two search requests', async () => {
    const s = await serve((id) => [m.done(id, 0, 'again')]);
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'incomplete' });
    expect(s.searches).toBe(2);
  });

  it('one entry, no cookie: exactly one search request', async () => {
    const ldapId = randomUUID();
    const s = await serve((id) => [alice(id, ldapId), m.done(id, 0, '')]);
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'found', dn: ALICE_DN, ldapId });
    expect(s.searches).toBe(1);
  });

  it('a server that ignores paging and returns many entries in one response → ambiguous (size not bounded by the client)', async () => {
    // Documents the limitation: the client cannot stop the server sending
    // these entries; the application refuses the result afterwards.
    const s = await serve((id) => [
      ...Array.from({ length: 50 }, () => alice(id)),
      m.done(id, 0),
    ]);
    expect(
      await directory(s.port).withSession((x) => x.lookup('alice')),
    ).toEqual({ kind: 'ambiguous' });
    expect(s.searches).toBe(1);
  });

  it('the paged results control is sent NON-critical by the pinned client', async () => {
    let criticality: number | undefined;
    const s = await startFakeLdapServer(
      pki.validLocalhost,
      (request: LdapRequest) => {
        if (request.op === 0x60) return [m.bindResponse(request.id, 0)];
        if (request.op === 0x63) {
          criticality = request.pagedControlCritical;
          return [m.done(request.id, 0)];
        }
        return [];
      },
    );
    server = s;
    await directory(s.port).withSession((x) => x.lookup('alice'));
    expect(criticality).toBe(0); // BOOLEAN FALSE
  });

  describe('refused identities never cause a user bind (transport level)', () => {
    function authenticator(
      port: number,
      account: AccountState | null,
      admission: AdmissionResult,
    ): PrimaryAuthenticator {
      const accounts = {
        findByLdapId: () => Promise.resolve(account),
      } as unknown as AccountStateRepository;
      const gate = {
        admit: () => Promise.resolve(admission),
      } as unknown as AttemptAdmission;
      return new PrimaryAuthenticator(directory(port), accounts, gate);
    }

    const local: AccountState = {
      id: randomUUID(),
      username: 'alice',
      status: 'ACTIVE',
      mfaEnabled: true,
      mfaSecretEnc: null,
      mfaLastUsedStep: null,
      temporarilyLocked: false,
      activationPending: false,
    };
    const refused: AdmissionResult = {
      kind: 'refused',
      reason: 'temporarily_locked',
    };

    it.each([
      [
        'unknown user',
        (id: number): Buffer[] => [m.done(id, 0)],
        null,
        refused,
      ],
      [
        'unprovisioned directory user',
        (id: number): Buffer[] => [alice(id), m.done(id, 0)],
        null,
        refused,
      ],
      [
        'incomplete result',
        (id: number): Buffer[] => [alice(id), m.done(id, 4)],
        local,
        refused,
      ],
      [
        'locked local account',
        (id: number): Buffer[] => [alice(id), m.done(id, 0)],
        local,
        refused,
      ],
    ] as const)(
      '%s: only the service account binds',
      async (_name, script, account, admission) => {
        const s = await serve(script);
        const outcome = await authenticator(s.port, account, admission).verify(
          'alice',
          'SENTINEL_USER_PW',
        );
        expect(outcome.kind).toBe('denied');
        expect(s.bindDns).toEqual([TEST_LDAP_BIND_DN]);
      },
    );

    it('control: an admitted provisioned account IS checked with a user bind', async () => {
      const s = await serve((id) => [alice(id), m.done(id, 0)]);
      const outcome = await authenticator(s.port, local, {
        kind: 'admitted',
        attempt: new Attempt(
          local.id,
          { count: 0, windowStart: null },
          new FakeAttemptLock(),
        ),
      }).verify('alice', 'SENTINEL_USER_PW');
      expect(outcome.kind).toBe('invalid_password');
      expect(s.bindDns).toEqual([TEST_LDAP_BIND_DN, ALICE_DN]);
    });
  });
});
