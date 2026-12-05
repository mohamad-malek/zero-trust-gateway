import { randomUUID } from 'node:crypto';
import {
  InsufficientAccessError,
  InvalidCredentialsError,
  SizeLimitExceededError,
  UnwillingToPerformError,
  type Entry,
  type SearchOptions,
  type SearchResult,
} from 'ldapts';
import type { AuthConfig, LdapConfig } from '../auth-config';
import {
  LdapDirectory,
  LdapUnavailableError,
  type LdapClientLike,
} from './ldap-directory';

const LDAP: LdapConfig = {
  url: 'ldaps://idp.zt.test:636',
  host: 'idp.zt.test',
  caPem: 'unused',
  bindDn: 'uid=svc,cn=sysaccounts,cn=etc,dc=zt,dc=test',
  bindPassword: 'service-pw',
  userBaseDn: 'cn=users,cn=accounts,dc=zt,dc=test',
  timeoutMs: 5000,
};
const CONFIG = { ldap: LDAP } as unknown as AuthConfig;

class FakeClient implements LdapClientLike {
  binds: string[] = [];
  searches: { base: string; options: SearchOptions }[] = [];
  unbinds = 0;
  entries: Entry[] = [];
  /** Scripted pages; default: one page with `entries`. */
  pages: SearchResult[] | undefined;
  pagesServed = 0;
  searchError: Error | undefined;
  serviceBindError: Error | undefined;
  passwords = new Map<string, string>();
  userBindError: Error | undefined;

  bind(dn: string, password: string): Promise<void> {
    this.binds.push(dn);
    if (dn === LDAP.bindDn) {
      return this.serviceBindError
        ? Promise.reject(this.serviceBindError)
        : Promise.resolve();
    }
    if (this.userBindError) {
      return Promise.reject(this.userBindError);
    }
    return this.passwords.get(dn) === password
      ? Promise.resolve()
      : Promise.reject(new InvalidCredentialsError());
  }

  async *searchPaginated(
    base: string,
    options: SearchOptions,
  ): AsyncGenerator<SearchResult> {
    this.searches.push({ base, options });
    if (this.searchError) {
      throw this.searchError;
    }
    const pages = this.pages ?? [
      { searchEntries: this.entries, searchReferences: [] },
    ];
    for (const page of pages) {
      this.pagesServed += 1;
      yield await Promise.resolve(page);
    }
  }

  unbind(): Promise<void> {
    this.unbinds += 1;
    return Promise.resolve();
  }
}

function entry(
  uid: string,
  attrs: Record<string, string | string[]> = {},
): Entry {
  return {
    dn: `uid=${uid},${LDAP.userBaseDn}`,
    ipaUniqueID: randomUUID(),
    ...attrs,
  };
}

describe('LdapDirectory', () => {
  let client: FakeClient;
  let directory: LdapDirectory;

  beforeEach(() => {
    client = new FakeClient();
    directory = new LdapDirectory(CONFIG, () => client);
  });

  it('binds the service account, searches one level with an escaped filter, and unbinds', async () => {
    const alice = entry('alice');
    client.entries = [alice];
    const result = await directory.withSession((s) => s.lookup('alice'));
    expect(result).toEqual({
      kind: 'found',
      dn: alice.dn,
      ldapId: alice['ipaUniqueID'],
    });
    expect(client.binds).toEqual([LDAP.bindDn]);
    const search = client.searches[0];
    expect(search?.base).toBe(LDAP.userBaseDn);
    expect(search?.options.scope).toBe('one');
    // Bounded by paging, NOT by sizeLimit: with sizeLimit the pinned ldapts
    // client accepts a truncated (sizeLimitExceeded) result as success.
    expect(search?.options.sizeLimit).toBeUndefined();
    expect(search?.options.paged).toEqual({ pageSize: 2 });
    expect(search?.options.attributes).toEqual([
      'ipaUniqueID',
      'nsAccountLock',
    ]);
    expect(String(search?.options.filter)).toBe(
      '(&(objectClass=posixAccount)(uid=alice))',
    );
    expect(client.unbinds).toBe(1);
  });

  it('never sends a username with filter metacharacters to the directory', async () => {
    for (const name of [
      '*',
      'a*',
      'a)(uid=*',
      'admin)(|(uid=*',
      'x\\2a',
      'A',
    ]) {
      expect(await directory.withSession((s) => s.lookup(name))).toEqual({
        kind: 'not_found',
      });
    }
    expect(client.searches).toHaveLength(0);
  });

  it('maps zero and two results', async () => {
    client.entries = [];
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'not_found',
    });
    client.entries = [entry('alice'), entry('alice')];
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'ambiguous',
    });
  });

  it('refuses incomplete results: size limit, search references, a result that needs a second page', async () => {
    client.searchError = new SizeLimitExceededError();
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'incomplete',
    });
    client.searchError = undefined;
    client.pages = [
      {
        searchEntries: [entry('alice')],
        searchReferences: ['ldaps://other.zt.test/dc=zt,dc=test'],
      },
    ];
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'incomplete',
    });
    client.pages = [
      { searchEntries: [], searchReferences: [] },
      { searchEntries: [], searchReferences: [] },
      { searchEntries: [entry('alice')], searchReferences: [] },
      { searchEntries: [], searchReferences: [] },
    ];
    client.pagesServed = 0;
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'incomplete',
    });
    // At most two pages are ever requested; the third is never fetched.
    expect(client.pagesServed).toBe(2);
  });

  it('a result is accepted only if it fits in the first page: a second page is ambiguous or incomplete', async () => {
    client.pages = [
      { searchEntries: [entry('alice')], searchReferences: [] },
      { searchEntries: [entry('alice')], searchReferences: [] },
    ];
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'ambiguous',
    });
    // One entry, then an empty page: completeness would need a third
    // request, which is never sent, so the result is refused.
    client.pages = [
      { searchEntries: [entry('alice')], searchReferences: [] },
      { searchEntries: [], searchReferences: [] },
    ];
    client.pagesServed = 0;
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'incomplete',
    });
    expect(client.pagesServed).toBe(2);
  });

  it.each([
    ['missing ipaUniqueID', { ipaUniqueID: [] }],
    ['two ipaUniqueID values', { ipaUniqueID: [randomUUID(), randomUUID()] }],
    ['malformed ipaUniqueID', { ipaUniqueID: 'not-a-uuid' }],
    ['injected ipaUniqueID', { ipaUniqueID: "x' OR '1'='1" }],
  ])('refuses an entry with %s (fail closed)', async (_name, attrs) => {
    client.entries = [entry('alice', attrs)];
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'invalid_identity',
    });
  });

  it('normalises the identity to lowercase and reads attributes case-insensitively', async () => {
    const id = randomUUID();
    client.entries = [
      {
        dn: `uid=alice,${LDAP.userBaseDn}`,
        ipauniqueid: id.toUpperCase(),
      },
    ];
    expect(await directory.withSession((s) => s.lookup('alice'))).toMatchObject(
      { ldapId: id },
    );
  });

  it('reports a directory-disabled account', async () => {
    client.entries = [entry('alice', { nsAccountLock: 'TRUE' })];
    expect(await directory.withSession((s) => s.lookup('alice'))).toEqual({
      kind: 'disabled',
    });
  });

  it('checks the password by binding as the user', async () => {
    const alice = entry('alice');
    client.passwords.set(alice.dn, 'correct');
    await expect(
      directory.withSession((s) => s.verifyPassword(alice.dn, 'correct')),
    ).resolves.toBe('valid');
    await expect(
      directory.withSession((s) => s.verifyPassword(alice.dn, 'wrong')),
    ).resolves.toBe('invalid');
  });

  it('never binds with an empty password (anonymous bind would "succeed")', async () => {
    const result = await directory.withSession((s) =>
      s.verifyPassword(`uid=alice,${LDAP.userBaseDn}`, ''),
    );
    expect(result).toBe('rejected');
    expect(client.binds).toEqual([LDAP.bindDn]);
  });

  it('maps other LDAP refusals to "rejected" and transport errors to unavailable', async () => {
    client.userBindError = new UnwillingToPerformError();
    await expect(
      directory.withSession((s) => s.verifyPassword('uid=a,dc=x', 'pw')),
    ).resolves.toBe('rejected');
    client.userBindError = new Error('socket hang up');
    await expect(
      directory.withSession((s) => s.verifyPassword('uid=a,dc=x', 'pw')),
    ).rejects.toBeInstanceOf(LdapUnavailableError);
    expect(client.unbinds).toBe(2);
  });

  it('fails closed when the service bind fails, and still unbinds', async () => {
    client.serviceBindError = new InvalidCredentialsError();
    await expect(
      directory.withSession((s) => s.lookup('alice')),
    ).rejects.toBeInstanceOf(LdapUnavailableError);
    client.serviceBindError = new Error('ECONNREFUSED');
    await expect(
      directory.withSession((s) => s.lookup('alice')),
    ).rejects.toBeInstanceOf(LdapUnavailableError);
    expect(client.searches).toHaveLength(0);
    expect(client.unbinds).toBe(2);
  });

  it('fails closed on search errors and when the client cannot be created', async () => {
    client.searchError = new InsufficientAccessError();
    await expect(
      directory.withSession((s) => s.lookup('alice')),
    ).rejects.toBeInstanceOf(LdapUnavailableError);
    const broken = new LdapDirectory(CONFIG, () => {
      throw new Error('bad url');
    });
    await expect(
      broken.withSession(() => Promise.resolve(1)),
    ).rejects.toBeInstanceOf(LdapUnavailableError);
  });

  it('unbinds even when the caller work throws', async () => {
    await expect(
      directory.withSession(() => Promise.reject(new Error('database down'))),
    ).rejects.toThrow('database down');
    expect(client.unbinds).toBe(1);
  });
});
