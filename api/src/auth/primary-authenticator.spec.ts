import { randomUUID } from 'node:crypto';
import { InvalidCredentialsError, type Entry, type SearchResult } from 'ldapts';
import type {
  AccountState,
  AccountStateRepository,
} from './account-state.repository';
import {
  Attempt,
  type AdmissionResult,
  type AttemptAdmission,
} from './attempt-admission';
import type { AuthConfig, LdapConfig } from './auth-config';
import { FakeAttemptLock } from '../../test/support/fake-attempt-lock';
import {
  LdapDirectory,
  LdapUnavailableError,
  type LdapClientLike,
} from './ldap/ldap-directory';
import { AttemptLockLostError } from './attempt-lock';
import { PrimaryAuthenticator } from './primary-authenticator';

const LDAP: LdapConfig = {
  url: 'ldaps://idp.zt.test:636',
  host: 'idp.zt.test',
  caPem: 'unused',
  bindDn: 'uid=svc,cn=sysaccounts,cn=etc,dc=zt,dc=test',
  bindPassword: 'service-pw',
  userBaseDn: 'cn=users,cn=accounts,dc=zt,dc=test',
  timeoutMs: 5000,
};
const PASSWORD = 'SENTINEL_PRIMARY_PW_91c2';

/** Records every call in one ordered log. */
class Fixture {
  readonly log: string[] = [];
  entries: Entry[] = [];
  pages: SearchResult[] | undefined;
  account: AccountState | null = null;
  admission: AdmissionResult = { kind: 'refused', reason: 'attempt_limit' };
  userBind: 'valid' | 'invalid' | 'down' | 'hang' = 'invalid';
  lock: FakeAttemptLock | undefined;
  private pendingBind: ((error: Error) => void) | undefined;

  readonly client: LdapClientLike = {
    bind: (dn: string): Promise<void> => {
      if (dn === LDAP.bindDn) {
        this.log.push('service-bind');
        return Promise.resolve();
      }
      this.log.push(`user-bind:${dn}`);
      if (this.userBind === 'down') {
        return Promise.reject(new Error('socket closed'));
      }
      if (this.userBind === 'hang') {
        // Like ldapts: a pending bind is rejected when the socket closes.
        return new Promise<void>((_resolve, reject) => {
          this.pendingBind = reject;
        });
      }
      return this.userBind === 'valid'
        ? Promise.resolve()
        : Promise.reject(new InvalidCredentialsError());
    },
    searchPaginated: (): AsyncGenerator<SearchResult> => {
      this.log.push('search');
      const pages = this.pages ?? [
        { searchEntries: this.entries, searchReferences: [] },
      ];
      return (async function* () {
        for (const page of pages) {
          yield await Promise.resolve(page);
        }
      })();
    },
    unbind: (): Promise<void> => {
      this.log.push('unbind');
      this.pendingBind?.(new Error('Connection closed'));
      this.pendingBind = undefined;
      return Promise.resolve();
    },
  };

  readonly accounts = {
    findByLdapId: (): Promise<AccountState | null> => {
      this.log.push('find-account');
      return Promise.resolve(this.account);
    },
  } as unknown as AccountStateRepository;

  readonly gate = {
    admit: (): Promise<AdmissionResult> => {
      this.log.push('admit');
      return Promise.resolve(this.admission);
    },
  } as unknown as AttemptAdmission;

  /** An admitted attempt whose lock release is logged as 'end'. */
  admitted(userId: string): Attempt {
    const attempt = new Attempt(
      userId,
      { count: 0, windowStart: null },
      (this.lock = new FakeAttemptLock(() => this.log.push('end'))),
    );
    this.admission = { kind: 'admitted', attempt };
    return attempt;
  }

  authenticator(): PrimaryAuthenticator {
    return new PrimaryAuthenticator(
      new LdapDirectory({ ldap: LDAP } as unknown as AuthConfig, () => {
        this.log.length = 0;
        return this.client;
      }),
      this.accounts,
      this.gate,
    );
  }

  userBinds(): string[] {
    return this.log.filter((entry) => entry.startsWith('user-bind:'));
  }
}

function directoryEntry(attrs: Record<string, string> = {}): Entry {
  return {
    dn: `uid=alice,${LDAP.userBaseDn}`,
    ipaUniqueID: randomUUID(),
    ...attrs,
  };
}

function localAccount(): AccountState {
  return {
    id: randomUUID(),
    username: 'alice',
    status: 'ACTIVE',
    mfaEnabled: true,
    mfaSecretEnc: null,
    mfaLastUsedStep: null,
    temporarilyLocked: false,
    activationPending: false,
  };
}

describe('PrimaryAuthenticator', () => {
  let f: Fixture;

  beforeEach(() => {
    f = new Fixture();
  });

  it.each([
    ['unknown user', (): void => void (f.entries = []), 'unknown_user'],
    [
      'two directory entries',
      (): void => void (f.entries = [directoryEntry(), directoryEntry()]),
      'ambiguous_identity',
    ],
    [
      'a search reference (incomplete result)',
      (): void =>
        void (f.pages = [
          {
            searchEntries: [directoryEntry()],
            searchReferences: ['ldaps://elsewhere/dc=x'],
          },
        ]),
      'incomplete_directory_result',
    ],
    [
      'a directory-disabled entry',
      (): void =>
        void (f.entries = [directoryEntry({ nsAccountLock: 'TRUE' })]),
      'directory_disabled',
    ],
    [
      'an entry without a valid ipaUniqueID',
      (): void => void (f.entries = [directoryEntry({ ipaUniqueID: 'x' })]),
      'invalid_identity',
    ],
    [
      'a directory user without a local account',
      (): void => void (f.entries = [directoryEntry()]),
      'not_provisioned',
    ],
  ])('%s: refused with NO user bind', async (_name, setup, reason) => {
    setup();
    const outcome = await f.authenticator().verify('alice', PASSWORD);
    expect(outcome).toEqual({ kind: 'denied', reason, userId: null });
    expect(f.userBinds()).toEqual([]);
    expect(f.log).not.toContain('admit');
  });

  it('a filtered username is refused without any directory search or bind', async () => {
    const outcome = await f.authenticator().verify('a*)(uid=*', PASSWORD);
    expect(outcome).toMatchObject({ kind: 'denied', reason: 'unknown_user' });
    expect(f.log).toEqual(['service-bind', 'unbind']);
  });

  it.each([
    ['account_locked', 'account_locked'],
    ['temporarily_locked', 'temporarily_locked'],
    ['attempt_limit', 'attempt_limit'],
    ['attempt_in_progress', 'attempt_in_progress'],
  ] as const)(
    'admission refused (%s): no user bind',
    async (refusal, reason) => {
      f.entries = [directoryEntry()];
      f.account = localAccount();
      f.admission = { kind: 'refused', reason: refusal };
      const outcome = await f.authenticator().verify('alice', PASSWORD);
      expect(outcome).toEqual({
        kind: 'denied',
        reason,
        userId: f.account.id,
      });
      expect(f.userBinds()).toEqual([]);
    },
  );

  it('admits the attempt BEFORE binding as the user, and returns the attempt (lock still held)', async () => {
    f.entries = [directoryEntry()];
    f.account = localAccount();
    const attempt = f.admitted(f.account.id);
    f.userBind = 'invalid';
    expect(await f.authenticator().verify('alice', PASSWORD)).toEqual({
      kind: 'invalid_password',
      userId: f.account.id,
      attempt,
    });
    expect(f.log).toEqual([
      'service-bind',
      'search',
      'find-account',
      'admit',
      `user-bind:uid=alice,${LDAP.userBaseDn}`,
      'unbind',
    ]);
    // Not ended here: the caller records the result, then ends it.
    expect(f.log).not.toContain('end');
    f.userBind = 'valid';
    const valid = f.admitted(f.account.id);
    expect(await f.authenticator().verify('alice', PASSWORD)).toMatchObject({
      kind: 'verified',
      attempt: valid,
    });
    expect(f.log).not.toContain('end');
  });

  it('a directory failure during the user bind ends the attempt (lock released, nothing recorded)', async () => {
    f.entries = [directoryEntry()];
    f.account = localAccount();
    f.admitted(f.account.id);
    f.userBind = 'down';
    await expect(
      f.authenticator().verify('alice', PASSWORD),
    ).rejects.toBeInstanceOf(LdapUnavailableError);
    expect(f.log.filter((e) => e === 'end')).toHaveLength(1);
  });

  it('lock lost while the bind is in flight: the directory connection is closed, the bind is cancelled, nothing is returned for it', async () => {
    f.entries = [directoryEntry()];
    f.account = localAccount();
    f.admitted(f.account.id);
    f.userBind = 'hang';
    const pending = f.authenticator().verify('alice', PASSWORD);
    await new Promise((resolve) => setImmediate(resolve));
    expect(f.userBinds()).toHaveLength(1);
    f.lock?.lose();
    await expect(pending).rejects.toBeInstanceOf(AttemptLockLostError);
    const after = f.log.slice(f.log.indexOf(f.userBinds()[0] ?? ''));
    expect(after[1]).toBe('unbind'); // cancelled by closing the connection
    expect(f.log.filter((e) => e === 'end')).toHaveLength(1);
  });

  it('lock already lost when admitted: no password bind is started', async () => {
    f.entries = [directoryEntry()];
    f.account = localAccount();
    f.admitted(f.account.id);
    f.lock?.lose();
    await expect(
      f.authenticator().verify('alice', PASSWORD),
    ).rejects.toBeInstanceOf(AttemptLockLostError);
    expect(f.userBinds()).toEqual([]);
  });
});
