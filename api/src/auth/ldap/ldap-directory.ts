/**
 * FreeIPA directory access over LDAPS (ldapts).
 *
 * One short-lived connection per authentication attempt:
 *   1. connect with TLS: only the configured CA is trusted, the certificate
 *      must name the configured host, there is no plain-text fallback;
 *   2. bind as the read-only service account;
 *   3. search the user container (one level) with an escaped filter object
 *      (&(objectClass=posixAccount)(uid=<username>)), with the simple paged
 *      results control (page size 2) and at most TWO search requests;
 *   4. the result is accepted only if the search completed successfully
 *      and is complete: it fits in the first page (the server sent no
 *      continuation cookie), has no search references, and holds exactly
 *      one entry with exactly one valid ipaUniqueID;
 *   5. bind as that entry's DN with the submitted password (only when the
 *      caller decides to, see PrimaryAuthenticator);
 *   6. unbind on every path (success, failure, error).
 *
 * Why paging and not the sizeLimit search option: with sizeLimit set, the
 * pinned ldapts client (9.3.6, Client._sendSearch) treats a final
 * sizeLimitExceeded status as success and returns the PARTIAL entries, so
 * a truncated result could look like a unique match. Without sizeLimit,
 * every non-success final status is raised as an error.
 *
 * Request bound: searchPaginated sends the next request only when the
 * iterator is advanced after a page that carried a continuation cookie.
 * The iterator is advanced once after the first page, to learn whether the
 * result is complete (no cookie: the iterator ends without a request). A
 * second page means the result did not fit in one page: it is refused and
 * the iterator is closed without advancing, so a third request is never
 * sent.
 *
 * Resource limit that the client cannot enforce: the pinned ldapts sends
 * the paged results control as NON-critical and offers no way to mark it
 * critical (searchPaginated builds it internally and search() rejects a
 * caller-supplied paging control). A server that ignores the control may
 * answer with every matching entry in one response, which ldapts buffers
 * in memory before this code can look at it. The search is still bounded
 * by the server time limit (timeLimit) and the client operation timeout,
 * and such a result is refused (ambiguous or incomplete), but its size is
 * not bounded here. Verified paging and a size limit on the service
 * account are therefore a deployment prerequisite (see README).
 *
 * Results are typed outcomes; error details from the server are never
 * passed on. Connection, TLS and timeout problems raise
 * LdapUnavailableError so the caller fails closed.
 */
import { Inject, Injectable } from '@nestjs/common';
import {
  AndFilter,
  Client,
  EqualityFilter,
  InvalidCredentialsError,
  ResultCodeError,
  SizeLimitExceededError,
  type Entry,
  type SearchOptions,
  type SearchResult,
} from 'ldapts';
import { AUTH_CONFIG } from '../auth.constants';
import type { AuthConfig, LdapConfig } from '../auth-config';
import { USERNAME_PATTERN } from '../dto/auth-requests';

/** The subset of the ldapts Client used here (replaced by fakes in tests). */
export interface LdapClientLike {
  bind(dn: string, password: string): Promise<void>;
  searchPaginated(
    baseDn: string,
    options: SearchOptions,
  ): AsyncGenerator<SearchResult>;
  unbind(): Promise<void>;
}

export type LdapClientFactory = (config: LdapConfig) => LdapClientLike;

export const LDAP_CLIENT_FACTORY = Symbol('LDAP_CLIENT_FACTORY');

/** Default factory: a real ldapts client with verified TLS. */
export const createLdapsClient: LdapClientFactory = (config) =>
  new Client({
    url: config.url,
    timeout: config.timeoutMs,
    connectTimeout: config.timeoutMs,
    strictDN: true,
    tlsOptions: {
      ca: [config.caPem],
      rejectUnauthorized: true,
      servername: config.host,
      minVersion: 'TLSv1.2',
    },
  });

export class LdapUnavailableError extends Error {
  constructor() {
    super('Directory unavailable');
    this.name = 'LdapUnavailableError';
  }
}

export type DirectoryLookup =
  | { readonly kind: 'found'; readonly dn: string; readonly ldapId: string }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'ambiguous' }
  /** Truncated, referral-bearing or otherwise not provably complete. */
  | { readonly kind: 'incomplete' }
  | { readonly kind: 'invalid_identity' }
  | { readonly kind: 'disabled' };

/** valid: password accepted; invalid: wrong password; rejected: other refusal. */
export type PasswordCheck = 'valid' | 'invalid' | 'rejected';

const IPA_UNIQUE_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_PASSWORD_LENGTH = 1024;
/** Paged-results page size; two entries already prove ambiguity. */
const SEARCH_PAGE_SIZE = 2;

function attribute(entry: Entry, name: string): string[] | undefined {
  const key = Object.keys(entry).find(
    (candidate) => candidate.toLowerCase() === name.toLowerCase(),
  );
  if (key === undefined || key === 'dn') {
    return undefined;
  }
  const value = entry[key];
  const values = Array.isArray(value) ? value : [value];
  return values.map((item) =>
    Buffer.isBuffer(item) ? item.toString('utf8') : String(item),
  );
}

export class LdapSession {
  constructor(
    private readonly client: LdapClientLike,
    private readonly config: LdapConfig,
  ) {}

  async lookup(username: string): Promise<DirectoryLookup> {
    if (!USERNAME_PATTERN.test(username)) {
      return { kind: 'not_found' };
    }
    const entries: Entry[] = [];
    try {
      const pages = this.client.searchPaginated(this.config.userBaseDn, {
        scope: 'one',
        derefAliases: 'never',
        filter: new AndFilter({
          filters: [
            new EqualityFilter({
              attribute: 'objectClass',
              value: 'posixAccount',
            }),
            new EqualityFilter({ attribute: 'uid', value: username }),
          ],
        }),
        attributes: ['ipaUniqueID', 'nsAccountLock'],
        paged: { pageSize: SEARCH_PAGE_SIZE },
        timeLimit: Math.ceil(this.config.timeoutMs / 1000),
      });
      // At most two requests (see header). Leaving the loop closes the
      // iterator without sending another request; the connection is closed
      // by withSession.
      let pageCount = 0;
      for await (const page of pages) {
        pageCount += 1;
        if (page.searchReferences.length > 0) {
          return { kind: 'incomplete' };
        }
        entries.push(...page.searchEntries);
        if (entries.length > 1) {
          return { kind: 'ambiguous' };
        }
        if (pageCount > 1) {
          // The first page carried a continuation cookie: the result is not
          // complete in one page and is not read further.
          return { kind: 'incomplete' };
        }
      }
    } catch (error: unknown) {
      if (error instanceof SizeLimitExceededError) {
        return { kind: 'incomplete' };
      }
      throw new LdapUnavailableError();
    }
    if (entries.length === 0) {
      return { kind: 'not_found' };
    }
    const entry = entries[0] as Entry;
    const ids = attribute(entry, 'ipaUniqueID');
    const id = ids?.[0]?.toLowerCase();
    if (
      typeof entry.dn !== 'string' ||
      entry.dn === '' ||
      ids?.length !== 1 ||
      id === undefined ||
      !IPA_UNIQUE_ID_PATTERN.test(id)
    ) {
      return { kind: 'invalid_identity' };
    }
    const locks = attribute(entry, 'nsAccountLock') ?? [];
    if (locks.some((value) => value.trim().toLowerCase() === 'true')) {
      return { kind: 'disabled' };
    }
    return { kind: 'found', dn: entry.dn, ldapId: id };
  }

  /**
   * Closes the directory connection now (used when the attempt loses its
   * lock). A bind in flight is rejected by the client; the server may still
   * have processed it. Never throws.
   */
  abort(): void {
    void this.client.unbind().catch(() => undefined);
  }

  /**
   * Binds as the user. An empty password is never sent: LDAP treats a
   * simple bind with a DN and an empty password as an unauthenticated
   * (anonymous) bind that "succeeds".
   */
  async verifyPassword(dn: string, password: string): Promise<PasswordCheck> {
    if (
      typeof password !== 'string' ||
      password.length === 0 ||
      password.length > MAX_PASSWORD_LENGTH ||
      dn.length === 0
    ) {
      return 'rejected';
    }
    try {
      await this.client.bind(dn, password);
      return 'valid';
    } catch (error: unknown) {
      if (error instanceof InvalidCredentialsError) {
        return 'invalid';
      }
      if (error instanceof ResultCodeError) {
        return 'rejected';
      }
      throw new LdapUnavailableError();
    }
  }
}

@Injectable()
export class LdapDirectory {
  private readonly config: LdapConfig;

  constructor(
    @Inject(AUTH_CONFIG) config: AuthConfig,
    @Inject(LDAP_CLIENT_FACTORY) private readonly factory: LdapClientFactory,
  ) {
    this.config = config.ldap;
  }

  /**
   * Opens a connection, binds the service account, runs `work`, and always
   * closes the connection afterwards.
   */
  async withSession<T>(work: (session: LdapSession) => Promise<T>): Promise<T> {
    let client: LdapClientLike;
    try {
      client = this.factory(this.config);
    } catch {
      throw new LdapUnavailableError();
    }
    try {
      try {
        await client.bind(this.config.bindDn, this.config.bindPassword);
      } catch {
        // Wrong service credentials are a configuration fault, not a user
        // failure: fail closed for everyone.
        throw new LdapUnavailableError();
      }
      return await work(new LdapSession(client, this.config));
    } finally {
      await client.unbind().catch(() => undefined);
    }
  }
}
