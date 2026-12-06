/**
 * AccessRepository transaction handling with a fake Prisma client:
 * statement order, parameterisation, rollback vs unknown COMMIT outcome,
 * and fail-closed mapping of malformed data. Real SQL behaviour is tested
 * against PostgreSQL in test/db/access/.
 */
import { Logger } from '@nestjs/common';
import type { PrismaService } from '../database/prisma.service';
import { Prisma } from '../generated/prisma/client';
import { PolicyDataError } from './access-policy';
import {
  AccessRepository,
  DecisionOutcomeUnknownError,
  type NewAccessRequest,
} from './access.repository';
import {
  AccessOverloadedError,
  AccessWriteAdmission,
} from './access-write-admission';

const USER = '11111111-1111-4111-8111-111111111111';
const SERVER = '22222222-2222-4222-8222-222222222222';
const REQUEST = '33333333-3333-4333-8333-333333333333';
const REASON = 'SENTINEL_REASON_9c2e';

interface Recorded {
  readonly sql: string;
  readonly values: unknown[];
}

const FACTS_APPROVE = {
  decided_at: '2026-12-06 12:00:00.123456+00',
  account_eligible: true,
  server_id: SERVER,
  hostname: 'web01',
  server_enabled: true,
  granting_roles: 2,
  min_minutes: 15,
};

const INSERTED = {
  id: REQUEST,
  server_id: SERVER,
  hostname: 'web01',
  reason: REASON,
  decision: 'APPROVED',
  decision_method: 'RBAC',
  decision_reason: 'ssh_grant',
  max_session_minutes: 15,
  risk_score: null,
  factor_scores: null,
  requested_at: new Date('2026-12-06T12:00:00.100Z'),
  decided_at: new Date('2026-12-06T12:00:00.123Z'),
};

class FakePrisma {
  readonly statements: Recorded[] = [];
  /** Answers for $queryRaw, in order. */
  answers: unknown[][] = [];
  /** Error raised after the callback resolved (a failed COMMIT). */
  commitError: Error | undefined;
  /** Error raised by the n-th $queryRaw (1-based). */
  failQuery: { n: number; error: Error } | undefined;
  committed = false;
  rolledBack = false;

  private record(strings: TemplateStringsArray, values: unknown[]): void {
    this.statements.push({ sql: strings.join('?'), values });
  }

  readonly tx = {
    $executeRaw: (strings: TemplateStringsArray, ...values: unknown[]) => {
      this.record(strings, values);
      return Promise.resolve(1);
    },
    $queryRaw: (strings: TemplateStringsArray, ...values: unknown[]) => {
      this.record(strings, values);
      const n = this.statements.filter(
        (s) => !s.sql.includes('set_config'),
      ).length;
      if (this.failQuery?.n === n) {
        return Promise.reject(this.failQuery.error);
      }
      return Promise.resolve(this.answers.shift() ?? []);
    },
  };

  $queryRaw = this.tx.$queryRaw;

  async $transaction<T>(
    work: (tx: FakePrisma['tx']) => Promise<T>,
    options: { isolationLevel: string },
  ): Promise<T> {
    expect(options.isolationLevel).toBe('ReadCommitted');
    let result: T;
    try {
      result = await work(this.tx);
    } catch (error) {
      this.rolledBack = true;
      throw error;
    }
    if (this.commitError !== undefined) {
      throw this.commitError;
    }
    this.committed = true;
    return result;
  }
}

function newRepository(
  prisma: FakePrisma,
  admission = new AccessWriteAdmission(),
): AccessRepository {
  return new AccessRepository(prisma as unknown as PrismaService, admission);
}

const INPUT: NewAccessRequest = {
  requestId: REQUEST,
  userId: USER,
  serverId: SERVER,
  reason: REASON,
  sourceAddress: '127.0.0.1',
};

describe('AccessRepository.decideAndRecord (unit, fake Prisma)', () => {
  let prisma: FakePrisma;
  let repository: AccessRepository;
  let admission: AccessWriteAdmission;
  let errors: string[];

  beforeEach(() => {
    prisma = new FakePrisma();
    admission = new AccessWriteAdmission();
    repository = newRepository(prisma, admission);
    errors = [];
    jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation((message: unknown) => {
        errors.push(String(message));
      });
  });

  afterEach(() => jest.restoreAllMocks());

  it('lock_timeout, facts, insert, audit — in that order, all parameterised', async () => {
    prisma.answers = [[FACTS_APPROVE], [INSERTED], []];
    const result = await repository.decideAndRecord(INPUT);
    expect(result).toMatchObject({
      kind: 'recorded',
      record: { id: REQUEST, decision: 'APPROVED', maxSessionMinutes: 15 },
    });
    expect(prisma.committed).toBe(true);
    const [config, facts, insert, audit] = prisma.statements;
    expect(config?.sql).toContain('lock_timeout');
    expect(config?.values).toEqual(['3000ms']);
    expect(facts?.sql).toContain('SELECT t.now::text AS decided_at');
    expect(insert?.sql).toContain('INSERT INTO gateway.access_requests');
    expect(audit?.sql).toContain('INSERT INTO gateway.audit_log');
    // User input is only ever a bound value, never part of the SQL text.
    for (const statement of prisma.statements) {
      expect(statement.sql).not.toContain(REASON);
      expect(statement.sql).not.toContain(SERVER);
      expect(statement.sql).not.toContain(USER);
    }
    expect(insert?.values).toEqual(
      expect.arrayContaining([
        REQUEST,
        USER,
        SERVER,
        REASON,
        '127.0.0.1',
        FACTS_APPROVE.decided_at,
        'APPROVED',
        'ssh_grant',
        15,
      ]),
    );
    // The free-text reason never reaches the audit chain.
    const details = JSON.parse(String(audit?.values[3])) as Record<
      string,
      unknown
    >;
    expect(details).toEqual({
      requestId: REQUEST,
      serverId: SERVER,
      hostname: 'web01',
      decision: 'APPROVED',
      decisionMethod: 'RBAC',
      decisionReason: 'ssh_grant',
      maxSessionMinutes: 15,
      source: '127.0.0.1',
    });
    expect(JSON.stringify(audit?.values)).not.toContain(REASON);
  });

  it('ineligible account or unknown server: nothing is written', async () => {
    prisma.answers = [[{ ...FACTS_APPROVE, account_eligible: false }]];
    expect(await repository.decideAndRecord(INPUT)).toEqual({
      kind: 'account_ineligible',
    });
    expect(prisma.statements).toHaveLength(2);

    prisma = new FakePrisma();
    repository = newRepository(prisma, admission);
    prisma.answers = [
      [
        {
          ...FACTS_APPROVE,
          server_id: null,
          hostname: null,
          server_enabled: null,
          granting_roles: 0,
          min_minutes: null,
        },
      ],
    ];
    expect(await repository.decideAndRecord(INPUT)).toEqual({
      kind: 'unknown_server',
    });
    expect(prisma.statements.some((s) => s.sql.includes('INSERT'))).toBe(false);
  });

  it('an audit failure rolls back: definite failure, not "unknown"', async () => {
    prisma.answers = [[FACTS_APPROVE], [INSERTED]];
    const lockTimeout = Object.assign(new Error('lock timeout'), {
      code: 'P2010',
    });
    prisma.failQuery = { n: 3, error: lockTimeout };
    await expect(repository.decideAndRecord(INPUT)).rejects.toBe(lockTimeout);
    expect(prisma.rolledBack).toBe(true);
    expect(errors).toEqual([
      expect.stringContaining('ACCESS DECISION NOT RECORDED'),
    ]);
    expect(errors.join()).not.toContain(REASON);
  });

  it('a COMMIT error after every statement succeeded is UNKNOWN, logged with the request id, never retried', async () => {
    prisma.answers = [[FACTS_APPROVE], [INSERTED], []];
    prisma.commitError = Object.assign(new Error('connection lost'), {
      code: 'ECONNRESET',
    });
    const error = await repository
      .decideAndRecord(INPUT)
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(DecisionOutcomeUnknownError);
    expect((error as DecisionOutcomeUnknownError).requestId).toBe(REQUEST);
    // Exactly one attempt: four statements, no second transaction.
    expect(prisma.statements).toHaveLength(4);
    // The exact allowlisted event (safe-log-events.ts), so the production
    // logger prints it; class name and code only, never the error text.
    expect(errors).toEqual([
      `ACCESS DECISION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by request id (request=${REQUEST} user=${USER} cause=Error code=ECONNRESET)`,
    ]);
    expect(errors.join()).not.toContain(REASON);
    expect(errors.join()).not.toContain('connection lost');
    expect(admission.inFlight).toBe(0);
  });

  it.each([
    ['no facts row', []],
    ['two facts rows', [FACTS_APPROVE, FACTS_APPROVE]],
    ['grant without duration', [{ ...FACTS_APPROVE, min_minutes: null }]],
    ['duration out of range', [{ ...FACTS_APPROVE, min_minutes: 0 }]],
    ['missing decision time', [{ ...FACTS_APPROVE, decided_at: '' }]],
    ['server without hostname', [{ ...FACTS_APPROVE, hostname: null }]],
  ])('malformed authorization data fails closed: %s', async (_label, rows) => {
    prisma.answers = [rows];
    await expect(repository.decideAndRecord(INPUT)).rejects.toBeInstanceOf(
      PolicyDataError,
    );
    expect(prisma.statements.some((s) => s.sql.includes('INSERT'))).toBe(false);
  });

  it('an unexpected stored row fails closed', async () => {
    prisma.answers = [
      [FACTS_APPROVE],
      [{ ...INSERTED, decision: 'MAYBE' }],
      [],
    ];
    await expect(repository.decideAndRecord(INPUT)).rejects.toBeInstanceOf(
      PolicyDataError,
    );
    expect(prisma.rolledBack).toBe(true);
  });

  it('admission is released on every path: approved, not written, rolled back, unknown COMMIT, malformed data', async () => {
    const run = async (setup: (p: FakePrisma) => void): Promise<void> => {
      prisma = new FakePrisma();
      setup(prisma);
      repository = newRepository(prisma, admission);
      await repository.decideAndRecord(INPUT).catch(() => undefined);
      expect(admission.inFlight).toBe(0);
    };
    await run((p) => (p.answers = [[FACTS_APPROVE], [INSERTED], []]));
    await run(
      (p) => (p.answers = [[{ ...FACTS_APPROVE, account_eligible: false }]]),
    );
    await run((p) => {
      p.answers = [[FACTS_APPROVE], [INSERTED]];
      p.failQuery = { n: 3, error: new Error('audit') };
    });
    await run((p) => {
      p.answers = [[FACTS_APPROVE], [INSERTED], []];
      p.commitError = new Error('lost');
    });
    await run((p) => (p.answers = [[]]));
  });
});

describe('AccessRepository write admission (pool protection)', () => {
  afterEach(() => jest.restoreAllMocks());

  it('over the limit: refused at once, before any transaction is opened; capacity returns after release', async () => {
    jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    const admission = new AccessWriteAdmission({ limit: 1 });
    const prisma = new FakePrisma();
    let finish: (() => void) | undefined;
    const started = new Promise<void>((resolve) => {
      prisma.tx.$executeRaw = (strings, ...values) => {
        prisma.statements.push({ sql: strings.join('?'), values });
        resolve();
        return new Promise<number>((done) => {
          finish = () => done(1);
        });
      };
    });
    const transaction = jest.spyOn(prisma, '$transaction');
    const repository = newRepository(prisma, admission);
    prisma.answers = [[FACTS_APPROVE], [INSERTED], []];

    const first = repository.decideAndRecord(INPUT);
    await started;
    expect(admission.inFlight).toBe(1);

    await expect(repository.decideAndRecord(INPUT)).rejects.toBeInstanceOf(
      AccessOverloadedError,
    );
    // The refused call never opened a transaction.
    expect(transaction).toHaveBeenCalledTimes(1);

    finish?.();
    await expect(first).resolves.toMatchObject({ kind: 'recorded' });
    expect(admission.inFlight).toBe(0);

    const again = new FakePrisma();
    again.answers = [[FACTS_APPROVE], [INSERTED], []];
    await expect(
      newRepository(again, admission).decideAndRecord(INPUT),
    ).resolves.toMatchObject({ kind: 'recorded' });
  });

  it('reads are not subject to write admission', async () => {
    const admission = new AccessWriteAdmission({ limit: 1 });
    const release = admission.acquire();
    const prisma = new FakePrisma();
    prisma.answers = [[{ eligible: true, server_id: null }], []];
    const repository = newRepository(prisma, admission);
    await expect(repository.listAuthorizedServers(USER)).resolves.toEqual({
      kind: 'listed',
      servers: [],
    });
    await expect(repository.findOwnRequest(USER, REQUEST)).resolves.toBeNull();
    release();
  });
});

describe('AccessRepository decision time (review finding: snapshot vs clock)', () => {
  /** Full SQL text of a recorded statement, with nested fragments expanded. */
  function fullSql(statement: Recorded | undefined): string {
    return [
      statement?.sql ?? '',
      ...(statement?.values ?? [])
        .filter((v): v is Prisma.Sql => v instanceof Prisma.Sql)
        .map((v) => v.sql),
    ].join(' ');
  }

  it('the decision and the listing judge lockout expiry at transaction_timestamp(), never a later clock', async () => {
    const prisma = new FakePrisma();
    const repository = newRepository(prisma);
    prisma.answers = [
      [FACTS_APPROVE],
      [INSERTED],
      [],
      [{ eligible: true, server_id: null }],
    ];
    await repository.decideAndRecord(INPUT);
    await repository.listAuthorizedServers(USER);
    const facts = fullSql(prisma.statements[1]);
    const listing = fullSql(prisma.statements[4]);
    for (const sql of [facts, listing]) {
      expect(sql).toContain('transaction_timestamp() AS now');
      expect(sql).not.toContain('statement_timestamp');
      expect(sql).toContain('u.locked_until <= t.now');
      expect(sql).not.toContain('clock_timestamp');
      expect(sql).not.toMatch(/\bnow\(\)/);
    }
    // decided_at is that same statement time (exact text round trip).
    expect(prisma.statements[2]?.values).toContain(FACTS_APPROVE.decided_at);
  });
});

describe('AccessRepository reads (unit, fake Prisma)', () => {
  let prisma: FakePrisma;
  let repository: AccessRepository;

  beforeEach(() => {
    prisma = new FakePrisma();
    repository = newRepository(prisma);
  });

  it('listing: missing or ineligible account', async () => {
    prisma.answers = [[]];
    expect(await repository.listAuthorizedServers(USER)).toEqual({
      kind: 'account_ineligible',
    });
    prisma.answers = [[{ eligible: false, server_id: null }]];
    expect(await repository.listAuthorizedServers(USER)).toEqual({
      kind: 'account_ineligible',
    });
  });

  it('listing: eligible with nothing granted, and with grants', async () => {
    prisma.answers = [[{ eligible: true, server_id: null }]];
    expect(await repository.listAuthorizedServers(USER)).toEqual({
      kind: 'listed',
      servers: [],
    });
    prisma.answers = [
      [
        {
          eligible: true,
          server_id: SERVER,
          hostname: 'web01',
          description: 'Lab web server',
          environment: 'LAB',
          granting_roles: 2,
          min_minutes: 15,
        },
      ],
    ];
    expect(await repository.listAuthorizedServers(USER)).toEqual({
      kind: 'listed',
      servers: [
        {
          id: SERVER,
          hostname: 'web01',
          description: 'Lab web server',
          environment: 'LAB',
          maxSessionMinutes: 15,
        },
      ],
    });
  });

  it('listing: inconsistent rows fail closed', async () => {
    prisma.answers = [
      [
        {
          eligible: true,
          server_id: SERVER,
          hostname: 'web01',
          description: null,
          environment: 'LAB',
          granting_roles: 1,
          min_minutes: 90,
        },
      ],
    ];
    await expect(repository.listAuthorizedServers(USER)).rejects.toBeInstanceOf(
      PolicyDataError,
    );
  });

  it('lookup is scoped to the owner in SQL (both ids are bound values)', async () => {
    prisma.answers = [[]];
    expect(await repository.findOwnRequest(USER, REQUEST)).toBeNull();
    const [lookup] = prisma.statements;
    expect(lookup?.sql).toMatch(
      /ar\.id = \?::uuid\s+AND ar\.user_id = \?::uuid/,
    );
    expect(lookup?.values).toEqual([REQUEST, USER]);
  });
});
