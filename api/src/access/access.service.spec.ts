import { HttpException } from '@nestjs/common';
import type { CurrentUser } from '../auth/account-state.repository';
import type {
  AccessRepository,
  AccessRequestRecord,
  DecisionResult,
  NewAccessRequest,
  ServerListing,
} from './access.repository';
import { AccessService } from './access.service';

const USER: CurrentUser = {
  id: '11111111-1111-4111-8111-111111111111',
  username: 'alice',
  fullName: null,
  email: null,
  status: 'ACTIVE',
  mfaEnabled: true,
  temporarilyLocked: false,
  // A stale role list from the guard: the service must never use it.
  roles: ['senior'],
};
const SERVER = '22222222-2222-4222-8222-222222222222';

const RECORD: AccessRequestRecord = {
  id: '33333333-3333-4333-8333-333333333333',
  serverId: SERVER,
  hostname: 'db01',
  reason: 'check slow queries',
  decision: 'DENIED',
  decisionMethod: 'RBAC',
  decisionReason: 'no_ssh_grant',
  maxSessionMinutes: null,
  riskScore: null,
  factorScores: null,
  requestedAt: new Date('2026-12-06T12:00:00.000Z'),
  decidedAt: new Date('2026-12-06T12:00:00.010Z'),
};

class FakeRepository {
  decisions: NewAccessRequest[] = [];
  decision: DecisionResult = { kind: 'recorded', record: RECORD };
  listing: ServerListing = { kind: 'listed', servers: [] };
  lookups: [string, string][] = [];
  found: AccessRequestRecord | null = RECORD;

  decideAndRecord(input: NewAccessRequest): Promise<DecisionResult> {
    this.decisions.push(input);
    return Promise.resolve(this.decision);
  }
  listAuthorizedServers(): Promise<ServerListing> {
    return Promise.resolve(this.listing);
  }
  findOwnRequest(
    userId: string,
    requestId: string,
  ): Promise<AccessRequestRecord | null> {
    this.lookups.push([userId, requestId]);
    return Promise.resolve(this.found);
  }
}

function status(error: unknown): number {
  return (error as HttpException).getStatus();
}

describe('AccessService (unit, fake repository)', () => {
  let repository: FakeRepository;
  let service: AccessService;

  beforeEach(() => {
    repository = new FakeRepository();
    service = new AccessService(repository as unknown as AccessRepository);
  });

  it('decides with the user id only; ids are server-generated and unique', async () => {
    await service.createRequest(
      USER,
      { serverId: SERVER, reason: 'r' },
      '127.0.0.1',
    );
    await service.createRequest(
      USER,
      { serverId: SERVER, reason: 'r' },
      '127.0.0.1',
    );
    const [first, second] = repository.decisions;
    expect(first?.requestId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(first).toEqual({
      requestId: first?.requestId,
      userId: USER.id,
      serverId: SERVER,
      reason: 'r',
      sourceAddress: '127.0.0.1',
    });
    expect(first?.requestId).not.toBe(second?.requestId);
    // No role information is passed down: the repository re-reads it.
    expect(JSON.stringify(repository.decisions)).not.toContain('senior');
  });

  it('a recorded decision is returned with null risk fields and certificate', async () => {
    const created = await service.createRequest(
      USER,
      { serverId: SERVER, reason: 'r' },
      '127.0.0.1',
    );
    expect(created).toEqual({
      requestId: RECORD.id,
      serverId: SERVER,
      hostname: 'db01',
      reason: 'check slow queries',
      decision: 'DENIED',
      decisionMethod: 'RBAC',
      decisionReason: 'no_ssh_grant',
      maxSessionMinutes: null,
      riskScore: null,
      factorScores: null,
      requestedAt: '2026-12-06T12:00:00.000Z',
      decidedAt: '2026-12-06T12:00:00.010Z',
      certificate: null,
    });
  });

  it('account no longer usable at decision time → 401; unknown server → 404', async () => {
    repository.decision = { kind: 'account_ineligible' };
    expect(
      status(
        await service
          .createRequest(USER, { serverId: SERVER, reason: 'r' }, '::1')
          .catch((e: unknown) => e),
      ),
    ).toBe(401);
    repository.decision = { kind: 'unknown_server' };
    const error = await service
      .createRequest(USER, { serverId: SERVER, reason: 'r' }, '::1')
      .catch((e: unknown) => e);
    expect(status(error)).toBe(404);
    expect((error as HttpException).getResponse()).toEqual({
      statusCode: 404,
      message: 'Not found',
      error: 'Not Found',
    });
  });

  it('repository failures propagate (the filter turns them into 503)', async () => {
    const failure = new Error('db down');
    repository.decideAndRecord = () => Promise.reject(failure);
    await expect(
      service.createRequest(USER, { serverId: SERVER, reason: 'r' }, '::1'),
    ).rejects.toBe(failure);
  });

  it('listing maps servers; an ineligible account gets 401', async () => {
    repository.listing = {
      kind: 'listed',
      servers: [
        {
          id: SERVER,
          hostname: 'db01',
          description: null,
          environment: 'LAB',
          maxSessionMinutes: 30,
        },
      ],
    };
    expect(await service.listServers(USER)).toEqual({
      servers: [
        {
          id: SERVER,
          hostname: 'db01',
          description: null,
          environment: 'LAB',
          ssh: true,
          maxSessionMinutes: 30,
        },
      ],
    });
    repository.listing = { kind: 'account_ineligible' };
    expect(
      status(await service.listServers(USER).catch((e: unknown) => e)),
    ).toBe(401);
  });

  it("lookups are scoped to the caller; another user's request is a plain 404", async () => {
    const view = await service.getRequest(USER, RECORD.id);
    expect(view).not.toHaveProperty('certificate');
    expect(view).not.toHaveProperty('sourceIp');
    expect(repository.lookups).toEqual([[USER.id, RECORD.id]]);
    repository.found = null;
    const error = await service
      .getRequest(USER, RECORD.id)
      .catch((e: unknown) => e);
    expect(status(error)).toBe(404);
    expect((error as HttpException).getResponse()).toEqual({
      statusCode: 404,
      message: 'Not found',
      error: 'Not Found',
    });
  });
});
