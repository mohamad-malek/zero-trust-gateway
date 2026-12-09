import {
  ConflictException,
  ForbiddenException,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { CurrentUser } from '../auth/account-state.repository';
import type { CertificatesService } from '../certificates/certificates.service';
import type {
  SessionAdminRepository,
  SessionRow,
  TerminationRequest,
} from './session-admin.repository';
import { SessionAdminService } from './session-admin.service';

const ID = '0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f';

function user(roles: string[]): CurrentUser {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    username: 'sara',
    fullName: null,
    email: null,
    status: 'ACTIVE',
    mfaEnabled: true,
    temporarilyLocked: false,
    roles,
  };
}

function row(over: Partial<SessionRow> = {}): SessionRow {
  const started = new Date('2026-12-09T10:00:00Z');
  return {
    id: ID,
    status: 'LIVE',
    user_id: '22222222-2222-4222-8222-222222222222',
    username: 'alice',
    server_id: '33333333-3333-4333-8333-333333333333',
    hostname: 'db01',
    request_id: '44444444-4444-4444-8444-444444444444',
    certificate_id: '55555555-5555-4555-8555-555555555555',
    started_at: started,
    started_at_cursor: '2026-12-09T10:00:00.123456Z',
    expires_at: new Date(started.getTime() + 30 * 60_000),
    ended_at: null,
    end_reason: null,
    last_heartbeat_at: started,
    heartbeat_stale: false,
    terminate_requested_at: null,
    terminate_requested_by: null,
    terminator_username: null,
    terminate_reason: null,
    recording_path: null,
    recording_sha256: null,
    recording_bytes: null,
    recording_truncated: false,
    bytes_in: '0',
    bytes_out: '0',
    certificate_revoked: false,
    ...over,
  };
}

const killed = (over: Partial<SessionRow> = {}): SessionRow =>
  row({
    status: 'KILLED',
    terminate_requested_at: new Date('2026-12-09T10:05:00Z'),
    terminate_requested_by: '11111111-1111-4111-8111-111111111111',
    terminator_username: 'sara',
    terminate_reason: 'suspicious',
    ended_at: new Date('2026-12-09T10:05:03Z'),
    end_reason: 'termination_acknowledged',
    ...over,
  });

describe('SessionAdminService', () => {
  let request: TerminationRequest;
  let polled: SessionRow[];
  let revoke: jest.Mock;
  let service: SessionAdminService;
  let repo: Record<string, jest.Mock>;

  beforeEach(() => {
    request = { kind: 'requested', session: row() };
    polled = [];
    repo = {
      requestTermination: jest.fn(() => Promise.resolve(request)),
      findSession: jest.fn(() => Promise.resolve(polled.shift() ?? row())),
      listSessions: jest.fn(() => Promise.resolve([row(), row({ id: 'x' })])),
      listAudit: jest.fn(() => Promise.resolve([])),
      auditAccess: jest.fn(() => Promise.resolve()),
    };
    revoke = jest.fn(() => Promise.resolve({}));
    service = new SessionAdminService(
      repo as unknown as SessionAdminRepository,
      { revoke } as unknown as CertificatesService,
      {
        tokenDigest: Buffer.alloc(32),
        sourceAddress: '10.10.10.20',
        recordingDir: '/var/lib/gw/recordings',
      },
    );
    service.waitMs = 600;
  });

  it('only senior and auditor may view; others get 403 with no data', async () => {
    await expect(
      service.listSessions(user(['junior']), {
        status: null,
        limit: 1,
        after: null,
      }),
    ).rejects.toBeInstanceOf(ForbiddenException);
    await expect(
      service.listAudit(user(['dba', 'operator']), {
        limit: 5,
        beforeId: null,
      }),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(repo['listSessions']).not.toHaveBeenCalled();
    const view = await service.listSessions(user(['auditor']), {
      status: 'LIVE',
      limit: 1,
      after: null,
    });
    expect(view.sessions).toHaveLength(1);
    expect(view.sessions[0]?.canTerminate).toBe(false);
    expect(view.nextCursor).not.toBeNull();
    expect(
      Buffer.from(view.nextCursor ?? '', 'base64url').toString('utf8'),
    ).toBe(JSON.stringify(['2026-12-09T10:00:00.123456Z', ID]));
  });

  it('only senior may terminate (auditor: 403, nothing recorded)', async () => {
    await expect(
      service.terminate(user(['auditor']), ID, 'x'),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(repo['requestTermination']).not.toHaveBeenCalled();
    request = { kind: 'forbidden' }; // role withdrawn: DB re-check wins
    await expect(
      service.terminate(user(['senior']), ID, 'x'),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(revoke).not.toHaveBeenCalled();
  });

  it('returns a KILLED receipt only after the shell confirmed the end, with the certificate revoked', async () => {
    polled = [row({ terminate_requested_at: new Date() }), killed()];
    const receipt = await service.terminate(user(['senior']), ID, 'suspicious');
    expect(revoke).toHaveBeenCalledWith(
      expect.objectContaining({ id: '11111111-1111-4111-8111-111111111111' }),
      '55555555-5555-4555-8555-555555555555',
      'access_withdrawn',
    );
    expect(receipt).toEqual({
      sessionId: ID,
      status: 'KILLED',
      requestedAt: '2026-12-09T10:05:00.000Z',
      requestedBy: 'sara',
      reason: 'suspicious',
      endedAt: '2026-12-09T10:05:03.000Z',
      endReason: 'termination_acknowledged',
      certificateRevoked: true,
      confirmation: 'gateway_shell_reported_end',
    });
  });

  it('a repeated call returns the same receipt and treats "already revoked" as revoked', async () => {
    request = { kind: 'killed', session: killed() };
    revoke.mockRejectedValueOnce(
      new ConflictException('Certificate already revoked'),
    );
    const receipt = await service.terminate(user(['senior']), ID, 'other text');
    expect(receipt.reason).toBe('suspicious');
    expect(receipt.status).toBe('KILLED');
  });

  it('503 when the shell does not confirm in time (request stays recorded)', async () => {
    await expect(
      service.terminate(user(['senior']), ID, 'x'),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
  });

  it('503 when the session is killed but the revocation/KRL failed', async () => {
    revoke.mockRejectedValueOnce(new Error('krl'));
    polled = [killed()];
    await expect(
      service.terminate(user(['senior']), ID, 'x'),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
  });

  it('409 for a natural end (before the request, or racing it); 404 unknown', async () => {
    request = { kind: 'ended', session: row({ status: 'ENDED' }) };
    await expect(
      service.terminate(user(['senior']), ID, 'x'),
    ).rejects.toBeInstanceOf(ConflictException);
    request = { kind: 'requested', session: row() };
    polled = [row({ status: 'ENDED', end_reason: 'target_exit' })];
    await expect(
      service.terminate(user(['senior']), ID, 'x'),
    ).rejects.toBeInstanceOf(ConflictException);
    request = { kind: 'killed', session: row({ status: 'KILLED' }) };
    await expect(
      service.terminate(user(['senior']), ID, 'x'),
    ).rejects.toBeInstanceOf(ConflictException);
    request = { kind: 'not_found' };
    await expect(
      service.terminate(user(['senior']), ID, 'x'),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it.each([
    row({ status: 'ENDED', end_reason: 'reconciled_after_deadline' }),
    killed({ end_reason: 'terminated' }),
    killed({ end_reason: 'reconciled_after_deadline' }),
  ])(
    'never returns a receipt without an administrative shell acknowledgement',
    async (ended) => {
      polled = [ended];
      await expect(
        service.terminate(user(['senior']), ID, 'x'),
      ).rejects.toBeInstanceOf(ConflictException);
    },
  );

  it('reports auditing unavailable and hides legacy recordings without a verified size', async () => {
    const legacy = row({
      status: 'ENDED',
      recording_path: '/legacy/sample.cast',
      recording_sha256: 'a'.repeat(64),
    });
    polled = [legacy, legacy, legacy];
    await expect(
      service.getSession(user(['auditor']), ID),
    ).resolves.toMatchObject({
      commandAuditing: 'unavailable',
      commandCount: 0,
      recording: { available: false },
    });
    await expect(service.listCommands(user(['auditor']), ID)).resolves.toEqual({
      sessionId: ID,
      evidence: 'unavailable',
      commands: [],
      commandsDropped: 0,
      nextCursor: null,
    });
    await expect(
      service.getRecording(user(['auditor']), ID),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(repo['auditAccess']).not.toHaveBeenCalled();
  });
});
