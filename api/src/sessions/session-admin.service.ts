/**
 * Administrative session operations behind the dashboard API.
 *
 * Roles (current roles, re-read from the database on every request):
 *   view sessions, commands, recordings, audit log   senior, auditor
 *   terminate a session                              senior
 * Anyone else gets 403 (no data). Deny by default: an unknown role grants
 * nothing.
 *
 * TERMINATION (POST /sessions/:id/terminate), in order:
 *   1. Record the request once (who/when/why) and audit
 *      session.terminate_requested, after re-checking the senior role in
 *      the database inside the same transaction.
 *   2. Revoke the session's first-hop certificate (existing revocation:
 *      database + KRL publication + certificate.revoked audit). An already
 *      revoked certificate counts as revoked.
 *   3. Wait (bounded) for CONFIRMATION: the gateway shell sees the request
 *      on its next heartbeat, stops ssh, and only after ssh has exited
 *      reports "termination_acknowledged", which sets KILLED. No
 *      process is signalled by the API and no PID is ever used.
 *   4. Answer:
 *        200  receipt, only if the shell confirmed the request and the
 *             certificate is revoked
 *        409  the session had already ended on its own (natural end)
 *        503  not confirmed yet (shell not answering, or revocation/KRL
 *             failed). The request stays recorded; repeating the call is
 *             safe and returns the same receipt once confirmed.
 *   A repeated call never creates a second request or a second audit event.
 */
import {
  ConflictException,
  ForbiddenException,
  Inject,
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { CurrentUser } from '../auth/account-state.repository';
import { notFound } from '../access/access-errors';
import { CertificatesService } from '../certificates/certificates.service';
import { safeCause } from '../common/safe-log-events';
import {
  RecordingReadError,
  readRecording,
  type RecordingFrame,
} from './recording-reader';
import { SESSION_CONFIG, type SessionConfig } from './session-config';
import {
  RECORDING_INTEGRITY_FAILED_ACTION,
  RECORDING_VIEWED_ACTION,
  SESSION_TERMINATOR_ROLE,
  SESSION_VIEWER_ROLES,
  SessionAdminRepository,
  type AuditRow,
  type SessionRow,
} from './session-admin.repository';
import { encodeCursor, type SessionListQuery } from './dto/admin-requests';

export const FORBIDDEN_MESSAGE = 'Forbidden';
export const NATURAL_END_MESSAGE = 'Session already ended';
export const NOT_CONFIRMED_MESSAGE = 'Termination not confirmed yet';
const COMMAND_AUDITING_UNAVAILABLE = 'unavailable';
export const RECORDING_UNAVAILABLE_MESSAGE = 'Recording not available';
export const RECORDING_INTEGRITY_MESSAGE = 'Recording integrity check failed';

/** How long POST /terminate waits for the shell's confirmation. */
export const TERMINATION_WAIT_MS = 15_000;
const POLL_MS = 250;

export interface SessionView {
  readonly id: string;
  readonly status: 'LIVE' | 'ENDED' | 'KILLED';
  readonly user: { readonly id: string; readonly username: string };
  readonly server: { readonly id: string; readonly hostname: string };
  readonly startedAt: string;
  readonly expiresAt: string;
  readonly endedAt: string | null;
  readonly endReason: string | null;
  readonly lastHeartbeatAt: string | null;
  /** LIVE but no heartbeat for 30 s: the shell process may be gone. */
  readonly heartbeatStale: boolean;
  readonly terminateRequested: boolean;
  readonly recording: {
    readonly available: boolean;
    readonly sha256: string | null;
    readonly bytes: number | null;
    readonly truncated: boolean;
  };
  readonly commandAuditing: typeof COMMAND_AUDITING_UNAVAILABLE;
  readonly commandCount: number;
  readonly commandsDropped: number;
  readonly bytesIn: number;
  readonly bytesOut: number;
  /** The caller may terminate it (senior and LIVE). Display hint only. */
  readonly canTerminate: boolean;
}

export interface SessionListView {
  readonly sessions: readonly SessionView[];
  readonly nextCursor: string | null;
}

export interface TerminationReceipt {
  readonly sessionId: string;
  readonly status: 'KILLED';
  readonly requestedAt: string;
  readonly requestedBy: string;
  readonly reason: string;
  readonly endedAt: string;
  readonly endReason: string;
  readonly certificateRevoked: true;
  /** How the end was confirmed. */
  readonly confirmation: 'gateway_shell_reported_end';
}

export interface CommandListView {
  readonly sessionId: string;
  readonly evidence: typeof COMMAND_AUDITING_UNAVAILABLE;
  readonly commands: readonly [];
  readonly commandsDropped: number;
  readonly nextCursor: string | null;
}

export interface RecordingView {
  readonly sessionId: string;
  readonly format: 'asciicast-v2-output';
  readonly integrity: 'verified';
  readonly sha256: string;
  readonly width: number;
  readonly height: number;
  readonly durationMs: number;
  readonly frames: readonly RecordingFrame[];
  readonly truncatedForPlayback: boolean;
  /** The shell stopped recording early (size limit or write error). */
  readonly truncatedAtSource: boolean;
}

export interface AuditEventView {
  readonly id: string;
  readonly timestamp: string;
  readonly actor: {
    readonly id: string;
    readonly username: string | null;
  } | null;
  readonly action: string;
  readonly target: string | null;
  readonly sessionId: string | null;
}

export interface AuditListView {
  readonly events: readonly AuditEventView[];
  readonly nextCursor: string | null;
}

function iso(value: Date | null): string | null {
  return value === null ? null : value.toISOString();
}

function hasAnyRole(user: CurrentUser, roles: readonly string[]): boolean {
  return user.roles.some((role) => roles.includes(role));
}

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

@Injectable()
export class SessionAdminService {
  private readonly logger = new Logger('SessionAdminService');

  constructor(
    private readonly repository: SessionAdminRepository,
    private readonly certificates: CertificatesService,
    @Inject(SESSION_CONFIG) private readonly config: SessionConfig | null,
  ) {}

  /** Test hook: how long terminate() waits for confirmation. */
  waitMs = TERMINATION_WAIT_MS;

  private requireViewer(user: CurrentUser): void {
    if (!hasAnyRole(user, SESSION_VIEWER_ROLES)) {
      throw new ForbiddenException(FORBIDDEN_MESSAGE);
    }
  }

  toView(row: SessionRow, user: CurrentUser): SessionView {
    const recordingAvailable =
      row.recording_path !== null &&
      row.recording_sha256 !== null &&
      row.recording_bytes !== null;
    return {
      id: row.id,
      status: row.status,
      user: { id: row.user_id, username: row.username },
      server: { id: row.server_id, hostname: row.hostname },
      startedAt: row.started_at.toISOString(),
      expiresAt: row.expires_at.toISOString(),
      endedAt: iso(row.ended_at),
      endReason: row.end_reason,
      lastHeartbeatAt: iso(row.last_heartbeat_at),
      heartbeatStale: row.heartbeat_stale,
      terminateRequested: row.terminate_requested_at !== null,
      recording: {
        available: recordingAvailable,
        sha256: recordingAvailable ? row.recording_sha256 : null,
        bytes:
          row.recording_bytes === null ? null : Number(row.recording_bytes),
        truncated: row.recording_truncated,
      },
      commandAuditing: COMMAND_AUDITING_UNAVAILABLE,
      commandCount: 0,
      commandsDropped: 0,
      bytesIn: Number(row.bytes_in),
      bytesOut: Number(row.bytes_out),
      canTerminate:
        row.status === 'LIVE' && user.roles.includes(SESSION_TERMINATOR_ROLE),
    };
  }

  async listSessions(
    user: CurrentUser,
    query: SessionListQuery,
  ): Promise<SessionListView> {
    this.requireViewer(user);
    const rows = await this.repository.listSessions(
      query.status,
      query.limit + 1,
      query.after,
    );
    const page = rows.slice(0, query.limit);
    const last = page[page.length - 1];
    return {
      sessions: page.map((row) => this.toView(row, user)),
      nextCursor:
        rows.length > query.limit && last !== undefined
          ? encodeCursor([last.started_at_cursor, last.id])
          : null,
    };
  }

  async getSession(user: CurrentUser, id: string): Promise<SessionView> {
    this.requireViewer(user);
    const row = await this.repository.findSession(id);
    if (row === null) throw notFound();
    return this.toView(row, user);
  }

  async listCommands(user: CurrentUser, id: string): Promise<CommandListView> {
    this.requireViewer(user);
    const session = await this.repository.findSession(id);
    if (session === null) throw notFound();
    return {
      sessionId: id,
      evidence: COMMAND_AUDITING_UNAVAILABLE,
      commands: [],
      commandsDropped: 0,
      nextCursor: null,
    };
  }

  async getRecording(user: CurrentUser, id: string): Promise<RecordingView> {
    this.requireViewer(user);
    if (this.config === null) {
      throw new ServiceUnavailableException('Service unavailable');
    }
    const session = await this.repository.findSession(id);
    if (session === null) throw notFound();
    try {
      const recording = await readRecording({
        directory: this.config.recordingDir,
        sessionId: id,
        storedPath: session.recording_path,
        storedSha256: session.recording_sha256,
        storedBytes:
          session.recording_bytes === null
            ? null
            : Number(session.recording_bytes),
      });
      // Who watched which recording is itself audit evidence.
      await this.repository.auditAccess(user.id, RECORDING_VIEWED_ACTION, id, {
        sha256: session.recording_sha256,
      });
      return {
        sessionId: id,
        format: 'asciicast-v2-output',
        integrity: 'verified',
        sha256: session.recording_sha256 ?? '',
        width: recording.width,
        height: recording.height,
        durationMs: recording.durationMs,
        frames: recording.frames,
        truncatedForPlayback: recording.truncatedForPlayback,
        truncatedAtSource: session.recording_truncated,
      };
    } catch (error: unknown) {
      if (!(error instanceof RecordingReadError)) throw error;
      if (error.failure === 'integrity_mismatch') {
        await this.repository
          .auditAccess(user.id, RECORDING_INTEGRITY_FAILED_ACTION, id, {
            storedSha256: session.recording_sha256,
          })
          .catch(() => undefined);
        this.logger.warn(`RECORDING INTEGRITY FAILED: session=${id}`);
        throw new ConflictException(RECORDING_INTEGRITY_MESSAGE);
      }
      // not recorded, missing, unreadable: no content, same answer.
      throw new ConflictException(RECORDING_UNAVAILABLE_MESSAGE);
    }
  }

  async listAudit(
    user: CurrentUser,
    query: { limit: number; beforeId: bigint | null },
  ): Promise<AuditListView> {
    this.requireViewer(user);
    const rows = await this.repository.listAudit(
      query.limit + 1,
      query.beforeId,
    );
    const page = rows.slice(0, query.limit);
    const last = page[page.length - 1];
    return {
      events: page.map((row: AuditRow) => ({
        id: row.id,
        timestamp: row.ts.toISOString(),
        actor:
          row.actor_id === null
            ? null
            : { id: row.actor_id, username: row.actor_username },
        action: row.action,
        target: row.target,
        sessionId: row.session_id,
      })),
      nextCursor:
        rows.length > query.limit && last !== undefined
          ? encodeCursor([last.id])
          : null,
    };
  }

  async verifyAudit(user: CurrentUser): Promise<{
    valid: boolean;
    checkedEntries: number;
    firstInvalidId: string | null;
  }> {
    this.requireViewer(user);
    return this.repository.verifyAudit();
  }

  async terminate(
    user: CurrentUser,
    id: string,
    reason: string,
  ): Promise<TerminationReceipt> {
    if (!user.roles.includes(SESSION_TERMINATOR_ROLE)) {
      throw new ForbiddenException(FORBIDDEN_MESSAGE);
    }
    const request = await this.repository.requestTermination({
      actorId: user.id,
      sessionId: id,
      reason,
    });
    switch (request.kind) {
      case 'forbidden':
        throw new ForbiddenException(FORBIDDEN_MESSAGE);
      case 'not_found':
        throw notFound();
      case 'ended':
        throw new ConflictException(NATURAL_END_MESSAGE);
      case 'killed':
        if (request.session.end_reason !== 'termination_acknowledged') {
          throw new ConflictException(NATURAL_END_MESSAGE);
        }
        break;
      case 'requested':
        break;
    }
    const revoked = await this.revokeCertificate(
      user,
      request.session.certificate_id,
    );
    const deadline = Date.now() + this.waitMs;
    let session = request.session;
    while (session.status === 'LIVE' && Date.now() < deadline) {
      await sleep(POLL_MS);
      session = (await this.repository.findSession(id)) ?? session;
    }
    if (
      session.status === 'ENDED' ||
      (session.status === 'KILLED' &&
        session.end_reason !== 'termination_acknowledged')
    ) {
      throw new ConflictException(NATURAL_END_MESSAGE);
    }
    if (session.status !== 'KILLED' || !revoked) {
      throw new ServiceUnavailableException(NOT_CONFIRMED_MESSAGE);
    }
    return this.receipt(session);
  }

  private receipt(session: SessionRow): TerminationReceipt {
    if (
      session.terminate_requested_at === null ||
      session.terminator_username === null ||
      session.terminate_reason === null ||
      session.ended_at === null ||
      session.end_reason === null
    ) {
      throw new ServiceUnavailableException(NOT_CONFIRMED_MESSAGE);
    }
    return {
      sessionId: session.id,
      status: 'KILLED',
      requestedAt: session.terminate_requested_at.toISOString(),
      requestedBy: session.terminator_username,
      reason: session.terminate_reason,
      endedAt: session.ended_at.toISOString(),
      endReason: session.end_reason,
      certificateRevoked: true,
      confirmation: 'gateway_shell_reported_end',
    };
  }

  /** True if the certificate is revoked (now or before) and published. */
  private async revokeCertificate(
    user: CurrentUser,
    certificateId: string,
  ): Promise<boolean> {
    try {
      await this.certificates.revoke(user, certificateId, 'access_withdrawn');
      return true;
    } catch (error: unknown) {
      // "Already revoked" verified and repaired the KRL before answering.
      if (error instanceof ConflictException) return true;
      this.logger.error(
        `TERMINATION REVOCATION FAILED: certificate=${certificateId} (cause=${safeCause(error)})`,
      );
      return false;
    }
  }
}
