export interface LoginRequest {
  username: string;
  password: string;
  totp: string;
}

export interface LoginResponse {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  expiresAt: string;
}

export interface Account {
  id: string;
  username: string;
  fullName: string | null;
  email: string | null;
  status: 'ACTIVE';
  mfaEnabled: true;
  roles: string[];
}

export interface SessionView {
  id: string;
  user: { id: string; username: string };
  server: { id: string; hostname: string };
  status: 'LIVE' | 'ENDED' | 'KILLED';
  startedAt: string;
  expiresAt: string;
  endedAt: string | null;
  endReason: string | null;
  lastHeartbeatAt: string | null;
  heartbeatStale: boolean;
  terminateRequested: boolean;
  recording: {
    available: boolean;
    sha256: string | null;
    bytes: number | null;
    truncated: boolean;
  };
  commandAuditing: 'unavailable';
  commandCount: number;
  commandsDropped: number;
  bytesIn: number;
  bytesOut: number;
  canTerminate: boolean;
}

export interface SessionList {
  sessions: SessionView[];
  nextCursor: string | null;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  actor: { id: string; username: string | null } | null;
  action: string;
  target: string | null;
  sessionId: string | null;
}

export interface AuditList {
  events: AuditEvent[];
  nextCursor: string | null;
}

export interface AuditVerification {
  valid: boolean;
  checkedEntries: number;
  firstInvalidId: string | null;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export interface ReplayFrame {
  t: number;
  data: string;
}

export interface Recording {
  sessionId: string;
  format: 'asciicast-v2-output';
  integrity: 'verified';
  sha256: string;
  width: number;
  height: number;
  durationMs: number;
  frames: ReplayFrame[];
  truncatedForPlayback: boolean;
  truncatedAtSource: boolean;
}

export interface TerminateRequest {
  reason: string;
}

export interface TerminateResponse {
  sessionId: string;
  status: 'KILLED';
  requestedAt: string;
  requestedBy: string;
  reason: string;
  endedAt: string;
  endReason: 'termination_acknowledged';
  certificateRevoked: true;
  confirmation: 'gateway_shell_reported_end';
}

export const SESSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
