/**
 * Strict parsing of the internal gateway-shell requests. Each body is a JSON
 * object with exactly the listed keys; every value is checked against a
 * pattern before it reaches a query or a certificate. Errors never echo the
 * input.
 *
 *   POST /internal/grants/check
 *     certificate  the first-hop certificate line that sshd authenticated
 *     username     the Unix account of the SSH session (set by sudo)
 *     target       the requested server name (from SSH_ORIGINAL_COMMAND)
 *     publicKey    the throw-away Ed25519 key for the second hop
 *
 *   POST /internal/sessions/:id/end
 *     reason       one of SESSION_END_REASONS
 *     bytesIn      bytes relayed from the user to the target
 *     bytesOut     bytes relayed from the target to the user
 *     recording    optional { sha256, bytes, events, truncated } (Phase 3)
 *     commandsDropped  accepted for old shells and ignored
 *   (The three-key Phase 2 body stays valid.)
 *
 *   POST /internal/sessions/:id/heartbeat    {}
 *
 */
import { BadRequestException } from '@nestjs/common';
import {
  INVALID_REQUEST_MESSAGE,
  UUID_PATTERN,
} from '../../access/dto/access-requests';
import { isAllowedPrincipal } from '../../certificates/certificate-profile';
import { MAX_CERTIFICATE_LINE_LENGTH } from '../../certificates/ssh-certificate';
import { isValidTarget } from '../target-name';
import {
  parseEd25519PublicKey,
  PublicKeyFormatError,
  type SshPublicKey,
} from '../../certificates/ssh-public-key';

/** Why a session ended. "terminated" (an operator signal) means KILLED. */
export const SESSION_END_REASONS = [
  'target_exit',
  'client_disconnect',
  'deadline',
  'terminated',
  'termination_acknowledged',
  'target_connect_failed',
  'internal_error',
] as const;
export type SessionEndReason = (typeof SESSION_END_REASONS)[number];

export interface GrantCheckInput {
  readonly certificate: string;
  readonly username: string;
  readonly target: string;
  readonly publicKey: SshPublicKey;
}

export interface RecordingReport {
  readonly sha256: string;
  readonly bytes: number;
  readonly events: number;
  readonly truncated: boolean;
}

export interface SessionEndInput {
  readonly reason: SessionEndReason;
  readonly bytesIn: number;
  readonly bytesOut: number;
  readonly recording: RecordingReport | null;
}

function invalid(): BadRequestException {
  return new BadRequestException(INVALID_REQUEST_MESSAGE);
}

/** A plain JSON object with exactly these keys. */
function exactObject(
  body: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.getPrototypeOf(body) !== Object.prototype
  ) {
    throw invalid();
  }
  const present = Object.keys(body);
  if (
    present.length !== keys.length ||
    !keys.every((key) => Object.hasOwn(body, key))
  ) {
    throw invalid();
  }
  return body as Record<string, unknown>;
}

export function parseGrantCheck(body: unknown): GrantCheckInput {
  const o = exactObject(body, [
    'certificate',
    'username',
    'target',
    'publicKey',
  ]);
  const { certificate, username, target, publicKey } = o;
  if (
    typeof certificate !== 'string' ||
    certificate.length > MAX_CERTIFICATE_LINE_LENGTH ||
    !isAllowedPrincipal(username) ||
    !isValidTarget(target)
  ) {
    throw invalid();
  }
  try {
    return {
      certificate,
      username,
      target,
      publicKey: parseEd25519PublicKey(publicKey),
    };
  } catch (error: unknown) {
    if (error instanceof PublicKeyFormatError) {
      throw invalid();
    }
    throw error;
  }
}

const END_KEYS = ['reason', 'bytesIn', 'bytesOut'];
const END_OPTIONAL = ['recording', 'commandsDropped'];

export function parseSessionEnd(body: unknown): SessionEndInput {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.getPrototypeOf(body) !== Object.prototype
  ) {
    throw invalid();
  }
  const present = Object.keys(body).filter((key) => END_OPTIONAL.includes(key));
  const o = exactObject(body, [...END_KEYS, ...present]);
  const { reason, bytesIn, bytesOut } = o;
  if (
    typeof reason !== 'string' ||
    !(SESSION_END_REASONS as readonly string[]).includes(reason) ||
    !isByteCount(bytesIn) ||
    !isByteCount(bytesOut)
  ) {
    throw invalid();
  }
  const dropped = o['commandsDropped'] ?? 0;
  if (!isByteCount(dropped) || dropped > 1_000_000) {
    throw invalid();
  }
  return {
    reason: reason as SessionEndReason,
    bytesIn,
    bytesOut,
    recording:
      o['recording'] === undefined ? null : parseRecording(o['recording']),
  };
}

function parseRecording(value: unknown): RecordingReport {
  const o = exactObject(value, ['sha256', 'bytes', 'events', 'truncated']);
  const { sha256, bytes, events, truncated } = o;
  if (
    typeof sha256 !== 'string' ||
    !/^[0-9a-f]{64}$/.test(sha256) ||
    !isByteCount(bytes) ||
    !isByteCount(events) ||
    typeof truncated !== 'boolean'
  ) {
    throw invalid();
  }
  return { sha256, bytes, events, truncated };
}

export function parseHeartbeat(body: unknown): void {
  exactObject(body, []);
}

function isByteCount(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= Number.MAX_SAFE_INTEGER
  );
}

export function parseSessionId(value: unknown): string {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw invalid();
  }
  return value;
}
