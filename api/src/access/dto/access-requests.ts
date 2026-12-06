/**
 * Strict request validation for the access endpoints.
 *
 * POST /access/requests accepts a JSON object with two required string keys
 * and one optional key:
 *   serverId   canonical lowercase UUID of a target in the inventory
 *   reason     why access is needed: 1-500 characters after trimming, one
 *              line of printable text
 *   publicKey  optional: the client's OpenSSH Ed25519 public key line
 *              (ssh-public-key.ts). With it, an approved request is issued
 *              a certificate for exactly this key; without it, no
 *              certificate is issued. Private keys, certificates, other key
 *              types, unsafe characters and oversized input are refused.
 * Any other key is refused, including attempts to choose the user, roles,
 * permissions, decision, duration, source address or risk values: those are
 * always decided by the server. Errors use one fixed 400 message and never
 * echo the submitted values.
 *
 * The reason is untrusted free text. It is stored and returned to its
 * owner only; it is never logged and never written into audit details.
 * Control characters, line and paragraph separators, bidirectional
 * formatting characters and unpaired surrogates are refused, so a later
 * log or dashboard view cannot be split or visually reordered by it.
 */
import { BadRequestException } from '@nestjs/common';
import {
  parseEd25519PublicKey,
  type SshPublicKey,
} from '../../certificates/ssh-public-key';

export const INVALID_REQUEST_MESSAGE = 'Invalid request';

/** Canonical lowercase UUID (as PostgreSQL prints it). */
export const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Longest accepted reason, in UTF-16 code units, before trimming. */
export const REASON_MAX_LENGTH = 500;

export interface CreateAccessRequest {
  readonly serverId: string;
  /** Trimmed, non-blank, single-line printable text. */
  readonly reason: string;
  /** Validated client key; absent when no certificate is requested. */
  readonly publicKey?: SshPublicKey;
}

function invalid(): BadRequestException {
  return new BadRequestException(INVALID_REQUEST_MESSAGE);
}

/** C0/C1 controls, DEL, line/paragraph separators, bidi formatting. */
function isForbiddenCodeUnit(unit: number): boolean {
  return (
    unit <= 0x1f ||
    (unit >= 0x7f && unit <= 0x9f) ||
    unit === 0x2028 ||
    unit === 0x2029 ||
    (unit >= 0x202a && unit <= 0x202e) ||
    (unit >= 0x2066 && unit <= 0x2069) ||
    unit === 0x200e ||
    unit === 0x200f ||
    unit === 0x061c
  );
}

/** True if the string has a forbidden character or an unpaired surrogate. */
export function hasUnsafeText(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (isForbiddenCodeUnit(unit)) {
      return true;
    }
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return true;
      }
      i += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function parseCreateAccessRequest(body: unknown): CreateAccessRequest {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.getPrototypeOf(body) !== Object.prototype
  ) {
    throw invalid();
  }
  const keys = Object.keys(body);
  const withKey = Object.hasOwn(body, 'publicKey');
  if (
    keys.length !== (withKey ? 3 : 2) ||
    !Object.hasOwn(body, 'serverId') ||
    !Object.hasOwn(body, 'reason')
  ) {
    throw invalid();
  }
  const { serverId, reason, publicKey } = body as Record<string, unknown>;
  if (typeof serverId !== 'string' || !UUID_PATTERN.test(serverId)) {
    throw invalid();
  }
  if (
    typeof reason !== 'string' ||
    reason.length > REASON_MAX_LENGTH ||
    hasUnsafeText(reason)
  ) {
    throw invalid();
  }
  const trimmed = reason.trim();
  if (trimmed.length === 0) {
    throw invalid();
  }
  if (!withKey) {
    return { serverId, reason: trimmed };
  }
  let key: SshPublicKey;
  try {
    key = parseEd25519PublicKey(publicKey);
  } catch {
    throw invalid();
  }
  return { serverId, reason: trimmed, publicKey: key };
}

/** Path parameter of GET /access/requests/:id. */
export function parseAccessRequestId(value: unknown): string {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw invalid();
  }
  return value;
}
