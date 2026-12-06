/**
 * POST /certificates/:id/revoke accepts a JSON object with exactly one key:
 *   reason   one of the fixed codes in REVOCATION_REASONS
 * Free text is not accepted: the reason is stored and audited as a code.
 * The id is a canonical lowercase UUID. Errors never echo the input.
 */
import { BadRequestException } from '@nestjs/common';
import {
  INVALID_REQUEST_MESSAGE,
  UUID_PATTERN,
} from '../../access/dto/access-requests';
import {
  REVOCATION_REASONS,
  type RevocationReason,
} from '../certificates.repository';

function invalid(): BadRequestException {
  return new BadRequestException(INVALID_REQUEST_MESSAGE);
}

export function parseRevokeCertificate(body: unknown): {
  readonly reason: RevocationReason;
} {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.getPrototypeOf(body) !== Object.prototype
  ) {
    throw invalid();
  }
  const keys = Object.keys(body);
  if (keys.length !== 1 || !Object.hasOwn(body, 'reason')) {
    throw invalid();
  }
  const { reason } = body as Record<string, unknown>;
  if (
    typeof reason !== 'string' ||
    !(REVOCATION_REASONS as readonly string[]).includes(reason)
  ) {
    throw invalid();
  }
  return { reason: reason as RevocationReason };
}

export function parseCertificateId(value: unknown): string {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw invalid();
  }
  return value;
}
