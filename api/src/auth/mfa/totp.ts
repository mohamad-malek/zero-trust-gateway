/**
 * TOTP (RFC 6238) with otplib: 6 digits, 30-second steps, HMAC-SHA1 (the
 * algorithm authenticator apps support), and at most one adjacent step of
 * clock tolerance. verifyTotp returns the exact matched time step so the
 * caller can store it and refuse that step (and older ones) afterwards.
 */
import { randomBytes } from 'node:crypto';
import { generateSync, generateURI, verifySync } from 'otplib';

export const TOTP_PERIOD_SECONDS = 30;
export const TOTP_DIGITS = 6;
/** Seconds of tolerance; with a 30 s period this is exactly ±1 step. */
const TOTP_TOLERANCE_SECONDS = 30;
const SECRET_BYTES = 20;
const ISSUER = 'Zero-Trust Gateway';
const CODE_PATTERN = /^[0-9]{6}$/;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32 without padding. */
export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

/** A new 160-bit secret from the operating system CSPRNG, base32 encoded. */
export function generateTotpSecret(): string {
  return base32Encode(randomBytes(SECRET_BYTES));
}

export function timeStepAt(epochMs: number): number {
  return Math.floor(epochMs / 1000 / TOTP_PERIOD_SECONDS);
}

/** Code for a given time (used by tests and tools; never logged). */
export function totpAt(secret: string, epochMs: number): string {
  return generateSync({
    secret,
    epoch: Math.floor(epochMs / 1000),
    period: TOTP_PERIOD_SECONDS,
    digits: TOTP_DIGITS,
    algorithm: 'sha1',
  });
}

/**
 * Returns the matched time step, or null when the code does not match the
 * previous, current or next step (or the step is not after `afterStep`).
 */
export function verifyTotp(
  secret: string,
  code: string,
  epochMs: number,
  afterStep?: number,
): number | null {
  if (!CODE_PATTERN.test(code)) {
    return null;
  }
  try {
    const result = verifySync({
      secret,
      token: code,
      epoch: Math.floor(epochMs / 1000),
      period: TOTP_PERIOD_SECONDS,
      digits: TOTP_DIGITS,
      algorithm: 'sha1',
      epochTolerance: TOTP_TOLERANCE_SECONDS,
      ...(afterStep === undefined ? {} : { afterTimeStep: afterStep }),
    });
    if (!result.valid || !('timeStep' in result)) {
      return null;
    }
    const step = result.timeStep;
    // Defence in depth: never accept more than one step of drift.
    const current = timeStepAt(epochMs);
    return Number.isSafeInteger(step) && Math.abs(step - current) <= 1
      ? step
      : null;
  } catch {
    return null;
  }
}

export function otpauthUri(username: string, secret: string): string {
  return generateURI({
    issuer: ISSUER,
    label: username,
    secret,
    algorithm: 'sha1',
    digits: TOTP_DIGITS,
    period: TOTP_PERIOD_SECONDS,
  });
}
