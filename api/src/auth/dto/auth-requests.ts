/**
 * Strict request body validation for the authentication endpoints.
 *
 * A body must be a JSON object with exactly the expected keys, each a
 * string in the expected format. Anything else is answered with one fixed
 * 400 message; the submitted values are never echoed or logged. Format
 * checks do not depend on any account, so they reveal nothing about users.
 */
import { BadRequestException } from '@nestjs/common';

/** FreeIPA-style login names (lowercase); no LDAP or DN special characters. */
export const USERNAME_PATTERN = /^[a-z0-9_][a-z0-9_.-]{0,31}$/;
const TOTP_PATTERN = /^[0-9]{6}$/;
/** 32 random bytes, base64url without padding. */
export const ACTIVATION_CODE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_PASSWORD_LENGTH = 1024;

export const INVALID_REQUEST_MESSAGE = 'Invalid request';

export interface LoginRequest {
  readonly username: string;
  readonly password: string;
  readonly totp: string;
}

export interface EnrollRequest {
  readonly username: string;
  readonly password: string;
  readonly activationCode: string;
}

export interface VerifyRequest {
  readonly totp: string;
}

export interface ActivationRequest {
  readonly userId: string;
}

function invalid(): BadRequestException {
  return new BadRequestException(INVALID_REQUEST_MESSAGE);
}

function fields(
  body: unknown,
  expected: readonly string[],
): Map<string, string> {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.getPrototypeOf(body) !== Object.prototype
  ) {
    throw invalid();
  }
  const keys = Object.keys(body);
  if (
    keys.length !== expected.length ||
    !expected.every((key) => Object.hasOwn(body, key))
  ) {
    throw invalid();
  }
  const values = new Map<string, string>();
  for (const key of expected) {
    const value: unknown = (body as Record<string, unknown>)[key];
    if (typeof value !== 'string') {
      throw invalid();
    }
    values.set(key, value);
  }
  return values;
}

function check(value: string | undefined, pattern: RegExp): string {
  if (value === undefined || !pattern.test(value)) {
    throw invalid();
  }
  return value;
}

function password(value: string | undefined): string {
  // An empty password must never reach LDAP (anonymous-bind bypass).
  if (
    value === undefined ||
    value.length === 0 ||
    value.length > MAX_PASSWORD_LENGTH
  ) {
    throw invalid();
  }
  return value;
}

export function parseLoginRequest(body: unknown): LoginRequest {
  const values = fields(body, ['username', 'password', 'totp']);
  return {
    username: check(values.get('username'), USERNAME_PATTERN),
    password: password(values.get('password')),
    totp: check(values.get('totp'), TOTP_PATTERN),
  };
}

export function parseEnrollRequest(body: unknown): EnrollRequest {
  const values = fields(body, ['username', 'password', 'activationCode']);
  return {
    username: check(values.get('username'), USERNAME_PATTERN),
    password: password(values.get('password')),
    activationCode: check(
      values.get('activationCode'),
      ACTIVATION_CODE_PATTERN,
    ),
  };
}

export function parseVerifyRequest(body: unknown): VerifyRequest {
  const values = fields(body, ['totp']);
  return { totp: check(values.get('totp'), TOTP_PATTERN) };
}

export function parseActivationRequest(body: unknown): ActivationRequest {
  const values = fields(body, ['userId']);
  return { userId: check(values.get('userId'), UUID_PATTERN) };
}
