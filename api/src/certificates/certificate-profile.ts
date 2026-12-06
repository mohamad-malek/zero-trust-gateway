/**
 * The certificate profile: every value that goes into an SSH user
 * certificate is decided here by the server (pure functions, no I/O).
 * The client chooses none of them: not the CA, principal, serial, key id,
 * validity, options or extensions.
 *
 *   key id      the access request UUID (reference: -I <request-id>). The
 *               gateway shell later looks up the grant by this id.
 *   principal   the account's username. It must be a strict lowercase POSIX
 *               login name, unique among accounts, and not a reserved
 *               infrastructure principal (root; sna12-test, the Ansible
 *               maintenance principal mapped on the targets).
 *   serial      random 63-bit, never 0, so it fits PostgreSQL BIGINT.
 *   options     -O clear (no port, agent or X11 forwarding, no user rc),
 *               then only permit-pty, plus the critical option
 *               force-command=/opt/gw/bin/gw-shell: whatever sshd accepts
 *               the certificate, it can only start the gateway shell.
 *   validity    backdated by 30 s for clock skew; the WHOLE window
 *               (valid_until - valid_from) is at most 15 minutes, and
 *               valid_until never passes the current session limit or the
 *               approved request's own limit (decided_at + minutes).
 */
import { randomBytes } from 'node:crypto';

/** Absolute upper bound of a certificate window. */
export const MAX_CERTIFICATE_MINUTES = 15;

/** Clock-skew allowance; included in (not added to) the 15 minutes. */
export const BACKDATE_SECONDS = 30;

/** The gateway shell (reference section 11.1). */
export const GATEWAY_SHELL_PATH = '/opt/gw/bin/gw-shell';

/** ssh-keygen -O arguments, in order. */
export const CERTIFICATE_OPTION_ARGS: readonly string[] = Object.freeze([
  'clear',
  `force-command=${GATEWAY_SHELL_PATH}`,
  'permit-pty',
]);

/** What the issued certificate must contain (wire order). */
export const EXPECTED_CRITICAL_OPTIONS: readonly (readonly [string, string])[] =
  Object.freeze([
    Object.freeze(['force-command', GATEWAY_SHELL_PATH] as const),
  ]);
export const EXPECTED_EXTENSIONS: readonly string[] = Object.freeze([
  'permit-pty',
]);

/**
 * What a certificate profile decides for ssh-keygen and for the verification
 * of its result. The first-hop profile (client to Gateway, above) is the
 * default; the second-hop profile (Gateway to target) lives in
 * sessions/second-hop-profile.ts. The two never share principals, key ids,
 * options or lifetimes.
 */
export interface SigningProfile {
  /** ssh-keygen -O arguments, in order. */
  readonly optionArgs: readonly string[];
  /** Critical options the issued certificate must contain (wire order). */
  readonly criticalOptions: readonly (readonly [string, string])[];
  /** Extension names the issued certificate must contain (wire order). */
  readonly extensions: readonly string[];
  /** Whether this principal may be signed under this profile. */
  readonly principalAllowed: (principal: string) => boolean;
}

/** Principals that application certificates must never carry. */
export const RESERVED_PRINCIPALS: ReadonlySet<string> = new Set([
  'root',
  'sna12-test',
]);

/** Lowercase POSIX-style login name, at most 32 characters. */
const PRINCIPAL_PATTERN = /^[a-z_][a-z0-9_.-]{0,31}$/;

/** True if the username may be used as a certificate principal. */
export function isAllowedPrincipal(username: unknown): username is string {
  return (
    typeof username === 'string' &&
    PRINCIPAL_PATTERN.test(username) &&
    !RESERVED_PRINCIPALS.has(username)
  );
}

const SERIAL_MASK = (1n << 63n) - 1n;

/** Random serial in 1 .. 2^63-1 (PostgreSQL BIGINT, non-negative). */
export function newSerial(
  random: (size: number) => Buffer = randomBytes,
): bigint {
  for (;;) {
    const serial = random(8).readBigUInt64BE(0) & SERIAL_MASK;
    if (serial !== 0n) {
      return serial;
    }
  }
}

export interface ValidityInput {
  /** Database time of the issuance decision. */
  readonly now: Date;
  /** When the access request was approved. */
  readonly decidedAt: Date;
  /** Session limit stored on the approved request. */
  readonly approvedMinutes: number;
  /** Session limit computed now from the current grants. */
  readonly currentMinutes: number;
}

export interface Validity {
  readonly validFrom: Date;
  readonly validUntil: Date;
}

const MINUTE_MS = 60_000;

/**
 * The certificate window, in whole seconds. Returns null if no usable
 * window is left (the approved session time is already over).
 */
export function certificateValidity(input: ValidityInput): Validity | null {
  const nowMs = Math.floor(input.now.getTime() / 1000) * 1000;
  const fromMs = nowMs - BACKDATE_SECONDS * 1000;
  const untilMs = Math.min(
    fromMs + MAX_CERTIFICATE_MINUTES * MINUTE_MS,
    nowMs + input.currentMinutes * MINUTE_MS,
    Math.floor(
      (input.decidedAt.getTime() + input.approvedMinutes * MINUTE_MS) / 1000,
    ) * 1000,
  );
  if (!Number.isFinite(untilMs) || untilMs <= nowMs) {
    return null;
  }
  return { validFrom: new Date(fromMs), validUntil: new Date(untilMs) };
}

/** Seconds since the epoch, as ssh-keygen's "0x<hex>" absolute time. */
export function epochSeconds(date: Date): bigint {
  return BigInt(Math.floor(date.getTime() / 1000));
}

/** The first-hop profile: client to Gateway, forced into the gateway shell. */
export const FIRST_HOP_PROFILE: SigningProfile = Object.freeze({
  optionArgs: CERTIFICATE_OPTION_ARGS,
  criticalOptions: EXPECTED_CRITICAL_OPTIONS,
  extensions: EXPECTED_EXTENSIONS,
  principalAllowed: (principal: string): boolean =>
    isAllowedPrincipal(principal),
});
