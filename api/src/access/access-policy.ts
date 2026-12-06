/**
 * RBAC access policy for SSH targets (pure functions, no I/O).
 *
 * PostgreSQL is the authorization source of truth. The repository reads the
 * facts below in ONE SQL statement (one snapshot, one database time); this
 * module only turns those facts into an outcome. No role name, server name
 * or duration is hard-coded here: the seed's permission matrix is data.
 *
 * Rules (additive RBAC):
 *   1. The account must exist, be ACTIVE, have MFA enabled and not be
 *      temporarily locked at the decision time. Otherwise the caller is no
 *      longer authenticated: nothing is recorded (401).
 *   2. The target must exist in the trusted inventory. An unknown id is not
 *      recorded (404).
 *   3. A disabled target is DENIED, whatever the roles (no role bypasses it).
 *   4. At least one CURRENTLY assigned role must have a role_permissions row
 *      for this target with can_ssh = true. A missing row or can_ssh = false
 *      is the absence of a grant, never an overriding deny. No grant: DENIED.
 *   5. APPROVED: the session limit is the MINIMUM max_session_minutes among
 *      the SSH-granting roles only. Rows with can_ssh = false do not count.
 *
 * Inconsistent facts (a negative count, a grant without a duration, a
 * duration outside 1-60 minutes, a duration without a grant) are never
 * guessed around: PolicyDataError, and the request fails closed (503).
 */

/** Session limits enforced by the database CHECK constraints. */
export const MIN_SESSION_MINUTES = 1;
export const MAX_SESSION_MINUTES = 60;

export interface PolicyServer {
  readonly id: string;
  readonly hostname: string;
  readonly enabled: boolean;
}

/** Everything the decision needs, read in one snapshot. */
export interface PolicyFacts {
  /** The account exists, is ACTIVE, has MFA enabled and is not temporarily locked. */
  readonly accountEligible: boolean;
  /** The target, or null if the id is not in the inventory. */
  readonly server: PolicyServer | null;
  /** Number of currently assigned roles with can_ssh = true on this target. */
  readonly sshGrantingRoles: number;
  /** Minimum max_session_minutes among those roles; null when there are none. */
  readonly minGrantMinutes: number | null;
}

/** Server-generated decision reasons (stored and returned; never free text). */
export type DecisionReason = 'ssh_grant' | 'server_disabled' | 'no_ssh_grant';

export type PolicyDecision =
  | {
      readonly decision: 'APPROVED';
      readonly reason: 'ssh_grant';
      readonly maxSessionMinutes: number;
    }
  | {
      readonly decision: 'DENIED';
      readonly reason: 'server_disabled' | 'no_ssh_grant';
      readonly maxSessionMinutes: null;
    };

export type PolicyOutcome =
  | { readonly kind: 'account_ineligible' }
  | { readonly kind: 'unknown_server' }
  | ({ readonly kind: 'decided' } & PolicyDecision);

/** Authorization data that is missing, malformed or contradictory. */
export class PolicyDataError extends Error {
  constructor(detail: string) {
    super(`authorization data is inconsistent: ${detail}`);
    this.name = 'PolicyDataError';
  }
}

/** A whole number of minutes within the allowed session range. */
export function isValidSessionMinutes(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= MIN_SESSION_MINUTES &&
    value <= MAX_SESSION_MINUTES
  );
}

/**
 * Effective SSH session limit from the grant aggregate, or null when no
 * assigned role grants SSH. @throws PolicyDataError on inconsistent data.
 */
export function effectiveSshMinutes(
  sshGrantingRoles: number,
  minGrantMinutes: number | null,
): number | null {
  if (!Number.isSafeInteger(sshGrantingRoles) || sshGrantingRoles < 0) {
    throw new PolicyDataError('granting role count');
  }
  if (sshGrantingRoles === 0) {
    if (minGrantMinutes !== null) {
      throw new PolicyDataError('duration without a grant');
    }
    return null;
  }
  if (!isValidSessionMinutes(minGrantMinutes)) {
    throw new PolicyDataError('grant duration');
  }
  return minGrantMinutes;
}

/** The RBAC decision for one request. Pure and deterministic. */
export function decideAccess(facts: PolicyFacts): PolicyOutcome {
  if (facts.accountEligible !== true) {
    return { kind: 'account_ineligible' };
  }
  if (facts.server === null) {
    return { kind: 'unknown_server' };
  }
  if (typeof facts.server.enabled !== 'boolean') {
    throw new PolicyDataError('server state');
  }
  // Validate the grant data even when the target is disabled, so
  // inconsistent data always fails closed.
  const minutes = effectiveSshMinutes(
    facts.sshGrantingRoles,
    facts.minGrantMinutes,
  );
  if (!facts.server.enabled) {
    return {
      kind: 'decided',
      decision: 'DENIED',
      reason: 'server_disabled',
      maxSessionMinutes: null,
    };
  }
  if (minutes === null) {
    return {
      kind: 'decided',
      decision: 'DENIED',
      reason: 'no_ssh_grant',
      maxSessionMinutes: null,
    };
  }
  return {
    kind: 'decided',
    decision: 'APPROVED',
    reason: 'ssh_grant',
    maxSessionMinutes: minutes,
  };
}
