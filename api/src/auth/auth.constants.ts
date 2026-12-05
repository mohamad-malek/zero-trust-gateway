/** Injection token for the validated AuthConfig. */
export const AUTH_CONFIG = Symbol('AUTH_CONFIG');

/**
 * Role whose current holders may issue MFA activation credentials. This is
 * the existing senior-administrator role from the approved role set.
 */
export const MFA_ISSUER_ROLE = 'senior';

/** Persistent account lockout policy (database clock). */
export const MAX_FAILED_ATTEMPTS = 5;
export const FAILURE_WINDOW_MINUTES = 15;
export const LOCKOUT_MINUTES = 15;

/** Lifetime of an administrator-issued MFA activation credential. */
export const ACTIVATION_LIFETIME_MINUTES = 15;

/**
 * Longest wait for a row or audit-chain lock inside one authentication
 * transaction (PostgreSQL lock_timeout). A longer wait fails the request
 * (503) instead of holding a pooled connection.
 */
export const AUTH_LOCK_TIMEOUT_MS = 3_000;

/**
 * Minimum duration of a refused (401) login, enrollment or confirmation
 * response, so that refusals with and without a directory password bind
 * take a similar time. Bounded padding, not a guarantee of identical timing.
 */
export const MIN_FAILURE_RESPONSE_MS = 300;
