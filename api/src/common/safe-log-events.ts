/**
 * Allowlisted error-level log events that SafeConsoleLogger prints verbatim.
 *
 * SafeConsoleLogger withholds every error and fatal message, because error
 * text can carry secrets, values or database details. A few operator events
 * must still reach the log in production because an operator has to act on
 * them. Each such event is built here from fixed text and validated
 * identifiers only, and SafeConsoleLogger prints a message ONLY if it matches
 * one of the exact patterns below. Anything else (including a message that
 * merely starts with the same words) stays withheld.
 *
 * Event: ACCESS DECISION OUTCOME UNKNOWN
 *   An access decision's statements all succeeded but COMMIT was not
 *   acknowledged. The request id (server-generated UUID) is the key an
 *   operator uses to reconcile: a committed decision has an access_requests
 *   row with that id and an audit entry with the same details.requestId.
 *   Contains: fixed text, the request UUID, the user UUID, the error class
 *   name and an optional short code. Never reasons, tokens, credentials,
 *   database messages or other request content.
 */

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID_ONLY = new RegExp(`^${UUID}$`);
const CLASS_NAME = /^[A-Za-z][A-Za-z0-9]{0,63}$/;
const CODE = /^[A-Za-z0-9_]{1,16}$/;

export const ACCESS_OUTCOME_UNKNOWN_TEXT =
  'ACCESS DECISION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by request id';

const SAFE_ERROR_EVENTS: readonly RegExp[] = [
  new RegExp(
    `^ACCESS DECISION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by request id \\(request=${UUID} user=${UUID} cause=[A-Za-z][A-Za-z0-9]{0,63}(?: code=[A-Za-z0-9_]{1,16})?\\)$`,
  ),
];

/** True only for a complete, allowlisted event message. */
export function isSafeErrorEvent(message: unknown): message is string {
  return (
    typeof message === 'string' &&
    message.length <= 300 &&
    SAFE_ERROR_EVENTS.some((pattern) => pattern.test(message))
  );
}

/** Error class name and an optional short code; anything else is dropped. */
export function safeCause(error: unknown): string {
  const rawName = error instanceof Error ? error.name : typeof error;
  const name = CLASS_NAME.test(rawName) ? rawName : 'Error';
  const rawCode = (error as { code?: unknown } | null)?.code;
  return typeof rawCode === 'string' && CODE.test(rawCode)
    ? `${name} code=${rawCode}`
    : name;
}

/**
 * The unknown-COMMIT event. If an id is not a canonical UUID (never the case
 * for server-generated ids), the ids are left out, so the message does not
 * match the allowlist and is withheld rather than printing anything else.
 */
export function accessOutcomeUnknownEvent(
  requestId: string,
  userId: string,
  error: unknown,
): string {
  if (!UUID_ONLY.test(requestId) || !UUID_ONLY.test(userId)) {
    return ACCESS_OUTCOME_UNKNOWN_TEXT;
  }
  return `${ACCESS_OUTCOME_UNKNOWN_TEXT} (request=${requestId} user=${userId} cause=${safeCause(error)})`;
}
