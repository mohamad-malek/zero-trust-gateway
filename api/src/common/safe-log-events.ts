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
 *
 * Event: CERTIFICATE ISSUANCE OUTCOME UNKNOWN
 *   A certificate's statements all succeeded but COMMIT was not
 *   acknowledged. The certificate was NOT released to the client. A
 *   committed issuance has a certificates row with this request id and a
 *   certificate.issued audit entry; an operator may revoke it.
 *   Contains: fixed text, request UUID, user UUID, error class and code.
 *
 * Event: CERTIFICATE REVOCATION OUTCOME UNKNOWN
 *   A revocation's statements all succeeded but COMMIT was not
 *   acknowledged. The API still tried to add the serial to the KRL (fail
 *   safe); krl=listed means the KRL lists it, krl=not_listed means that
 *   failed too. The operator reconciles the database row by certificate id
 *   and repeats the revocation, which verifies and repairs the KRL.
 *   Contains: fixed text, certificate UUID, actor UUID, the KRL state, error
 *   class and code.
 *
 * Event: CERTIFICATE REVOCATION KRL NOT PUBLISHED
 *   The revocation is committed in the database, but the KRL could not be
 *   verified or updated (missing or corrupt KRL, lock timeout, ssh-keygen or
 *   fsync failure). sshd may still accept the certificate until it expires.
 *   The operator fixes the cause and repeats the revocation, which verifies
 *   and repairs the KRL; it is never retried automatically.
 *   Contains: fixed text, certificate UUID, actor UUID, error class and code.
 *
 * Event: SESSION CLAIM OUTCOME UNKNOWN
 *   A gateway session claim's statements all succeeded but COMMIT was not
 *   acknowledged. The second-hop certificate was NOT released, so no
 *   connection was made. A committed claim has a sessions row for this
 *   certificate (status LIVE, never used) and a session.started audit
 *   entry; the certificate cannot be claimed again, so the user needs a new
 *   access request.
 *   Contains: fixed text, certificate UUID, user UUID, error class and code.
 */

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID_ONLY = new RegExp(`^${UUID}$`);
const CLASS_NAME = /^[A-Za-z][A-Za-z0-9]{0,63}$/;
const CODE = /^[A-Za-z0-9_]{1,16}$/;

export const ACCESS_OUTCOME_UNKNOWN_TEXT =
  'ACCESS DECISION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by request id';

export const CERTIFICATE_ISSUANCE_UNKNOWN_TEXT =
  'CERTIFICATE ISSUANCE OUTCOME UNKNOWN: commit not acknowledged, certificate not released, not retried; reconcile by request id';

export const CERTIFICATE_REVOCATION_UNKNOWN_TEXT =
  'CERTIFICATE REVOCATION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by certificate id, then repeat the revocation to verify the KRL';

export const CERTIFICATE_KRL_NOT_PUBLISHED_TEXT =
  'CERTIFICATE REVOCATION KRL NOT PUBLISHED: revocation committed, KRL not verified or updated, certificate may be accepted until expiry; fix the cause, then repeat the revocation to repair the KRL';

export const SESSION_CLAIM_UNKNOWN_TEXT =
  'SESSION CLAIM OUTCOME UNKNOWN: commit not acknowledged, certificate not released, not retried; reconcile by certificate id';

const CAUSE = 'cause=[A-Za-z][A-Za-z0-9]{0,63}(?: code=[A-Za-z0-9_]{1,16})?';

const SAFE_ERROR_EVENTS: readonly RegExp[] = [
  new RegExp(
    `^ACCESS DECISION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by request id \\(request=${UUID} user=${UUID} ${CAUSE}\\)$`,
  ),
  new RegExp(
    `^CERTIFICATE ISSUANCE OUTCOME UNKNOWN: commit not acknowledged, certificate not released, not retried; reconcile by request id \\(request=${UUID} user=${UUID} ${CAUSE}\\)$`,
  ),
  new RegExp(
    `^CERTIFICATE REVOCATION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by certificate id, then repeat the revocation to verify the KRL \\(certificate=${UUID} actor=${UUID} krl=(?:listed|not_listed) ${CAUSE}\\)$`,
  ),
  new RegExp(
    `^CERTIFICATE REVOCATION KRL NOT PUBLISHED: revocation committed, KRL not verified or updated, certificate may be accepted until expiry; fix the cause, then repeat the revocation to repair the KRL \\(certificate=${UUID} actor=${UUID} ${CAUSE}\\)$`,
  ),
  new RegExp(
    `^SESSION CLAIM OUTCOME UNKNOWN: commit not acknowledged, certificate not released, not retried; reconcile by certificate id \\(certificate=${UUID} user=${UUID} ${CAUSE}\\)$`,
  ),
];

/** True only for a complete, allowlisted event message. */
export function isSafeErrorEvent(message: unknown): message is string {
  return (
    typeof message === 'string' &&
    message.length <= 400 &&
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

/** Unknown COMMIT of a certificate issuance (certificate withheld). */
export function certificateIssuanceUnknownEvent(
  requestId: string,
  userId: string,
  error: unknown,
): string {
  if (!UUID_ONLY.test(requestId) || !UUID_ONLY.test(userId)) {
    return CERTIFICATE_ISSUANCE_UNKNOWN_TEXT;
  }
  return `${CERTIFICATE_ISSUANCE_UNKNOWN_TEXT} (request=${requestId} user=${userId} cause=${safeCause(error)})`;
}

/** Unknown COMMIT of a certificate revocation, with the KRL state. */
export function certificateRevocationUnknownEvent(
  certificateId: string,
  actorId: string,
  krlListed: boolean,
  error: unknown,
): string {
  if (!UUID_ONLY.test(certificateId) || !UUID_ONLY.test(actorId)) {
    return CERTIFICATE_REVOCATION_UNKNOWN_TEXT;
  }
  const krl = krlListed ? 'listed' : 'not_listed';
  return `${CERTIFICATE_REVOCATION_UNKNOWN_TEXT} (certificate=${certificateId} actor=${actorId} krl=${krl} cause=${safeCause(error)})`;
}

/** Committed revocation whose KRL publication failed (operator action). */
export function certificateKrlNotPublishedEvent(
  certificateId: string,
  actorId: string,
  error: unknown,
): string {
  if (!UUID_ONLY.test(certificateId) || !UUID_ONLY.test(actorId)) {
    return CERTIFICATE_KRL_NOT_PUBLISHED_TEXT;
  }
  return `${CERTIFICATE_KRL_NOT_PUBLISHED_TEXT} (certificate=${certificateId} actor=${actorId} cause=${safeCause(error)})`;
}

/** Unknown COMMIT of a gateway session claim (certificate withheld). */
export function sessionClaimUnknownEvent(
  certificateId: string,
  userId: string,
  error: unknown,
): string {
  if (!UUID_ONLY.test(certificateId) || !UUID_ONLY.test(userId)) {
    return SESSION_CLAIM_UNKNOWN_TEXT;
  }
  return `${SESSION_CLAIM_UNKNOWN_TEXT} (certificate=${certificateId} user=${userId} cause=${safeCause(error)})`;
}
