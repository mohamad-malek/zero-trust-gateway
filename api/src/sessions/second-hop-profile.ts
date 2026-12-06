/**
 * The second-hop certificate profile: Gateway to target. Pure functions, no
 * I/O. It is deliberately different from the first-hop profile
 * (certificates/certificate-profile.ts), so a certificate of one hop can
 * never be mistaken for the other:
 *
 *                 first hop (client -> Gateway)   second hop (Gateway -> target)
 *   principal     the username                    "hop2:" + username
 *   key id        access request UUID             session UUID
 *   options       force-command=gw-shell,         source-address=<Gateway>,
 *                 permit-pty                      permit-pty
 *   lifetime      at most 15 minutes              at most 2 minutes (it only
 *                                                 has to survive the connect)
 *   key           the user's own key              a throw-away key made by
 *                                                 the gateway shell
 *
 * The ":" cannot occur in a username (usernames match [a-z0-9_.-]), so a
 * first-hop principal can never equal a second-hop principal. The Ansible
 * maintenance principal (sna12-test) is never used here. Target accounts
 * list "hop2:<account>" in their principals file (deployment, not code).
 */
import {
  isAllowedPrincipal,
  type SigningProfile,
  type Validity,
} from '../certificates/certificate-profile';

export const SECOND_HOP_PRINCIPAL_PREFIX = 'hop2:';

/** Backdating for clock skew between the Gateway and the target. */
export const SECOND_HOP_BACKDATE_SECONDS = 30;

/** The certificate only has to last until the connection is open. */
export const SECOND_HOP_LIFETIME_SECONDS = 120;

/** The one principal a user's second-hop certificate carries. */
export function secondHopPrincipal(username: string): string {
  if (!isAllowedPrincipal(username)) {
    throw new Error('username not allowed as a second-hop principal');
  }
  return `${SECOND_HOP_PRINCIPAL_PREFIX}${username}`;
}

/** True for a principal that secondHopPrincipal could have produced. */
export function isSecondHopPrincipal(principal: string): boolean {
  return (
    principal.startsWith(SECOND_HOP_PRINCIPAL_PREFIX) &&
    isAllowedPrincipal(principal.slice(SECOND_HOP_PRINCIPAL_PREFIX.length))
  );
}

/** The signing profile for a Gateway source address (a validated IPv4). */
export function secondHopProfile(sourceAddress: string): SigningProfile {
  return Object.freeze({
    // ssh-keygen -O clear removes every extension; only permit-pty comes back.
    optionArgs: Object.freeze([
      'clear',
      'permit-pty',
      `source-address=${sourceAddress}`,
    ]),
    criticalOptions: Object.freeze([
      Object.freeze(['source-address', sourceAddress] as const),
    ]),
    extensions: Object.freeze(['permit-pty']),
    principalAllowed: isSecondHopPrincipal,
  });
}

/**
 * The certificate window: backdated 30 s, at most 2 minutes after now, and
 * never past the session deadline. Whole seconds. Null if no window is left.
 */
export function secondHopValidity(
  now: Date,
  sessionExpiresAt: Date,
): Validity | null {
  const nowMs = Math.floor(now.getTime() / 1000) * 1000;
  const untilMs = Math.min(
    nowMs + SECOND_HOP_LIFETIME_SECONDS * 1000,
    Math.floor(sessionExpiresAt.getTime() / 1000) * 1000,
  );
  if (!Number.isFinite(untilMs) || untilMs <= nowMs) {
    return null;
  }
  return {
    validFrom: new Date(nowMs - SECOND_HOP_BACKDATE_SECONDS * 1000),
    validUntil: new Date(untilMs),
  };
}
