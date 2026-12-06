import {
  ACCESS_OUTCOME_UNKNOWN_TEXT,
  accessOutcomeUnknownEvent,
  CERTIFICATE_ISSUANCE_UNKNOWN_TEXT,
  CERTIFICATE_KRL_NOT_PUBLISHED_TEXT,
  CERTIFICATE_REVOCATION_UNKNOWN_TEXT,
  certificateIssuanceUnknownEvent,
  certificateKrlNotPublishedEvent,
  certificateRevocationUnknownEvent,
  isSafeErrorEvent,
  safeCause,
} from './safe-log-events';

const REQUEST = '0b9e6f4c-3c1d-4f7a-9d2e-5a8b7c6d1e2f';
const USER = '7d4c2b1a-9e8f-4a6b-8c5d-3e2f1a0b9c8d';
const SENTINEL = 'SENTINEL_EVENT_77ad';

describe('safe log events', () => {
  it('builds the unknown-COMMIT event from ids, class name and code only', () => {
    const event = accessOutcomeUnknownEvent(
      REQUEST,
      USER,
      Object.assign(new Error(SENTINEL), { code: '08006' }),
    );
    expect(event).toBe(
      `${ACCESS_OUTCOME_UNKNOWN_TEXT} (request=${REQUEST} user=${USER} cause=Error code=08006)`,
    );
    expect(isSafeErrorEvent(event)).toBe(true);
    expect(event).not.toContain(SENTINEL);
  });

  it('cause: unsafe class names and codes are dropped', () => {
    const odd = new Error(SENTINEL);
    odd.name = `Bad name ${SENTINEL}`;
    expect(safeCause(odd)).toBe('Error');
    expect(safeCause(Object.assign(new Error(), { code: `x y` }))).toBe(
      'Error',
    );
    expect(safeCause(Object.assign(new Error(), { code: 42 }))).toBe('Error');
    expect(safeCause('string error')).toBe('string');
    expect(safeCause(null)).toBe('object');
    expect(safeCause(undefined)).toBe('undefined');
  });

  it('a non-UUID id gives a message that is not allowlisted', () => {
    const cases: [string, string][] = [
      [SENTINEL, USER],
      [REQUEST, SENTINEL],
      [REQUEST.toUpperCase(), USER],
      [`${REQUEST}\n`, USER],
    ];
    for (const [requestId, userId] of cases) {
      const event = accessOutcomeUnknownEvent(requestId, userId, new Error());
      expect(event).toBe(ACCESS_OUTCOME_UNKNOWN_TEXT);
      expect(isSafeErrorEvent(event)).toBe(false);
    }
  });

  it('only complete strings match', () => {
    const event = accessOutcomeUnknownEvent(REQUEST, USER, new Error());
    expect(isSafeErrorEvent(event)).toBe(true);
    expect(isSafeErrorEvent(`${event}\n`)).toBe(false);
    expect(isSafeErrorEvent(`${event} `)).toBe(false);
    expect(isSafeErrorEvent(new Error(event))).toBe(false);
    expect(isSafeErrorEvent([event])).toBe(false);
    expect(isSafeErrorEvent(undefined)).toBe(false);
  });

  it('certificate events: ids, class and code only; longest cause still allowlisted', () => {
    const longCause = Object.assign(new Error(SENTINEL), {
      name: `E${'x'.repeat(63)}`,
      code: 'C'.repeat(16),
    });
    const issued = certificateIssuanceUnknownEvent(REQUEST, USER, longCause);
    const revoked = certificateRevocationUnknownEvent(
      REQUEST,
      USER,
      true,
      longCause,
    );
    const unlisted = certificateRevocationUnknownEvent(
      REQUEST,
      USER,
      false,
      longCause,
    );
    const notPublished = certificateKrlNotPublishedEvent(
      REQUEST,
      USER,
      longCause,
    );
    expect(issued.startsWith(CERTIFICATE_ISSUANCE_UNKNOWN_TEXT)).toBe(true);
    expect(revoked.startsWith(CERTIFICATE_REVOCATION_UNKNOWN_TEXT)).toBe(true);
    expect(revoked).toContain(' krl=listed ');
    expect(unlisted).toContain(' krl=not_listed ');
    expect(notPublished.startsWith(CERTIFICATE_KRL_NOT_PUBLISHED_TEXT)).toBe(
      true,
    );
    for (const event of [issued, revoked, unlisted, notPublished]) {
      expect(isSafeErrorEvent(event)).toBe(true);
      expect(event).not.toContain(SENTINEL);
    }
    expect(
      isSafeErrorEvent(certificateIssuanceUnknownEvent('x', USER, longCause)),
    ).toBe(false);
    expect(
      isSafeErrorEvent(
        certificateRevocationUnknownEvent(REQUEST, 'y', true, longCause),
      ),
    ).toBe(false);
    expect(
      isSafeErrorEvent(certificateKrlNotPublishedEvent('x', USER, longCause)),
    ).toBe(false);
    expect(isSafeErrorEvent(revoked.replace('krl=listed', 'krl=maybe'))).toBe(
      false,
    );
    expect(isSafeErrorEvent(`${notPublished} ${SENTINEL}`)).toBe(false);
    expect(isSafeErrorEvent(`${revoked} ${SENTINEL}`)).toBe(false);
  });
});
