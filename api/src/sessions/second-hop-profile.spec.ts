import {
  isAllowedPrincipal,
  FIRST_HOP_PROFILE,
} from '../certificates/certificate-profile';
import {
  isSecondHopPrincipal,
  SECOND_HOP_BACKDATE_SECONDS,
  SECOND_HOP_LIFETIME_SECONDS,
  secondHopPrincipal,
  secondHopProfile,
  secondHopValidity,
} from './second-hop-profile';

describe('second-hop profile', () => {
  it('principal is "hop2:" + username and can never be a first-hop principal', () => {
    expect(secondHopPrincipal('alice')).toBe('hop2:alice');
    expect(isSecondHopPrincipal('hop2:alice')).toBe(true);
    // ":" is not allowed in a username, so the two namespaces are disjoint.
    expect(isAllowedPrincipal('hop2:alice')).toBe(false);
    expect(FIRST_HOP_PROFILE.principalAllowed('hop2:alice')).toBe(false);
    expect(secondHopProfile('10.10.10.20').principalAllowed('alice')).toBe(
      false,
    );
  });

  it.each(['root', 'sna12-test', 'Alice', '-o', 'a,b', '', 'a b'])(
    'refuses %p as the user part',
    (name) => {
      expect(() => secondHopPrincipal(name)).toThrow();
      expect(isSecondHopPrincipal(`hop2:${name}`)).toBe(false);
    },
  );

  it('the Ansible maintenance principal is never a second-hop principal', () => {
    expect(isSecondHopPrincipal('sna12-test')).toBe(false);
    expect(isSecondHopPrincipal('hop2:sna12-test')).toBe(false);
  });

  it('options differ from the first hop: source-address, no force-command', () => {
    const profile = secondHopProfile('10.10.10.20');
    expect(profile.optionArgs).toEqual([
      'clear',
      'permit-pty',
      'source-address=10.10.10.20',
    ]);
    expect(profile.criticalOptions).toEqual([
      ['source-address', '10.10.10.20'],
    ]);
    expect(profile.extensions).toEqual(['permit-pty']);
    expect(JSON.stringify(profile.optionArgs)).not.toContain('force-command');
    expect(JSON.stringify(FIRST_HOP_PROFILE.optionArgs)).not.toContain(
      'source-address',
    );
  });

  describe('validity', () => {
    const now = new Date('2026-12-06T12:00:00.500Z');

    it('is backdated 30 s and lasts at most 2 minutes', () => {
      const far = new Date(now.getTime() + 3_600_000);
      const v = secondHopValidity(now, far);
      expect(v?.validFrom.toISOString()).toBe('2026-12-06T11:59:30.000Z');
      expect(v?.validUntil.toISOString()).toBe('2026-12-06T12:02:00.000Z');
      expect(
        ((v?.validUntil.getTime() ?? 0) - (v?.validFrom.getTime() ?? 0)) / 1000,
      ).toBe(SECOND_HOP_BACKDATE_SECONDS + SECOND_HOP_LIFETIME_SECONDS);
    });

    it('never passes the session deadline', () => {
      const v = secondHopValidity(now, new Date(now.getTime() + 45_000));
      expect(v?.validUntil.toISOString()).toBe('2026-12-06T12:00:45.000Z');
    });

    it('is null when no time is left', () => {
      expect(secondHopValidity(now, new Date(now.getTime() - 1))).toBeNull();
      expect(secondHopValidity(now, new Date(now.getTime() + 400))).toBeNull();
      expect(secondHopValidity(now, new Date('invalid'))).toBeNull();
    });
  });
});
