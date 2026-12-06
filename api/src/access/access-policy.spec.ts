import {
  decideAccess,
  effectiveSshMinutes,
  isValidSessionMinutes,
  PolicyDataError,
  type PolicyFacts,
} from './access-policy';
import { SEED_SSH_GRANTS } from '../database/seed-data';

const SERVER = { id: 's-1', hostname: 'web01', enabled: true } as const;

function facts(overrides: Partial<PolicyFacts> = {}): PolicyFacts {
  return {
    accountEligible: true,
    server: SERVER,
    sshGrantingRoles: 1,
    minGrantMinutes: 15,
    ...overrides,
  };
}

/**
 * Evaluates the seed matrix the way the database does: for a set of roles,
 * the granting rows for one server, then the policy on the aggregate.
 */
function seedDecision(
  roles: readonly string[],
  server: string,
): ReturnType<typeof decideAccess> {
  const granting = SEED_SSH_GRANTS.filter(
    (g) => roles.includes(g.role) && g.server === server,
  );
  return decideAccess(
    facts({
      server: { id: server, hostname: server, enabled: true },
      sshGrantingRoles: granting.length,
      minGrantMinutes:
        granting.length === 0
          ? null
          : Math.min(...granting.map((g) => g.maxSessionMinutes)),
    }),
  );
}

describe('RBAC access policy (pure)', () => {
  it.each([
    ['junior', 'web01', 15],
    ['junior', 'files01', null],
    ['junior', 'db01', null],
    ['operator', 'web01', 30],
    ['operator', 'files01', 30],
    ['operator', 'db01', null],
    ['dba', 'web01', null],
    ['dba', 'files01', null],
    ['dba', 'db01', 30],
    ['senior', 'web01', 60],
    ['senior', 'files01', 60],
    ['senior', 'db01', 60],
    ['auditor', 'web01', null],
    ['auditor', 'files01', null],
    ['auditor', 'db01', null],
  ] as const)(
    'approved seed matrix: %s on %s → %p minutes',
    (role, server, minutes) => {
      const outcome = seedDecision([role], server);
      if (minutes === null) {
        expect(outcome).toEqual({
          kind: 'decided',
          decision: 'DENIED',
          reason: 'no_ssh_grant',
          maxSessionMinutes: null,
        });
      } else {
        expect(outcome).toEqual({
          kind: 'decided',
          decision: 'APPROVED',
          reason: 'ssh_grant',
          maxSessionMinutes: minutes,
        });
      }
    },
  );

  it('multiple granting roles: the minimum duration among granting roles', () => {
    expect(seedDecision(['junior', 'operator', 'senior'], 'web01')).toEqual({
      kind: 'decided',
      decision: 'APPROVED',
      reason: 'ssh_grant',
      maxSessionMinutes: 15,
    });
    expect(seedDecision(['dba', 'senior'], 'db01')).toMatchObject({
      decision: 'APPROVED',
      maxSessionMinutes: 30,
    });
  });

  it('non-granting roles neither deny nor change the duration', () => {
    // auditor and junior grant nothing on db01; senior grants 60.
    expect(seedDecision(['auditor', 'junior', 'senior'], 'db01')).toMatchObject(
      { decision: 'APPROVED', maxSessionMinutes: 60 },
    );
  });

  it('no roles → DENIED no_ssh_grant', () => {
    expect(seedDecision([], 'web01')).toMatchObject({
      decision: 'DENIED',
      reason: 'no_ssh_grant',
      maxSessionMinutes: null,
    });
  });

  it('a disabled target is DENIED even with grants (no role bypasses it)', () => {
    expect(
      decideAccess(
        facts({
          server: { ...SERVER, enabled: false },
          sshGrantingRoles: 3,
          minGrantMinutes: 60,
        }),
      ),
    ).toEqual({
      kind: 'decided',
      decision: 'DENIED',
      reason: 'server_disabled',
      maxSessionMinutes: null,
    });
  });

  it('an ineligible account is refused before anything else (not recorded)', () => {
    expect(decideAccess(facts({ accountEligible: false }))).toEqual({
      kind: 'account_ineligible',
    });
    expect(
      decideAccess(facts({ accountEligible: false, server: null })),
    ).toEqual({ kind: 'account_ineligible' });
  });

  it('an unknown target is not decided', () => {
    expect(
      decideAccess(
        facts({ server: null, sshGrantingRoles: 0, minGrantMinutes: null }),
      ),
    ).toEqual({ kind: 'unknown_server' });
  });

  it.each([
    ['negative count', -1, null],
    ['fractional count', 1.5, 10],
    ['grant without duration', 1, null],
    ['duration zero', 1, 0],
    ['duration above 60', 2, 61],
    ['fractional duration', 1, 10.5],
    ['duration without a grant', 0, 15],
    ['NaN duration', 1, Number.NaN],
  ])('inconsistent data fails closed: %s', (_label, count, minutes) => {
    expect(() =>
      decideAccess(
        facts({ sshGrantingRoles: count, minGrantMinutes: minutes }),
      ),
    ).toThrow(PolicyDataError);
  });

  it('inconsistent grant data fails closed even for a disabled target', () => {
    expect(() =>
      decideAccess(
        facts({
          server: { ...SERVER, enabled: false },
          sshGrantingRoles: 1,
          minGrantMinutes: null,
        }),
      ),
    ).toThrow(PolicyDataError);
  });

  it('a non-boolean enabled flag or eligibility never approves', () => {
    expect(() =>
      decideAccess(
        facts({
          server: { ...SERVER, enabled: 'true' as unknown as boolean },
        }),
      ),
    ).toThrow(PolicyDataError);
    expect(
      decideAccess(facts({ accountEligible: 1 as unknown as boolean })),
    ).toEqual({ kind: 'account_ineligible' });
  });

  it('session minute bounds are 1-60 whole minutes', () => {
    expect(isValidSessionMinutes(1)).toBe(true);
    expect(isValidSessionMinutes(60)).toBe(true);
    expect(isValidSessionMinutes(0)).toBe(false);
    expect(isValidSessionMinutes(61)).toBe(false);
    expect(isValidSessionMinutes('15')).toBe(false);
    expect(effectiveSshMinutes(0, null)).toBeNull();
    expect(effectiveSshMinutes(2, 30)).toBe(30);
  });
});
