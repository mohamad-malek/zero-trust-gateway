import { SEED_ROLES, SEED_SERVERS, SEED_SSH_GRANTS } from './seed-data';

describe('seed data', () => {
  it('matches the approved SSH permission matrix', () => {
    const matrix = SEED_SSH_GRANTS.map(
      (g) => `${g.role}/${g.server}/${g.maxSessionMinutes}`,
    ).sort();
    expect(matrix).toEqual(
      [
        'junior/web01/15',
        'operator/web01/30',
        'operator/files01/30',
        'dba/db01/30',
        'senior/web01/60',
        'senior/db01/60',
        'senior/files01/60',
      ].sort(),
    );
  });

  it('gives the auditor no SSH grants', () => {
    expect(SEED_SSH_GRANTS.filter((g) => g.role === 'auditor')).toEqual([]);
  });

  it('keeps every duration within the 60-minute maximum', () => {
    for (const grant of SEED_SSH_GRANTS) {
      expect(grant.maxSessionMinutes).toBeGreaterThanOrEqual(1);
      expect(grant.maxSessionMinutes).toBeLessThanOrEqual(60);
    }
  });

  it('references only seeded roles and servers, without duplicates', () => {
    const roles = new Set<string>(SEED_ROLES.map((r) => r.name));
    const servers = new Set<string>(SEED_SERVERS.map((s) => s.hostname));
    const keys = new Set<string>();
    for (const grant of SEED_SSH_GRANTS) {
      expect(roles.has(grant.role)).toBe(true);
      expect(servers.has(grant.server)).toBe(true);
      keys.add(`${grant.role}/${grant.server}`);
    }
    expect(keys.size).toBe(SEED_SSH_GRANTS.length);
  });

  it('seeds only the three lab targets with their lab addresses', () => {
    expect(SEED_SERVERS.map((s) => [s.hostname, s.ip, s.sensitivity])).toEqual([
      ['web01', '10.10.10.101', 1],
      ['db01', '10.10.10.102', 3],
      ['files01', '10.10.10.103', 2],
    ]);
  });
});
