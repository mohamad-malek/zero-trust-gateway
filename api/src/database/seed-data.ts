/**
 * Initial reference data: roles, lab targets and SSH grants.
 *
 * Approved permission matrix (minutes are the maximum session duration):
 *   junior    web01 15
 *   operator  web01 30, files01 30
 *   dba       db01 30
 *   senior    web01 60, db01 60, files01 60
 *   auditor   no SSH grants
 * File transfer and sudo-request flags stay false for every grant.
 * No users are seeded: accounts are provisioned explicitly.
 */

export const SEED_ROLES = [
  { name: 'junior', description: 'Junior administrator: limited lab access' },
  { name: 'operator', description: 'Operations: web and file servers' },
  { name: 'dba', description: 'Database administrator: database server' },
  { name: 'senior', description: 'Senior administrator: all lab targets' },
  { name: 'auditor', description: 'Read-only auditing; no SSH access' },
] as const;

export type SeedRoleName = (typeof SEED_ROLES)[number]['name'];

export const SEED_SERVERS = [
  {
    hostname: 'web01',
    ip: '10.10.10.101',
    description: 'Lab web server',
    sensitivity: 1,
  },
  {
    hostname: 'db01',
    ip: '10.10.10.102',
    description: 'Lab database server',
    sensitivity: 3,
  },
  {
    hostname: 'files01',
    ip: '10.10.10.103',
    description: 'Lab file server',
    sensitivity: 2,
  },
] as const;

export type SeedServerName = (typeof SEED_SERVERS)[number]['hostname'];

export interface SeedSshGrant {
  readonly role: SeedRoleName;
  readonly server: SeedServerName;
  readonly maxSessionMinutes: number;
}

export const SEED_SSH_GRANTS: readonly SeedSshGrant[] = [
  { role: 'junior', server: 'web01', maxSessionMinutes: 15 },
  { role: 'operator', server: 'web01', maxSessionMinutes: 30 },
  { role: 'operator', server: 'files01', maxSessionMinutes: 30 },
  { role: 'dba', server: 'db01', maxSessionMinutes: 30 },
  { role: 'senior', server: 'web01', maxSessionMinutes: 60 },
  { role: 'senior', server: 'db01', maxSessionMinutes: 60 },
  { role: 'senior', server: 'files01', maxSessionMinutes: 60 },
];
