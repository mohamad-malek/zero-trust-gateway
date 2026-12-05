/**
 * Idempotent seed of roles, lab servers and SSH grants.
 *
 * Rules:
 * - Existing rows are never updated: administrators' later changes win.
 * - A role's grants are created only in the run that creates that role.
 *   A re-run therefore never restores a grant that an administrator
 *   revoked (set to false) or deleted.
 * - Everything runs in one transaction; every created row is audited.
 * - It runs as the restricted runtime role (no owner privileges needed).
 */
import type { PrismaClient } from '../generated/prisma/client';
import { SEED_ROLES, SEED_SERVERS, SEED_SSH_GRANTS } from './seed-data';

export interface SeedSummary {
  readonly rolesCreated: number;
  readonly serversCreated: number;
  readonly grantsCreated: number;
}

export async function runSeed(prisma: PrismaClient): Promise<SeedSummary> {
  return prisma.$transaction(async (tx) => {
    const roleIds = new Map<string, string>();
    const newRoles = new Set<string>();
    for (const role of SEED_ROLES) {
      const existing = await tx.role.findUnique({ where: { name: role.name } });
      if (existing) {
        roleIds.set(role.name, existing.id);
        continue;
      }
      const created = await tx.role.create({ data: { ...role } });
      roleIds.set(role.name, created.id);
      newRoles.add(role.name);
      await tx.auditLog.create({
        data: {
          action: 'seed.role.created',
          target: `role:${role.name}`,
          details: { roleId: created.id },
        },
      });
    }

    const serverIds = new Map<string, string>();
    let serversCreated = 0;
    for (const server of SEED_SERVERS) {
      const existing = await tx.server.findUnique({
        where: { hostname: server.hostname },
      });
      if (existing) {
        serverIds.set(server.hostname, existing.id);
        continue;
      }
      const created = await tx.server.create({
        data: { ...server, environment: 'LAB', sshPort: 22, enabled: true },
      });
      serverIds.set(server.hostname, created.id);
      serversCreated += 1;
      await tx.auditLog.create({
        data: {
          action: 'seed.server.created',
          target: `server:${server.hostname}`,
          details: { serverId: created.id, ip: server.ip },
        },
      });
    }

    let grantsCreated = 0;
    for (const grant of SEED_SSH_GRANTS) {
      if (!newRoles.has(grant.role)) {
        continue;
      }
      const roleId = roleIds.get(grant.role);
      const serverId = serverIds.get(grant.server);
      if (roleId === undefined || serverId === undefined) {
        throw new Error('Seed data references an unknown role or server');
      }
      await tx.rolePermission.create({
        data: {
          roleId,
          serverId,
          canSsh: true,
          canTransferFiles: false,
          canRequestSudo: false,
          maxSessionMinutes: grant.maxSessionMinutes,
        },
      });
      grantsCreated += 1;
      await tx.auditLog.create({
        data: {
          action: 'seed.permission.created',
          target: `role:${grant.role}/server:${grant.server}`,
          details: {
            canSsh: true,
            maxSessionMinutes: grant.maxSessionMinutes,
          },
        },
      });
    }

    return { rolesCreated: newRoles.size, serversCreated, grantsCreated };
  });
}
