/**
 * Seed behaviour against the real database, run as the runtime role.
 */
import { createPrismaClient } from '../../src/database/database-client';
import { runSeed } from '../../src/database/seed';
import type { PrismaClient } from '../../src/generated/prisma/client';
import { appConfig, loadTestEnv } from './db-test-env';

loadTestEnv();

let prisma: PrismaClient;
beforeAll(() => {
  prisma = createPrismaClient(appConfig());
});
afterAll(async () => {
  await prisma.$disconnect();
});

async function matrix(): Promise<string[]> {
  const rows = await prisma.rolePermission.findMany({
    include: { role: true, server: true },
  });
  return rows
    .map(
      (p) =>
        `${p.role.name}/${p.server.hostname}/${p.maxSessionMinutes}` +
        `/ssh=${p.canSsh}/transfer=${p.canTransferFiles}/sudo=${p.canRequestSudo}`,
    )
    .sort();
}

async function seedEvents(): Promise<number> {
  return prisma.auditLog.count({ where: { action: { startsWith: 'seed.' } } });
}

describe('seed', () => {
  it('first run creates the roles, lab servers and approved grants', async () => {
    expect(await runSeed(prisma)).toEqual({
      rolesCreated: 5,
      serversCreated: 3,
      grantsCreated: 7,
    });
    expect((await prisma.role.findMany()).map((r) => r.name).sort()).toEqual([
      'auditor',
      'dba',
      'junior',
      'operator',
      'senior',
    ]);
    const servers = await prisma.server.findMany({
      orderBy: { hostname: 'asc' },
    });
    expect(
      servers.map((s) => [
        s.hostname,
        s.ip,
        s.environment,
        s.sensitivity,
        s.sshPort,
        s.enabled,
      ]),
    ).toEqual([
      ['db01', '10.10.10.102', 'LAB', 3, 22, true],
      ['files01', '10.10.10.103', 'LAB', 2, 22, true],
      ['web01', '10.10.10.101', 'LAB', 1, 22, true],
    ]);
    expect(await matrix()).toEqual(
      [
        'dba/db01/30/ssh=true/transfer=false/sudo=false',
        'junior/web01/15/ssh=true/transfer=false/sudo=false',
        'operator/files01/30/ssh=true/transfer=false/sudo=false',
        'operator/web01/30/ssh=true/transfer=false/sudo=false',
        'senior/db01/60/ssh=true/transfer=false/sudo=false',
        'senior/files01/60/ssh=true/transfer=false/sudo=false',
        'senior/web01/60/ssh=true/transfer=false/sudo=false',
      ].sort(),
    );
    expect(await prisma.user.count()).toBe(0);
    expect(await seedEvents()).toBe(15);
  });

  it('a second run changes nothing', async () => {
    const before = await matrix();
    expect(await runSeed(prisma)).toEqual({
      rolesCreated: 0,
      serversCreated: 0,
      grantsCreated: 0,
    });
    expect(await matrix()).toEqual(before);
    expect(await seedEvents()).toBe(15);
  });

  it('a re-run does not restore revoked or deleted grants', async () => {
    const junior = await prisma.role.findUniqueOrThrow({
      where: { name: 'junior' },
    });
    const operator = await prisma.role.findUniqueOrThrow({
      where: { name: 'operator' },
    });
    const web01 = await prisma.server.findUniqueOrThrow({
      where: { hostname: 'web01' },
    });
    const files01 = await prisma.server.findUniqueOrThrow({
      where: { hostname: 'files01' },
    });

    await prisma.rolePermission.update({
      where: { roleId_serverId: { roleId: junior.id, serverId: web01.id } },
      data: { canSsh: false },
    });
    await prisma.rolePermission.delete({
      where: { roleId_serverId: { roleId: operator.id, serverId: files01.id } },
    });

    expect(await runSeed(prisma)).toEqual({
      rolesCreated: 0,
      serversCreated: 0,
      grantsCreated: 0,
    });
    const juniorWeb = await prisma.rolePermission.findUniqueOrThrow({
      where: { roleId_serverId: { roleId: junior.id, serverId: web01.id } },
    });
    expect(juniorWeb.canSsh).toBe(false);
    expect(
      await prisma.rolePermission.findUnique({
        where: {
          roleId_serverId: { roleId: operator.id, serverId: files01.id },
        },
      }),
    ).toBeNull();
  });

  it('audited every created row in a valid chain', async () => {
    const rows = await prisma.$queryRaw<{ valid: boolean }[]>`
      SELECT valid FROM gateway.audit_log_verify()`;
    expect(rows).toEqual([{ valid: true }]);
  });
});
