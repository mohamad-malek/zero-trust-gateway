import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ApiClient } from './api.js';
import { CliError, EXIT, RESERVED_TARGETS, TARGET, UUID, isRecord } from './contract.js';
import { loadConfig, loadToken, readTrustFile } from './local.js';
import { generateKey, openSsh, saveVerifiedCertificate, sshArgs } from './ssh.js';

export async function connect(
  target: string, reason: string, stop: AbortSignal, runSsh = openSsh,
): Promise<void> {
  if (!TARGET.test(target) || RESERVED_TARGETS.has(target) ||
      reason.length > 500 || !reason.trim() || /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\p{Surrogate}]/u.test(reason)) {
    throw new CliError('Supply a valid server name and a single-line --reason.');
  }
  const config = loadConfig();
  const token = loadToken(config);
  const api = new ApiClient(config.origin, readTrustFile(config.caFile), stop);
  const listing = await api.call('/servers', undefined, token);
  if (!isRecord(listing) || !Array.isArray(listing.servers)) {
    throw new CliError('Invalid server list.');
  }
  let serverId: string | undefined;
  for (const entry of listing.servers as unknown[]) {
    if (!isRecord(entry) || typeof entry.hostname !== 'string' || entry.ssh !== true ||
        typeof entry.id !== 'string' || !UUID.test(entry.id)) {
      throw new CliError('Invalid server list.');
    }
    if (entry.hostname !== target) continue;
    if (serverId !== undefined) throw new CliError('Invalid server list.');
    serverId = entry.id;
  }
  if (!serverId) throw new CliError('Target unavailable.', EXIT.denied);

  const trustedHosts = readTrustFile(config.knownHostsFile);
  const temporary = mkdtempSync('/tmp/gw-connect-');
  try {
    const key = join(temporary, 'identity');
    const certificate = key + '-cert.pub';
    const knownHosts = join(temporary, 'known_hosts');
    writeFileSync(knownHosts, trustedHosts, { flag: 'wx', mode: 0o600 });
    const { publicKey, fingerprint } = generateKey(key);
    stop.throwIfAborted();
    const response = await api.call('/access/requests', { serverId, reason: reason.trim(), publicKey }, token);
    if (!isRecord(response)) throw new CliError('Invalid access response.');
    if (response.decision === 'DENIED') throw new CliError('Access denied.', EXIT.denied);
    if (response.decision === 'PENDING') throw new CliError('Waiting for approval.', EXIT.pending);
    if (response.decision !== 'APPROVED') throw new CliError('Invalid access decision.');

    const principal = saveVerifiedCertificate(certificate, response, serverId, target, fingerprint);
    await runSsh(sshArgs(config.gatewayHost, config.gatewayPort, knownHosts, key, certificate, principal, target), stop);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}
