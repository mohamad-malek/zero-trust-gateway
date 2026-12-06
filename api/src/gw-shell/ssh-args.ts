/**
 * The ssh command line of the second hop (pure function, no I/O).
 *
 * ssh is started with an argument ARRAY (no shell). Every value that comes
 * from outside is validated by pattern first (host name, IPv4 address, port,
 * login name), and the destination follows "--", so nothing can become an
 * option. Nothing from the client is used at all except the validated
 * target name; the address, port and login name come from the API's trusted
 * inventory answer.
 *
 * What the options enforce:
 *   - -F /dev/null: no user or system ssh configuration is read.
 *   - Host key: StrictHostKeyChecking=yes against ONE operator-managed
 *     known_hosts file, found by the server NAME (HostKeyAlias), with the
 *     system file disabled, DNS lookups and key updates off. A new or
 *     changed host key is a hard failure; there is no prompt (BatchMode).
 *   - Credentials: only the throw-away key and its certificate
 *     (IdentitiesOnly, IdentityAgent none). No agent is used or forwarded,
 *     and the user's own key is never available to this process.
 *   - No forwarding of any kind, no proxy or jump host, no local commands,
 *     no connection sharing, no password or keyboard-interactive login.
 *   - BindAddress: the connection leaves from the Gateway address that the
 *     second-hop certificate is restricted to (source-address).
 *   - -tt: a terminal is always requested on the target; -e none: the ssh
 *     escape character is disabled.
 */
import { isAllowedPrincipal } from '../certificates/certificate-profile';
import { isUnicastIpv4 } from '../sessions/session-config';
import { isValidTarget } from '../sessions/target-name';
import { isCleanPath } from './shell-config';

export interface SshInvocation {
  readonly hostname: string;
  readonly ip: string;
  readonly port: number;
  readonly loginUser: string;
  readonly sourceAddress: string;
  readonly keyFile: string;
  readonly certificateFile: string;
  readonly knownHostsFile: string;
}

export class SshArgumentError extends Error {
  constructor() {
    super('invalid ssh invocation');
    this.name = 'SshArgumentError';
  }
}

export function buildSshArgs(input: SshInvocation): string[] {
  if (
    !isValidTarget(input.hostname) ||
    !isUnicastIpv4(input.ip) ||
    !isUnicastIpv4(input.sourceAddress) ||
    !Number.isInteger(input.port) ||
    input.port < 1 ||
    input.port > 65_535 ||
    !isAllowedPrincipal(input.loginUser) ||
    !isCleanPath(input.keyFile) ||
    !isCleanPath(input.certificateFile) ||
    !isCleanPath(input.knownHostsFile) ||
    input.keyFile.includes(',') ||
    input.certificateFile.includes(',')
  ) {
    throw new SshArgumentError();
  }
  const options: readonly string[] = [
    `CertificateFile=${input.certificateFile}`,
    'IdentitiesOnly=yes',
    'IdentityAgent=none',
    'ForwardAgent=no',
    'ForwardX11=no',
    'ClearAllForwardings=yes',
    'PermitLocalCommand=no',
    'ProxyCommand=none',
    'ProxyJump=none',
    'ControlMaster=no',
    'ControlPath=none',
    'PasswordAuthentication=no',
    'KbdInteractiveAuthentication=no',
    'GSSAPIAuthentication=no',
    'PreferredAuthentications=publickey',
    'PubkeyAuthentication=yes',
    'BatchMode=yes',
    'StrictHostKeyChecking=yes',
    `UserKnownHostsFile=${input.knownHostsFile}`,
    'GlobalKnownHostsFile=/dev/null',
    `HostKeyAlias=${input.hostname}`,
    'CheckHostIP=no',
    'VerifyHostKeyDNS=no',
    'UpdateHostKeys=no',
    `BindAddress=${input.sourceAddress}`,
    'ConnectTimeout=10',
    'ServerAliveInterval=15',
    'ServerAliveCountMax=3',
    'LogLevel=ERROR',
  ];
  return [
    '-F',
    '/dev/null',
    '-tt',
    '-e',
    'none',
    '-l',
    input.loginUser,
    '-p',
    String(input.port),
    '-i',
    input.keyFile,
    ...options.flatMap((option) => ['-o', option]),
    '--',
    input.ip,
  ];
}
