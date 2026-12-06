import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSshArgs, SshArgumentError, type SshInvocation } from './ssh-args';

const GOOD: SshInvocation = {
  hostname: 'web01',
  ip: '10.10.10.101',
  port: 22,
  loginUser: 'alice',
  sourceAddress: '10.10.10.20',
  keyFile: '/run/gw-shell/gw-session-abc/id',
  certificateFile: '/run/gw-shell/gw-session-abc/id-cert.pub',
  knownHostsFile: '/etc/gw/known_hosts',
};

function optionsOf(args: readonly string[]): string[] {
  return args.flatMap((arg, i) => (args[i - 1] === '-o' ? [arg] : []));
}

describe('second-hop ssh command line', () => {
  const args = buildSshArgs(GOOD);

  it('puts the destination last, after "--", as the validated address', () => {
    expect(args.slice(-2)).toEqual(['--', '10.10.10.101']);
  });

  it('enforces strict host-key checking against one operator-managed file', () => {
    const o = optionsOf(args);
    expect(o).toContain('StrictHostKeyChecking=yes');
    expect(o).toContain('UserKnownHostsFile=/etc/gw/known_hosts');
    expect(o).toContain('GlobalKnownHostsFile=/dev/null');
    expect(o).toContain('HostKeyAlias=web01');
    expect(o).toContain('BatchMode=yes');
    expect(o).toContain('VerifyHostKeyDNS=no');
    expect(o).toContain('UpdateHostKeys=no');
    expect(args.join(' ')).not.toMatch(
      /StrictHostKeyChecking=(no|accept-new|ask)/,
    );
  });

  it('uses only the throw-away key; no agent, no forwarding, no proxy', () => {
    const o = optionsOf(args);
    expect(args).toContain('-i');
    expect(o).toContain('IdentitiesOnly=yes');
    expect(o).toContain('IdentityAgent=none');
    expect(o).toContain('ForwardAgent=no');
    expect(o).toContain('ForwardX11=no');
    expect(o).toContain('ClearAllForwardings=yes');
    expect(o).toContain('ProxyJump=none');
    expect(o).toContain('ProxyCommand=none');
    expect(o).toContain('PermitLocalCommand=no');
    expect(o).toContain('PasswordAuthentication=no');
    expect(o).toContain('KbdInteractiveAuthentication=no');
    expect(o).toContain('ControlMaster=no');
    expect(args.join(' ')).not.toMatch(/ -A\b|ForwardAgent=yes|-J /);
  });

  it('binds the connection to the Gateway address of the certificate', () => {
    expect(optionsOf(args)).toContain('BindAddress=10.10.10.20');
  });

  it('ignores every ssh configuration file and disables the escape character', () => {
    expect(args.slice(0, 2)).toEqual(['-F', '/dev/null']);
    expect(args.join(' ')).toContain('-e none');
    expect(args).toContain('-tt');
  });

  it.each([
    ['hostname with an option', { hostname: '-oProxyCommand=id' }],
    ['hostname with a space', { hostname: 'web01 id' }],
    ['uppercase hostname', { hostname: 'WEB01' }],
    ['ip as a hostname', { ip: 'evil.example' }],
    ['ip with an option', { ip: '-oProxyCommand=id' }],
    ['loopback ip', { ip: '127.0.0.1' }],
    ['ipv6 ip', { ip: '::1' }],
    ['port zero', { port: 0 }],
    ['port too large', { port: 65536 }],
    ['fractional port', { port: 22.5 }],
    ['root login', { loginUser: 'root' }],
    ['login with option', { loginUser: '-oProxyCommand=id' }],
    ['login with comma', { loginUser: 'a,b' }],
    ['relative key file', { keyFile: 'id' }],
    ['key file with a space', { keyFile: '/run/x y/id' }],
    ['key file with a comma', { keyFile: '/run/x,y/id' }],
    [
      'certificate file with a space',
      { certificateFile: '/run/x y/id-cert.pub' },
    ],
    ['source address with a mask', { sourceAddress: '10.10.10.20/24' }],
    ['known hosts with a newline', { knownHostsFile: '/etc/gw/kh\n' }],
  ])('refuses %s', (_name, override) => {
    expect(() => buildSshArgs({ ...GOOD, ...override })).toThrow(
      SshArgumentError,
    );
  });

  it('is accepted by the real OpenSSH client (ssh -G prints the effective configuration)', () => {
    // A real key file, as in a session: with it present, ssh offers ONLY
    // this identity (no default ~/.ssh/id_* files).
    const dir = mkdtempSync(join(tmpdir(), 'zt-sshargs-'));
    const keyFile = join(dir, 'id');
    const certificateFile = join(dir, 'id-cert.pub');
    spawnSync('/usr/bin/ssh-keygen', [
      '-q',
      '-t',
      'ed25519',
      '-N',
      '',
      '-f',
      keyFile,
    ]);
    writeFileSync(certificateFile, 'placeholder\n');
    const real = buildSshArgs({ ...GOOD, keyFile, certificateFile });
    const result = spawnSync('/usr/bin/ssh', ['-G', ...real], {
      encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
    });
    rmSync(dir, { recursive: true, force: true });
    expect(result.status).toBe(0);
    expect(result.stdout.match(/^identityfile .*$/gm)).toEqual([
      `identityfile ${keyFile}`,
    ]);
    const config = new Map(
      result.stdout
        .split('\n')
        .map(
          (line) =>
            [
              line.split(' ')[0] ?? '',
              line.slice(line.indexOf(' ') + 1),
            ] as const,
        ),
    );
    expect(config.get('stricthostkeychecking')).toBe('true');
    expect(config.get('userknownhostsfile')).toBe('/etc/gw/known_hosts');
    expect(config.get('globalknownhostsfile')).toBe('/dev/null');
    expect(config.get('hostkeyalias')).toBe('web01');
    expect(config.get('hostname')).toBe('10.10.10.101');
    expect(config.get('user')).toBe('alice');
    expect(config.get('port')).toBe('22');
    expect(config.get('bindaddress')).toBe('10.10.10.20');
    expect(config.get('identitiesonly')).toBe('yes');
    expect(config.get('identityagent')).toBe('none');
    expect(config.get('forwardagent')).toBe('no');
    expect(config.get('passwordauthentication')).toBe('no');
    expect(config.get('batchmode')).toBe('yes');
    expect(config.get('requesttty')).toBe('force');
    expect(config.get('escapechar')).toBe('none');
    expect(config.get('proxyjump')).toBeUndefined();
    expect(config.get('proxycommand')).toBeUndefined();
    expect(config.get('certificatefile')).toBe(certificateFile);
    expect(config.get('forwardx11')).toBe('no');
  });
});
