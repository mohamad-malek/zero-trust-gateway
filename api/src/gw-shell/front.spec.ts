import {
  SERVICE_ACCOUNT,
  SESSION_PROGRAM,
  SUDO_ARGS,
  sessionEnvironment,
} from './front';

describe('front stage', () => {
  it('starts exactly the session program as the service account, no prompt, no extra arguments', () => {
    expect(SUDO_ARGS).toEqual([
      '-n',
      '-u',
      SERVICE_ACCOUNT,
      '--',
      SESSION_PROGRAM,
    ]);
    expect(SERVICE_ACCOUNT).toBe('gwshell');
    expect(SESSION_PROGRAM).toBe('/opt/gw/libexec/gw-session');
  });

  it('passes only the target, the certificate, a fixed PATH and a valid TERM', () => {
    const env = sessionEnvironment(
      'web01',
      'ssh-ed25519-cert-v01@openssh.com AAAA',
      'xterm-256color',
    );
    expect(env).toEqual({
      PATH: '/usr/bin:/bin',
      GW_TARGET: 'web01',
      GW_USER_CERT: 'ssh-ed25519-cert-v01@openssh.com AAAA',
      TERM: 'xterm-256color',
    });
  });

  it('drops a TERM that is not a plain terminal name', () => {
    for (const term of [
      undefined,
      '',
      'x y',
      'x;id',
      'a'.repeat(40),
      '$(id)',
    ]) {
      expect(sessionEnvironment('web01', 'c', term)).not.toHaveProperty('TERM');
    }
  });

  it('does not forward other variables (no SSH_AUTH_SOCK, no secrets)', () => {
    const saved = {
      SSH_AUTH_SOCK: process.env['SSH_AUTH_SOCK'],
      DB_PASSWORD: process.env['DB_PASSWORD'],
    };
    process.env['SSH_AUTH_SOCK'] = '/tmp/agent';
    process.env['DB_PASSWORD'] = 'secret';
    try {
      const env = sessionEnvironment('web01', 'c', 'xterm');
      expect(Object.keys(env).sort()).toEqual([
        'GW_TARGET',
        'GW_USER_CERT',
        'PATH',
        'TERM',
      ]);
    } finally {
      for (const [name, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });
});
