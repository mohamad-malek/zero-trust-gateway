/**
 * What is copied to the Gateway: the launchers, the PAM hook launcher, the
 * KRL path in the documentation and the compiled files. The hook launcher is
 * run for real with /bin/sh, with `id` and `node` replaced by stubs. This is
 * NOT a real PAM stack (Gate G); see also gw-shell-pam and gw-shell-krl.
 * It reads `dist/`, so it belongs to the e2e suite.
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';

const DIST = join(__dirname, '..', 'dist');
const SHELL = join(__dirname, '..', '..', 'gw-shell');
const HOOK = join(SHELL, 'libexec', 'gw-auth-record');
const INFO = 'publickey ssh-ed25519-cert-v01@openssh.com AAAA\n';

describe('launchers', () => {
  it.each([
    ['bin/gw-shell', 'front.js'],
    ['libexec/gw-session', 'session-main.js'],
    ['libexec/gw-auth-record', 'record-main.js'],
  ])('%s is executable and runs the fixed Node with %s', (name, program) => {
    const text = readFileSync(join(SHELL, name), 'utf8');
    expect(statSync(join(SHELL, name)).mode & 0o111).toBe(0o111);
    expect(text).toContain(
      `/opt/gw/node/bin/node /opt/gw/lib/gw-shell/${program}`,
    );
    expect(text).toContain('/usr/bin/env -i');
    expect(text).not.toContain('/usr/bin/node');
    expect(existsSync(join(DIST, 'gw-shell', program))).toBe(true);
  });
});

describe('PAM hook launcher (stub id and node)', () => {
  let work: string;
  let hook: string;
  let seen: string;

  beforeEach(() => {
    work = mkdtempSync(join(tmpdir(), 'zt-hook-'));
    seen = join(work, 'seen');
    const id = join(work, 'id');
    writeFileSync(
      id,
      `#!/bin/sh
case "$1:$3" in
  -nG:alice) echo "alice gw-users" ;;
  -nG:admin) echo "admin sudo gw-users-old" ;;
  -u:alice) echo 1002 ;;
  *) exit 1 ;;
esac
`,
    );
    const node = join(work, 'node');
    // The value with a newline is written byte for byte on its own.
    writeFileSync(
      node,
      `#!/bin/sh
/usr/bin/env > '${seen}'
printf '%s' "\${SSH_AUTH_INFO_0-}" > '${seen}.info'
echo "$@"
`,
    );
    chmodSync(id, 0o700);
    chmodSync(node, 0o700);
    hook = join(work, 'hook');
    writeFileSync(
      hook,
      readFileSync(HOOK, 'utf8')
        .replaceAll('/usr/bin/id', id)
        .replace('/opt/gw/node/bin/node', node),
    );
  });

  afterEach(() => {
    rmSync(work, { recursive: true, force: true });
  });

  const run = (env: Record<string, string>): SpawnSyncReturns<string> =>
    spawnSync('/bin/sh', [hook], {
      env: { PATH: '/usr/bin:/bin', ...env },
      encoding: 'utf8',
      timeout: 10_000,
    });

  it('passes only the fixed values to node for a gateway user', () => {
    const result = run({
      PAM_TYPE: 'open_session',
      PAM_USER: 'alice',
      SSH_AUTH_INFO_0: INFO,
      NODE_OPTIONS: '--require=/tmp/evil.js',
      NODE_PATH: '/tmp',
      GW_PAM_UID: '0',
      HOME: '/tmp',
    });
    expect(result.status).toBe(0);
    expect(result.stdout.trim()).toBe('/opt/gw/lib/gw-shell/record-main.js');
    const env = readFileSync(seen, 'utf8');
    expect(env).toContain('PAM_TYPE=open_session\n');
    expect(env).toContain('PAM_USER=alice\n');
    expect(env).toContain('GW_PAM_UID=1002\n');
    // The value arrives unchanged, trailing newline included.
    expect(readFileSync(`${seen}.info`, 'utf8')).toBe(INFO);
    expect(env).not.toMatch(/NODE_OPTIONS|NODE_PATH|HOME=|GW_PAM_UID=0/);
  });

  it.each([
    ['a user outside gw-users (maintenance)', 'open_session', 'admin'],
    ['an unknown user', 'open_session', 'nobody-here'],
    ['an option-like user name', 'open_session', '-a'],
    ['no user', 'open_session', ''],
    ['another PAM event', 'auth', 'alice'],
  ])('does nothing and succeeds for %s', (_name, type, user) => {
    const result = run({ PAM_TYPE: type, PAM_USER: user });
    expect(result.status).toBe(0);
    expect(existsSync(seen)).toBe(false);
  });
});

describe('one KRL path', () => {
  const ROOT = join(SHELL, '..');
  const read = (name: string): string => readFileSync(join(ROOT, name), 'utf8');

  it.each([
    'api/.env.example',
    'api/README.md',
    'gw-shell/README.md',
    'gw-shell/examples/sshd_config.d-gw.conf',
    'docs/architecture-decisions.md',
  ])('%s names only the deployed KRL', (name) => {
    expect(read(name)).toContain('/etc/gw/krl/revoked_keys');
    expect(read(name)).not.toContain('/etc/gw/ca/revoked_keys');
  });

  it('initializes a KRL only through init-krl', () => {
    const readme = read('api/README.md');
    expect(readme).toContain(
      'sudo -u gwapi /bin/sh /opt/gw/tools/init-krl /etc/gw/krl/revoked_keys',
    );
    expect(readme).not.toMatch(/sudo (sh|\/bin\/sh) \S*init-krl/);
    expect(readme).not.toContain('ssh-keygen -k -f ');
  });
});

describe('compiled files needed on the Gateway', () => {
  it('load only Node built-ins and the listed repository files', () => {
    const files = new Set<string>();
    const external = new Set<string>();
    const walk = (file: string): void => {
      if (files.has(file)) return;
      files.add(file);
      for (const match of readFileSync(file, 'utf8').matchAll(
        /require\("([^"]+)"\)/g,
      )) {
        const name = match[1] as string;
        if (name.startsWith('.')) {
          walk(join(dirname(file), name.endsWith('.js') ? name : `${name}.js`));
        } else if (!name.startsWith('node:')) {
          external.add(name);
        }
      }
    };
    for (const entry of ['front', 'session-main', 'record-main']) {
      walk(join(DIST, 'gw-shell', `${entry}.js`));
    }
    expect([...external]).toEqual([]);
    expect([...files].map((file) => relative(DIST, file)).sort()).toEqual([
      'certificates/certificate-profile.js',
      'certificates/ssh-certificate.js',
      'certificates/ssh-keygen.js',
      'certificates/ssh-public-key.js',
      'gw-shell/api-client.js',
      'gw-shell/auth-info.js',
      'gw-shell/ephemeral-key.js',
      'gw-shell/front.js',
      'gw-shell/record-main.js',
      'gw-shell/recorder.js',
      'gw-shell/session-main.js',
      'gw-shell/session-record.js',
      'gw-shell/session-runner.js',
      'gw-shell/shell-config.js',
      'gw-shell/ssh-args.js',
      'gw-shell/target.js',
      'sessions/session-config.js',
      'sessions/target-name.js',
    ]);
  });
});
