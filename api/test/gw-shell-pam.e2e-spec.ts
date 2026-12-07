/**
 * The sshd PAM change: gw-shell/tools/check-sshd-pam and gw-pam, run for
 * real with /bin/sh on a temporary tree shaped like Ubuntu 24.04. The test
 * user stands in for root; systemd-run and systemctl are stubs. This is NOT a
 * real PAM stack (Gate G).
 */
import { spawn, spawnSync, type SpawnSyncReturns } from 'node:child_process';
import {
  appendFileSync,
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const TOOLS = join(__dirname, '..', '..', 'gw-shell', 'tools');
const UID = String(process.getuid?.() ?? -1);
const LOGINUID = 'session    required     pam_loginuid.so';
const HOOK =
  'session optional pam_exec.so quiet /opt/gw/libexec/gw-auth-record';
const SELINUX =
  'session [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so';

const STOCK: Record<string, string[]> = {
  'etc/pam.d/sshd': [
    '# PAM configuration for the Secure Shell service',
    '@include common-auth',
    'account    required     pam_nologin.so',
    '@include common-account',
    `${SELINUX} close`,
    LOGINUID,
    'session    optional     pam_keyinit.so force revoke',
    '@include common-session',
    'session    optional     pam_motd.so  motd=/run/motd.dynamic',
    'session    optional     pam_motd.so noupdate',
    'session    optional     pam_mail.so standard noenv # [1]',
    'session    required     pam_limits.so',
    'session    required     pam_env.so # [1]',
    'session    required     pam_env.so user_readenv=1 envfile=/etc/default/locale',
    `${SELINUX} open`,
    '@include common-password',
  ],
  'etc/pam.d/common-auth': [
    'auth [success=1 default=ignore] pam_unix.so nullok',
    'auth requisite pam_deny.so',
    'auth required pam_permit.so',
    'auth optional pam_cap.so',
  ],
  'etc/pam.d/common-account': [
    'account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so',
    'account requisite pam_deny.so',
  ],
  'etc/pam.d/common-session': [
    'session [default=1] pam_permit.so',
    'session optional pam_umask.so',
    'session required pam_unix.so',
    'session optional pam_systemd.so',
  ],
  'etc/pam.d/common-password': [
    'password [success=1 default=ignore] pam_unix.so obscure yescrypt',
  ],
  'etc/security/pam_env.conf': ['# VARIABLE [DEFAULT=[value]]'],
  'etc/environment': ['PATH="/usr/local/bin:/usr/bin:/bin"'],
  'etc/default/locale': ['LANG=en_US.UTF-8', 'LC_TIME="en_GB.UTF-8"'],
};

let root: string;

const path = (name: string): string => join(root, name);
const read = (name: string): string => readFileSync(path(name), 'utf8');
const SSHD = 'etc/pam.d/sshd';

function write(name: string, lines: string[], mode = 0o644): void {
  writeFileSync(path(name), `${lines.join('\n')}\n`);
  chmodSync(path(name), mode);
}

function add(name: string, line: string): void {
  appendFileSync(path(name), `${line}\n`);
}

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'zt-pam-')));
  for (const dir of [
    '',
    'etc',
    'etc/pam.d',
    'etc/security',
    'etc/default',
    'opt',
    'opt/gw',
    'opt/gw/libexec',
    'opt/gw/tools',
    'usr',
    'usr/bin',
    'var',
    'var/lib',
  ]) {
    mkdirSync(path(dir), { recursive: true });
    chmodSync(path(dir), 0o755);
  }
  for (const [name, lines] of Object.entries(STOCK)) write(name, lines);
  write('opt/gw/libexec/gw-auth-record', ['#!/bin/sh'], 0o755);
  for (const tool of ['gw-pam', 'check-sshd-pam']) {
    copyFileSync(join(TOOLS, tool), path(`opt/gw/tools/${tool}`));
    chmodSync(path(`opt/gw/tools/${tool}`), 0o755);
  }
  write(
    'usr/bin/systemd-run',
    [
      '#!/bin/sh',
      `echo "$@" >>'${root}/timer.log'`,
      `[ ! -e '${root}/timer-refuses' ]`,
    ],
    0o755,
  );
  write(
    'usr/bin/systemctl',
    ['#!/bin/sh', `echo "$@" >>'${root}/systemctl.log'`],
    0o755,
  );
});

afterEach(() => {
  chmodSync(path('etc/pam.d'), 0o755);
  rmSync(root, { recursive: true, force: true });
});

const check = (...options: string[]): SpawnSyncReturns<string> =>
  spawnSync(
    '/bin/sh',
    [path('opt/gw/tools/check-sshd-pam'), '--test-root', root, UID, ...options],
    { encoding: 'utf8', timeout: 20_000 },
  );

const pamArgs = (command: string[]): string[] => [
  path('opt/gw/tools/gw-pam'),
  '--test-root',
  root,
  UID,
  ...command,
];

const gwPam = (...command: string[]): SpawnSyncReturns<string> =>
  spawnSync('/bin/sh', pamArgs(command), { encoding: 'utf8', timeout: 20_000 });

const state = (): string =>
  existsSync(path('var/lib/gw-pam/state'))
    ? read('var/lib/gw-pam/state').trim()
    : 'none';

/** The reviewed, safe stack: the stock one with user_readenv=0. */
function safeStack(): void {
  write(
    SSHD,
    (STOCK[SSHD] as string[]).map((line) =>
      line.includes('pam_env.so')
        ? 'session required pam_env.so user_readenv=0 envfile=/etc/default/locale'
        : line,
    ),
  );
}

describe('check-sshd-pam', () => {
  it('rejects the stock stack for its two pam_env lines only', () => {
    const result = check();
    expect(result.status).toBe(1);
    const failures = result.stdout
      .split('\n')
      .filter((line) => line.startsWith('FAIL'));
    expect(failures).toHaveLength(3);
    expect(result.stdout).toContain('sshd:13: pam_env without user_readenv=0');
    expect(result.stdout).toContain(
      'sshd:14: pam_env option user_readenv=1 is not allowed',
    );
  });

  it('accepts the reviewed stack, with the hook only when it is asked for', () => {
    safeStack();
    expect(check().stdout).toBe('pam_env lines: 2, hook lines: 0\nPASS\n');
    expect(check('--require-hook').status).toBe(1);
  });

  it.each([
    ['a continued line', 'session required pam_env.so \\'],
    ['an upper-case type', 'Session required pam_unix.so'],
    ['a "-" type', '-session optional pam_systemd.so'],
    ['an include control', 'session include common-session'],
    ['a substack', 'session substack common-session'],
    ['another @include', '@include extra'],
    ['a module path', 'session required /tmp/pam_unix.so'],
    ['a bracketed argument', 'session required pam_unix.so [a=b]'],
    ['a quoted argument', 'session required pam_unix.so "x"'],
    ['a carriage return', 'session required pam_unix.so\r'],
    ['an unreviewed module', 'session optional pam_script.so'],
    ['another pam_exec', 'session optional pam_exec.so quiet /usr/bin/true'],
    ['pam_env enabled', 'session required pam_env.so user_readenv=1'],
    ['pam_env in auth', 'auth required pam_env.so user_readenv=1'],
    [
      'pam_env with both values',
      'session required pam_env.so user_readenv=0 user_readenv=1',
    ],
    [
      'a conffile override',
      'session required pam_env.so user_readenv=0 conffile=/tmp/env.conf',
    ],
    [
      'an envfile override',
      'session required pam_env.so user_readenv=0 envfile=/tmp/env',
    ],
    [
      'a user_envfile override',
      'session required pam_env.so user_readenv=0 user_envfile=.env',
    ],
  ])('rejects %s', (_name, line) => {
    safeStack();
    add(SSHD, line);
    expect(check().status).toBe(1);
  });

  it.each([
    ['pam_env in an included file', 'session required pam_env.so'],
    ['a nested include', '@include common-auth'],
    ['a hook line in an included file', HOOK],
  ])('rejects %s', (_name, line) => {
    safeStack();
    add('etc/pam.d/common-session', line);
    expect(check().status).toBe(1);
  });

  it('rejects a stack that would fall back to /etc/pam.d/other', () => {
    safeStack();
    write('etc/pam.d/common-password', ['# nothing']);
    expect(check().stdout).toContain('no password entry');
  });

  it.each([
    ['sshd'],
    ['common-auth'],
    ['common-account'],
    ['common-session'],
    ['common-password'],
  ])('rejects a missing %s', (name) => {
    safeStack();
    unlinkSync(path(`etc/pam.d/${name}`));
    expect(check().status).toBe(1);
  });

  it.each([
    ['etc/security/pam_env.conf', 'LD_PRELOAD DEFAULT=@{HOME}/x.so'],
    ['etc/environment', 'LD_PRELOAD=/tmp/x.so'],
    ['etc/default/locale', 'export NODE_OPTIONS=--require=/tmp/x.js'],
    ['etc/default/locale', 'LANG=C \\'],
  ])('rejects %s containing "%s"', (name, line) => {
    safeStack();
    add(name, line);
    expect(check().status).toBe(1);
  });

  it.each([
    'etc/pam.d/sshd',
    'etc/pam.d/common-session',
    'etc/security/pam_env.conf',
    'etc/environment',
    'etc/default/locale',
  ])('rejects %s when it is writable by others, or missing', (name) => {
    safeStack();
    chmodSync(path(name), 0o664);
    expect(check().status).toBe(1);
    unlinkSync(path(name));
    expect(check().status).toBe(1);
  });

  it('rejects a writable parent directory and a wrong owner', () => {
    safeStack();
    chmodSync(path('etc/default'), 0o775);
    expect(check().stdout).toContain('writable by group or others');
    chmodSync(path('etc/default'), 0o755);
    const other = spawnSync(
      '/bin/sh',
      [
        path('opt/gw/tools/check-sshd-pam'),
        '--test-root',
        root,
        String(Number(UID) + 1),
      ],
      { encoding: 'utf8', timeout: 20_000 },
    );
    expect(other.status).toBe(1);
    expect(other.stdout).toContain('is not owned by root');
  });

  it('follows a linked source and judges where it points', () => {
    safeStack();
    mkdirSync(path('etc/real'));
    chmodSync(path('etc/real'), 0o755);
    write('etc/real/locale', ['LANG=C']);
    unlinkSync(path('etc/default/locale'));
    symlinkSync(path('etc/real/locale'), path('etc/default/locale'));
    expect(check().status).toBe(0);
    chmodSync(path('etc/real'), 0o777);
    expect(check().status).toBe(1);
  });

  it('judges the directory of every link in a chain', () => {
    safeStack();
    for (const dir of ['etc/middle', 'etc/real']) {
      mkdirSync(path(dir));
      chmodSync(path(dir), 0o755);
    }
    write('etc/real/locale', ['LANG=C']);
    symlinkSync('../real/locale', path('etc/middle/locale'));
    unlinkSync(path('etc/default/locale'));
    symlinkSync(path('etc/middle/locale'), path('etc/default/locale'));
    expect(check().status).toBe(0);
    chmodSync(path('etc/middle'), 0o777);
    expect(check().status).toBe(1);
  });

  /** A directory passed only on the way through links is never inspected. */
  it('rejects a writable directory between two directory links', () => {
    safeStack();
    for (const dir of ['etc/real', 'etc/writable']) {
      mkdirSync(path(dir));
      chmodSync(path(dir), 0o755);
    }
    write('etc/real/locale', ['LANG=C']);
    // locale -> hop/locale, hop -> writable/mid, writable/mid -> real
    symlinkSync(path('etc/real'), path('etc/writable/mid'));
    chmodSync(path('etc/writable'), 0o777);
    symlinkSync(path('etc/writable/mid'), path('etc/hop'));
    unlinkSync(path('etc/default/locale'));
    symlinkSync(path('etc/hop/locale'), path('etc/default/locale'));
    const result = check();
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('is a link to a directory');
  });

  it.each(['etc/pam.d', 'etc/security', 'etc/default', 'etc'])(
    'rejects %s as a link, even to a protected directory',
    (name) => {
      safeStack();
      expect(check().status).toBe(0);
      renameSync(path(name), path(`${name}.real`));
      symlinkSync(path(`${name}.real`), path(name));
      const result = check();
      // Put the tree back for the shared cleanup.
      unlinkSync(path(name));
      renameSync(path(`${name}.real`), path(name));
      expect(result.status).toBe(1);
      expect(result.stdout).toContain('is a link to a directory');
    },
  );

  it('rejects a relative file link that passes through a directory link', () => {
    safeStack();
    mkdirSync(path('etc/real'));
    chmodSync(path('etc/real'), 0o755);
    write('etc/real/locale', ['LANG=C']);
    symlinkSync('real', path('etc/hop'));
    unlinkSync(path('etc/default/locale'));
    symlinkSync('../hop/locale', path('etc/default/locale'));
    expect(check().status).toBe(1);
  });

  it('ends on a relative --sshd path', () => {
    expect(check('--sshd', 'sshd').status).toBe(2);
  });

  /**
   * $(...) drops trailing newlines. A link through "w<newline>" must not be
   * checked as "w": the kernel follows the exact bytes.
   */
  it('rejects a link through a directory whose name ends in a newline', () => {
    safeStack();
    mkdirSync(path('etc/w'), { mode: 0o755 });
    chmodSync(path('etc/w'), 0o755);
    mkdirSync(path('etc/w\n'));
    chmodSync(path('etc/w\n'), 0o777);
    write('etc/w\n/locale', ['LANG=C']);
    unlinkSync(path('etc/default/locale'));
    symlinkSync('../w\n/locale', path('etc/default/locale'));
    const result = check();
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('newline');
  });

  it('rejects a link to a file whose name ends in a newline', () => {
    safeStack();
    mkdirSync(path('etc/real'));
    chmodSync(path('etc/real'), 0o755);
    write('etc/real/locale', ['LANG=C']);
    write('etc/real/locale\n', ['LANG=C'], 0o666);
    unlinkSync(path('etc/default/locale'));
    symlinkSync('../real/locale\n', path('etc/default/locale'));
    const result = check();
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('newline');
  });

  it('ends on a --sshd path with a newline', () => {
    safeStack();
    expect(check('--sshd', `${path(SSHD)}\n`).status).toBe(2);
  });

  it.each([['--sshd'], ['--test-root'], ['--unknown']])(
    'ends on the bad argument list "%s"',
    (option) => {
      const result = spawnSync(
        '/bin/sh',
        [path('opt/gw/tools/check-sshd-pam'), option],
        { encoding: 'utf8', timeout: 20_000 },
      );
      expect(result.status).toBe(2);
    },
  );

  describe('hook line', () => {
    function withHook(...lines: string[]): void {
      safeStack();
      write(
        SSHD,
        read(SSHD)
          .replace(LOGINUID, [LOGINUID, ...lines].join('\n'))
          .trimEnd()
          .split('\n'),
      );
    }

    it('is accepted directly after pam_loginuid.so', () => {
      withHook(HOOK);
      expect(check('--require-hook').stdout).toBe(
        'pam_env lines: 2, hook lines: 1\nPASS\n',
      );
    });

    it.each([
      ['elsewhere', ['session required pam_unix.so', HOOK]],
      ['twice', [HOOK, HOOK]],
      ['not optional', [HOOK.replace('optional', 'required')]],
      ['for open_session only', [HOOK.replace('quiet', 'type=open_session')]],
      ['with another option', [HOOK.replace('quiet', 'quiet seteuid')]],
    ])('is rejected %s', (_name, lines) => {
      withHook(...lines);
      expect(check('--require-hook').status).toBe(1);
    });

    it('is rejected if pam_env reads user files later (close_session)', () => {
      withHook(HOOK);
      add(SSHD, 'session required pam_env.so user_readenv=1');
      expect(check('--require-hook').status).toBe(1);
    });

    it('is rejected if a directory above the launcher is a link', () => {
      withHook(HOOK);
      renameSync(path('opt/gw/libexec'), path('opt/gw/libexec.real'));
      symlinkSync(path('opt/gw/libexec.real'), path('opt/gw/libexec'));
      const result = check('--require-hook');
      expect(result.status).toBe(1);
      expect(result.stdout).toContain('is a link to a directory');
    });

    it('is rejected without a protected, executable launcher', () => {
      withHook(HOOK);
      chmodSync(path('opt/gw/libexec/gw-auth-record'), 0o775);
      expect(check('--require-hook').status).toBe(1);
      chmodSync(path('opt/gw/libexec/gw-auth-record'), 0o644);
      expect(check('--require-hook').status).toBe(1);
      unlinkSync(path('opt/gw/libexec/gw-auth-record'));
      expect(check('--require-hook').status).toBe(1);
    });
  });
});

describe('gw-pam transaction', () => {
  const original = `${(STOCK[SSHD] as string[]).join('\n')}\n`;

  function activate(): string {
    const result = gwPam('activate');
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
    expect(state()).toBe('active');
    return read(SSHD);
  }

  const expectOriginal = (): void => {
    expect(read(SSHD)).toBe(original);
    expect(state()).toBe('rolled-back');
  };

  it('installs the safe settings and the hook together, after arming', () => {
    const active = activate();
    expect(active).toContain(`${LOGINUID}\n${HOOK}\n`);
    expect(active).toContain('pam_env.so user_readenv=0 # [1]');
    expect(active).toContain(
      'pam_env.so user_readenv=0 envfile=/etc/default/locale',
    );
    expect(active).not.toContain('user_readenv=1');
    expect(check('--require-hook').status).toBe(0);
    expect(read('timer.log')).toContain('--on-active=10min');
    expect(read('timer.log').trim().endsWith('rollback --timer')).toBe(true);
  });

  it('commit keeps it, and a late timer then does nothing', () => {
    const active = activate();
    expect(gwPam('commit').status).toBe(0);
    expect(state()).toBe('committed');
    expect(read('systemctl.log')).toContain('stop gw-pam-rollback.timer');
    expect(gwPam('rollback', '--timer').status).toBe(0);
    expect(read(SSHD)).toBe(active);
    expect(state()).toBe('committed');
    expect(gwPam('rollback').status).toBe(0);
    expectOriginal();
  });

  it('the timer restores the exact original, and commit is then refused', () => {
    activate();
    expect(gwPam('rollback', '--timer').status).toBe(0);
    expectOriginal();
    expect(gwPam('commit').status).toBe(1);
    expect(read(SSHD)).toBe(original);
  });

  it('a timer that fires during activation waits for the lock', () => {
    // The stub starts the rollback while activate still holds the lock and
    // gives it time to run before activate goes on.
    write(
      'usr/bin/systemd-run',
      [
        '#!/bin/sh',
        `( /bin/sh ${pamArgs(['rollback', '--timer']).join(' ')} >'${root}/timer.out' 2>&1`,
        `  echo $? >'${root}/timer.done' ) </dev/null >/dev/null 2>&1 &`,
        'sleep 1',
      ],
      0o755,
    );
    expect(gwPam('activate').status).toBe(0);
    const wait = spawnSync(
      '/bin/sh',
      ['-c', `while [ ! -s '${root}/timer.done' ]; do sleep 0.1; done`],
      { timeout: 20_000 },
    );
    expect(wait.status).toBe(0);
    expect(read('timer.done').trim()).toBe('0');
    expectOriginal();
  });

  it('concurrent commit and timer end in one consistent outcome', async () => {
    const run = (command: string[]): Promise<number | null> =>
      new Promise((resolve) => {
        spawn('/bin/sh', pamArgs(command), { stdio: 'ignore' }).on(
          'close',
          resolve,
        );
      });
    for (let i = 0; i < 4; i += 1) {
      const active = activate();
      const [commit, timer] = await Promise.all([
        run(['commit']),
        run(['rollback', '--timer']),
      ]);
      expect(timer).toBe(0);
      if (commit === 0) {
        expect(state()).toBe('committed');
        expect(read(SSHD)).toBe(active);
        expect(gwPam('rollback').status).toBe(0);
      }
      expectOriginal();
    }
  });

  it('a failed restore keeps the safe version and can be retried', () => {
    const active = activate();
    chmodSync(path('etc/pam.d'), 0o555);
    const failed = gwPam('rollback');
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain('ROLLBACK FAILED');
    expect(state()).toBe('failed');
    // Hook and user_readenv=0 stay together; nothing unsafe came back.
    expect(read(SSHD)).toBe(active);
    expect(gwPam('activate').status).toBe(1);
    expect(gwPam('commit').status).toBe(1);
    chmodSync(path('etc/pam.d'), 0o755);
    expect(gwPam('rollback').status).toBe(0);
    expectOriginal();
  });

  it('restores nothing while a hook line exists in another PAM file', () => {
    const active = activate();
    add('etc/pam.d/common-session', HOOK);
    const result = gwPam('rollback');
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('ROLLBACK FAILED');
    expect(read(SSHD)).toBe(active);
    expect(state()).toBe('failed');
  });

  it('only removes the hook from a file someone else changed', () => {
    activate();
    add(SSHD, '# edited by hand');
    const edited = read(SSHD);
    const result = gwPam('rollback');
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('differs from the saved original');
    expect(read(SSHD)).toBe(edited.replace(`${HOOK}\n`, ''));
    expect(read(SSHD)).not.toContain('user_readenv=1');
    expect(state()).toBe('failed');
  });

  it('recovers an activation that was interrupted', () => {
    activate();
    write('var/lib/gw-pam/state', ['activating']);
    writeFileSync(path('etc/pam.d/sshd.gw-new'), `${HOOK}\n`);
    expect(gwPam('rollback', '--timer').status).toBe(0);
    expectOriginal();
    expect(existsSync(path('etc/pam.d/sshd.gw-new'))).toBe(false);
  });

  it('changes nothing when the prepared stack is not acceptable', () => {
    add('etc/environment', 'LD_PRELOAD=/tmp/x.so');
    expect(gwPam('activate').status).toBe(1);
    expect(read(SSHD)).toBe(original);
    expect(state()).toBe('none');
    expect(existsSync(path('timer.log'))).toBe(false);
  });

  it('changes nothing when the rollback timer cannot be armed', () => {
    writeFileSync(path('timer-refuses'), '');
    expect(gwPam('activate').status).toBe(1);
    expectOriginal();
  });

  it('refuses a second activation and an existing hook line', () => {
    activate();
    expect(gwPam('activate').status).toBe(1);
    rmSync(path('var/lib/gw-pam'), { recursive: true });
    expect(gwPam('activate').stderr).toContain('already has a hook line');
  });

  it('has nothing to roll back before any activation', () => {
    expect(gwPam('rollback').stdout).toContain('nothing to roll back');
    expect(gwPam('commit').status).toBe(1);
    expect(read(SSHD)).toBe(original);
  });

  it('refuses to run from files that others can change', () => {
    chmodSync(path('opt/gw/tools/gw-pam'), 0o775);
    expect(gwPam('activate').status).toBe(1);
    expect(read(SSHD)).toBe(original);
  });
});
