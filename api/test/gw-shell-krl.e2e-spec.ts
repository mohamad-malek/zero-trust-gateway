/**
 * KRL initialization (gw-shell/tools/init-krl) and the documented restore of
 * manual revocations (api/README.md), with the real ssh-keygen in a temporary
 * directory. No existing KRL or CA is touched.
 */
import { spawn, spawnSync, type SpawnSyncReturns } from 'node:child_process';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const REPO = join(__dirname, '..', '..');
const INIT = join(REPO, 'gw-shell', 'tools', 'init-krl');
const KEYGEN = '/usr/bin/ssh-keygen';
const UID = String(process.getuid?.() ?? -1);
const GWAPI_LOOKUP = 'gwapi=$(id -u gwapi 2>/dev/null)';

let fixtures: string;
/** A test-only copy of the script in which the test user is gwapi. */
let ARGS: string[];

/**
 * A copy of the shipped script with its identity lines replaced. The shipped
 * script has no test option; the substitution exists only here.
 */
function fixture(name: string, euid: string | null, gwapi: string): string {
  let text = readFileSync(INIT, 'utf8');
  expect(text).toContain(`${GWAPI_LOOKUP} ||`);
  expect(text).toContain('euid=$(id -u)\n');
  text = text.replace(GWAPI_LOOKUP, `gwapi=${gwapi}`);
  if (euid !== null) text = text.replace('euid=$(id -u)\n', `euid=${euid}\n`);
  const file = join(fixtures, name);
  writeFileSync(file, text);
  return file;
}

beforeAll(() => {
  fixtures = mkdtempSync(join(tmpdir(), 'zt-krl-fixture-'));
  ARGS = [fixture('as-gwapi', null, UID)];
});

afterAll(() => {
  rmSync(fixtures, { recursive: true, force: true });
});

let work: string;
let dir: string;
let krl: string;
let ca: string;

beforeEach(() => {
  work = mkdtempSync(join(tmpdir(), 'zt-krl-init-'));
  dir = join(work, 'krl');
  mkdirSync(dir);
  krl = join(dir, 'revoked_keys');
  const key = join(work, 'ca');
  expect(
    spawnSync(KEYGEN, ['-q', '-t', 'ed25519', '-N', '', '-f', key]).status,
  ).toBe(0);
  ca = `${key}.pub`;
});

afterEach(() => {
  rmSync(work, { recursive: true, force: true });
});

const init = (keygen = KEYGEN): SpawnSyncReturns<string> =>
  spawnSync('/bin/sh', [...ARGS, krl, ca, keygen], {
    encoding: 'utf8',
    timeout: 20_000,
  });

const listing = (): string => {
  const result = spawnSync(KEYGEN, ['-Q', '-l', '-f', krl], {
    encoding: 'utf8',
  });
  expect(result.status).toBe(0);
  return result.stdout;
};

describe('init-krl', () => {
  it('publishes a valid empty KRL and leaves no temporary file', () => {
    const result = init();
    expect(result.status).toBe(0);
    expect(statSync(krl).mode & 0o777).toBe(0o644);
    expect(listing()).not.toContain('serial');
    expect(readdirSync(dir)).toEqual(['revoked_keys']);
  });

  it('leaves an existing KRL byte for byte', () => {
    writeFileSync(krl, 'existing revocations');
    expect(init().status).toBe(1);
    expect(readFileSync(krl, 'utf8')).toBe('existing revocations');
    expect(readdirSync(dir)).toEqual(['revoked_keys']);
  });

  it('refuses a dangling link and a directory at the destination', () => {
    symlinkSync(join(work, 'elsewhere'), krl);
    expect(init().status).toBe(1);
    expect(lstatSync(krl).isSymbolicLink()).toBe(true);
    expect(readdirSync(work)).not.toContain('elsewhere');
    rmSync(krl);
    mkdirSync(krl);
    expect(init().status).toBe(1);
    expect(readdirSync(krl)).toEqual([]);
  });

  it('does not overwrite a destination created while it was preparing', () => {
    const racing = join(work, 'keygen');
    writeFileSync(
      racing,
      `#!/bin/sh
${KEYGEN} "$@" || exit 1
[ "$1" != -k ] || printf 'created by someone else' >'${krl}'
`,
    );
    chmodSync(racing, 0o755);
    const result = init(racing);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('already exists');
    expect(readFileSync(krl, 'utf8')).toBe('created by someone else');
    expect(readdirSync(dir)).toEqual(['revoked_keys']);
  });

  it('lets exactly one of several concurrent runs publish', async () => {
    const run = (): Promise<number | null> =>
      new Promise((resolve) => {
        spawn('/bin/sh', [...ARGS, krl, ca], { stdio: 'ignore' }).on(
          'close',
          resolve,
        );
      });
    const codes = await Promise.all([run(), run(), run(), run()]);
    expect(codes.filter((code) => code === 0)).toHaveLength(1);
    expect(readdirSync(dir)).toEqual(['revoked_keys']);
    listing();
  });
});

describe('init-krl runs only as the API service user', () => {
  /** A keygen that records that it ran. */
  function tracingKeygen(): string {
    const tool = join(work, 'keygen');
    writeFileSync(
      tool,
      `#!/bin/sh\ntouch '${work}/keygen-ran'\nexec ${KEYGEN} "$@"\n`,
    );
    chmodSync(tool, 0o755);
    return tool;
  }

  const run = (args: string[]): SpawnSyncReturns<string> =>
    spawnSync('/bin/sh', args, { encoding: 'utf8', timeout: 20_000 });

  function expectUntouched(result: SpawnSyncReturns<string>): void {
    expect(result.status).toBe(1);
    expect(readdirSync(dir)).toEqual([]);
    expect(readdirSync(work)).not.toContain('keygen-ran');
  }

  /** The test cannot run as UID 0, so a copy of the script is told it is. */
  it.each([
    ['gwapi is another account', UID],
    ['gwapi is root too', '0'],
  ])('refuses root before touching anything (%s)', (_name, gwapi) => {
    const asRoot = fixture('as-root', '0', gwapi);
    const result = run([asRoot, krl, ca, tracingKeygen()]);
    expectUntouched(result);
    expect(result.stderr).toContain('must not run as root');
  });

  it('refuses a user other than gwapi before touching anything', () => {
    const other = fixture('as-other', null, String(Number(UID) + 1));
    const result = run([other, krl, ca, tracingKeygen()]);
    expectUntouched(result);
    expect(result.stderr).toContain('must run as gwapi');
  });

  it('the shipped script resolves gwapi itself', () => {
    // No gwapi account exists on a development or CI machine.
    const result = run([INIT, krl, ca, tracingKeygen()]);
    expectUntouched(result);
    expect(result.stderr).toMatch(/no gwapi account|must run as gwapi/);
  });

  it('the shipped script has no test or identity option', () => {
    const text = readFileSync(INIT, 'utf8');
    expect(text).not.toMatch(/test-user|--test/);
    expect(text.match(/\$\(id -u[^)]*\)/g)).toEqual([
      '$(id -u)',
      '$(id -u gwapi 2>/dev/null)',
    ]);
  });

  it.each([
    ['the removed test option', () => ['--test-user', UID, krl, ca]],
    ['one argument', () => [krl]],
    ['four arguments', () => [krl, ca, KEYGEN, 'extra']],
    ['an option', () => ['-f', krl, ca]],
    ['an empty argument', () => [krl, '', KEYGEN]],
  ])('refuses %s before touching anything', (_name, args) => {
    const result = run([ARGS[0] as string, ...args()]);
    expect(result.status).toBe(2);
    expect(readdirSync(dir)).toEqual([]);
  });

  it('never changes ownership or privileges', () => {
    expect(readFileSync(INIT, 'utf8')).not.toMatch(/^\s*(chown|chgrp|sudo) /m);
  });
});

describe('KRL recovery: manual revocations', () => {
  const README = readFileSync(join(REPO, 'api', 'README.md'), 'utf8');
  const recovery = README.slice(README.indexOf('**KRL recovery'));

  it('are restored and verified before user SSH is re-enabled', () => {
    const restore = recovery.indexOf('**Restore the manual revocations**');
    const enable = recovery.indexOf('**Re-enable user SSH only after');
    const lift = recovery.indexOf('lift the step 1 isolation');
    expect(restore).toBeGreaterThan(0);
    expect(enable).toBeGreaterThan(restore);
    expect(lift).toBeGreaterThan(enable);
    expect(recovery).not.toContain('Re-add by hand any KRL entries');
  });

  it('are added by the documented command, keeping existing entries', () => {
    const block = /```sh\n( *krl=[\s\S]*?)```/.exec(recovery)?.[1];
    expect(block).toBeDefined();
    expect(init().status).toBe(0);
    const spec = join(work, 'spec');
    writeFileSync(join(work, 'first'), 'serial: 111\n');
    expect(
      spawnSync(KEYGEN, ['-k', '-u', '-f', krl, '-s', ca, join(work, 'first')])
        .status,
    ).toBe(0);
    writeFileSync(spec, 'serial: 222\n');
    const script = (block as string)
      .replace(/krl=\S+/, `krl=${krl}`)
      .replace(/ca=\S+/, `ca=${ca}`)
      .replace(/spec=\S+/, `spec=${spec}`)
      .replaceAll('sudo -u gwapi ', '');
    const result = spawnSync('/bin/sh', ['-e', '-c', script], {
      encoding: 'utf8',
      timeout: 20_000,
    });
    expect(result.status).toBe(0);
    expect(listing()).toContain('serial: 111');
    expect(listing()).toContain('serial: 222');
    expect(readdirSync(dir).sort()).toEqual([
      'revoked_keys',
      'revoked_keys.lock',
    ]);
  });
});
