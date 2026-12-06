import {
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  chmodSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEFAULT_SHELL_CONFIG,
  isCleanPath,
  loadShellConfig,
  parseShellConfig,
  readToken,
  ShellConfigError,
} from './shell-config';

const uid = process.getuid?.() ?? -1;
const TOKEN = 'k'.repeat(48);

describe('gateway shell configuration', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'zt-shellcfg-'));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  function file(name: string, content: string, mode = 0o600): string {
    const path = join(dir, name);
    writeFileSync(path, content);
    chmodSync(path, mode);
    return path;
  }

  describe('settings file', () => {
    it('uses the defaults when the file is missing', () => {
      expect(loadShellConfig(join(dir, 'none.json'), uid)).toEqual(
        DEFAULT_SHELL_CONFIG,
      );
    });

    it('reads allowed keys from a file owned by the expected user', () => {
      const path = file(
        'c.json',
        JSON.stringify({ apiPort: 3100, runtimeDir: '/run/gw-x' }),
        0o644,
      );
      const config = loadShellConfig(path, uid);
      expect(config.apiPort).toBe(3100);
      expect(config.runtimeDir).toBe('/run/gw-x');
      expect(config.tokenFile).toBe(DEFAULT_SHELL_CONFIG.tokenFile);
      expect(config.sshPath).toBe('/usr/bin/ssh');
    });

    it('refuses a file of another owner or one that others can write', () => {
      const path = file('c.json', '{}', 0o644);
      expect(() => loadShellConfig(path, uid + 1)).toThrow(ShellConfigError);
      const writable = file('w.json', '{}', 0o666);
      expect(() => loadShellConfig(writable, uid)).toThrow(ShellConfigError);
    });

    it('refuses a symbolic link, bad JSON and unknown keys', () => {
      const real = file('real.json', '{}');
      const link = join(dir, 'link.json');
      symlinkSync(real, link);
      expect(() => loadShellConfig(link, uid)).toThrow(ShellConfigError);
      expect(() => loadShellConfig(file('bad.json', '{'), uid)).toThrow(
        ShellConfigError,
      );
      expect(() =>
        loadShellConfig(file('u.json', '{"sshPath":"/tmp/evil"}'), uid),
      ).toThrow(ShellConfigError);
    });

    it.each([
      { apiPort: 0 },
      { apiPort: 70000 },
      { apiPort: '3000' },
      { apiPort: 3000.5 },
      { tokenFile: 'relative' },
      { tokenFile: '/etc/gw/../passwd' },
      { knownHostsFile: '/etc/gw/a b' },
      { runtimeDir: '/run/gw/' },
      { runtimeDir: '/run/gw\n' },
      [],
      null,
    ])('refuses %j', (value) => {
      expect(() => parseShellConfig(value)).toThrow(ShellConfigError);
    });

    it('isCleanPath accepts only normalised absolute paths', () => {
      expect(isCleanPath('/etc/gw/known_hosts')).toBe(true);
      for (const p of ['a', '/', '/a/', '/a//b', '/a/./b', '/a b', 5]) {
        expect(isCleanPath(p)).toBe(false);
      }
    });
  });

  describe('service token file', () => {
    it('reads a private token owned by this user', () => {
      expect(readToken(file('t', `${TOKEN}\n`, 0o400), uid)).toBe(TOKEN);
      expect(readToken(file('t2', TOKEN, 0o600), uid)).toBe(TOKEN);
    });

    it('refuses a token anyone else can read, or of another owner', () => {
      for (const mode of [0o640, 0o604, 0o644, 0o660]) {
        expect(() => readToken(file(`m${mode}`, TOKEN, mode), uid)).toThrow(
          ShellConfigError,
        );
      }
      expect(() => readToken(file('o', TOKEN, 0o400), uid + 1)).toThrow(
        ShellConfigError,
      );
    });

    it('refuses a short, spaced or oversized token, a link and a missing file', () => {
      expect(() => readToken(file('s', 'short', 0o400), uid)).toThrow(
        ShellConfigError,
      );
      expect(() =>
        readToken(file('sp', `${TOKEN} ${TOKEN}`, 0o400), uid),
      ).toThrow(ShellConfigError);
      expect(() =>
        readToken(file('big', 'x'.repeat(2000), 0o400), uid),
      ).toThrow(ShellConfigError);
      const real = file('r', TOKEN, 0o400);
      const link = join(dir, 'l');
      symlinkSync(real, link);
      expect(() => readToken(link, uid)).toThrow(ShellConfigError);
      expect(() => readToken(join(dir, 'missing'), uid)).toThrow(
        ShellConfigError,
      );
    });

    it('error messages never contain the token', () => {
      try {
        readToken(file('x', `${TOKEN}`, 0o644), uid);
      } catch (error: unknown) {
        expect((error as Error).message).not.toContain(TOKEN);
      }
    });
  });
});
