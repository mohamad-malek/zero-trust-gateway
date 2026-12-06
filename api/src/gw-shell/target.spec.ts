import { parseTarget, UsageError, USAGE_MESSAGE } from './target';

describe('parseTarget (SSH_ORIGINAL_COMMAND)', () => {
  it.each(['web01', 'db01', 'files01', 'a', '0day', 'web-01'])(
    'accepts exactly one server name: %s',
    (name) => expect(parseTarget(name)).toBe(name),
  );

  it.each([
    undefined, // interactive login without a command
    '',
    'db01 ',
    ' db01',
    'db01\n',
    'db01;id',
    'db01 && id',
    'db01|id',
    '$(id)',
    '`id`',
    'db01 -o ProxyCommand=id',
    '-oProxyCommand=id',
    '-v',
    'DB01',
    'db_01',
    'db.01',
    '../../etc/passwd',
    '/bin/sh',
    "db01'",
    'db01"',
    'scp -t /tmp',
    'scp -f /etc/shadow',
    'internal-sftp',
    '/usr/lib/openssh/sftp-server',
    'rsync --server -vlogDtpr . /tmp',
    'a'.repeat(64),
    'db01\u0000',
    'dB01',
    'ｄｂ01',
  ])('refuses %p with the fixed usage message', (command) => {
    expect(() => parseTarget(command)).toThrow(UsageError);
    try {
      parseTarget(command);
    } catch (error: unknown) {
      expect((error as Error).message).toBe(USAGE_MESSAGE);
    }
  });
});
