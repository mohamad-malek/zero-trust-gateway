import {
  CommandCapture,
  ECHO_WAIT_MS,
  visibleText,
  type CapturedCommand,
} from './command-capture';

describe('CommandCapture (observed terminal input)', () => {
  let clock: number;
  let got: CapturedCommand[];
  let c: CommandCapture;
  beforeEach(() => {
    clock = 0;
    got = [];
    c = new CommandCapture(
      (x) => got.push(x),
      () => clock,
    );
  });
  const type = (s: string): void => c.input(Buffer.from(s));
  const show = (s: string): void => c.output(Buffer.from(s));

  it('reports a line typed character by character with its echo', () => {
    for (const ch of 'ls -la') {
      type(ch);
      show(ch);
    }
    clock = 40;
    type('\r');
    expect(got).toEqual([
      { seq: 1, text: 'ls -la', offsetMs: 40, edited: false },
    ]);
  });

  it('waits for an echo that arrives after Enter (paste, latency)', () => {
    type('uptime\r');
    expect(got).toEqual([]);
    show('uptime\r\n 10:00 up 1 day\r\n');
    expect(got.map((x) => x.text)).toEqual(['uptime']);
  });

  it('drops a line that is never echoed (password prompt) and never reports it', () => {
    show('[sudo] password for alice: ');
    type('hunter2-secret\r');
    clock = ECHO_WAIT_MS + 1;
    show('\r\n');
    type('whoami');
    show('whoami');
    type('\r');
    expect(got.map((x) => x.text)).toEqual(['whoami']);
    expect(JSON.stringify(got)).not.toContain('hunter2');
    expect(c.unechoedCount).toBe(1);
  });

  it('drops waiting lines at the end of the session', () => {
    type('secret\r');
    c.close();
    expect(got).toEqual([]);
    expect(c.unechoedCount).toBe(1);
  });

  it('follows backspace, Ctrl-U and Ctrl-C; marks history/tab as edited', () => {
    show('lx\x08s');
    type('lx\x7fs\r');
    show('\r\n');
    type('rm -rf /\x15echo ok\r');
    show('echo ok\r\n');
    type('abc\x03');
    type('\x1b[A\r');
    show('cat /etc/hostname');
    type('cat /etc/ho\tstname\r');
    show('cat /etc/hostname\r\n');
    expect(got.map((x) => [x.text, x.edited])).toEqual([
      ['ls', false],
      ['echo ok', false],
      ['cat /etc/hostname', true],
    ]);
  });

  it('applies a backspace echoed in a later chunk (character-at-a-time)', () => {
    for (const [i, o] of [
      ['c', 'c'],
      ['x', 'x'],
      ['\x7f', '\b \b'],
      ['d', 'd'],
    ] as const) {
      type(i);
      show(o);
    }
    type('\r');
    expect(got.map((x) => x.text)).toEqual(['cd']);
  });

  it('reduces output to printable text for the echo check', () => {
    expect(visibleText('\x1b[01;32mls\x1b[0m\r\n\x1b]0;title\x07x')).toBe(
      'lsx',
    );
  });
});
