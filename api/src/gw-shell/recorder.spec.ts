import { createHash } from 'node:crypto';
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RecordingError, SessionRecorder, recordingFile } from './recorder';

const ID = '5b6c7d8e-9f01-4a2b-8c3d-4e5f60718293';

describe('SessionRecorder (asciicast v2, output only)', () => {
  let dir: string;
  let clock: number;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'zt-rec-'));
    clock = 1_000;
  });
  afterEach(() => {
    jest.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  });

  const make = (maxBytes?: number): SessionRecorder =>
    new SessionRecorder({
      directory: dir,
      sessionId: ID,
      now: () => clock,
      wallSeconds: 1_796_800_000,
      ...(maxBytes !== undefined ? { maxBytes } : {}),
    });

  it('writes a header and timed output events, 0640, digest of exactly the file', () => {
    const r = make();
    clock = 1_500;
    r.output(Buffer.from('hello\r\n'));
    clock = 2_250;
    r.output(Buffer.from('$ '));
    const summary = r.close();
    const file = join(dir, `${ID}.cast`);
    const data = readFileSync(file);
    expect(statSync(file).mode & 0o777).toBe(0o640);
    expect(data.toString()).toBe(
      '{"version":2,"width":80,"height":24,"timestamp":1796800000,"env":{"TERM":"xterm"}}\n' +
        '[0.5,"o","hello\\r\\n"]\n[1.25,"o","$ "]\n',
    );
    expect(summary).toEqual({
      sha256: createHash('sha256').update(data).digest('hex'),
      bytes: data.length,
      events: 2,
      truncated: false,
    });
    expect(r.close()).toBe(summary); // idempotent
  });

  it('keeps a UTF-8 character split across chunks intact', () => {
    const r = make();
    const euro = Buffer.from('€', 'utf8');
    r.output(euro.subarray(0, 1));
    r.output(euro.subarray(1));
    r.close();
    expect(readFileSync(join(dir, `${ID}.cast`), 'utf8')).toContain('"€"');
  });

  it('stops recording at the size limit and marks it truncated', () => {
    const r = make(150);
    for (let i = 0; i < 20; i += 1) r.output(Buffer.from('xxxxxxxxxx'));
    const summary = r.close();
    expect(summary.truncated).toBe(true);
    expect(summary.bytes).toBeLessThanOrEqual(150);
    const data = readFileSync(join(dir, `${ID}.cast`));
    expect(summary.sha256).toBe(
      createHash('sha256').update(data).digest('hex'),
    );
  });

  it('refuses startup when the header cannot be written', () => {
    const fs = jest.requireActual<typeof import('node:fs')>('node:fs');
    jest.spyOn(fs, 'writeSync').mockImplementationOnce(() => {
      throw new Error('recording write failed');
    });
    expect(() => make()).toThrow(RecordingError);
  });

  it('rolls a short failed write back to the last complete frame', () => {
    const r = make();
    r.output(Buffer.from('previous complete frame'));
    const file = join(dir, ID + '.cast');
    const prefix = readFileSync(file);
    const fs = jest.requireActual<typeof import('node:fs')>('node:fs');
    const write = fs.writeSync;
    jest
      .spyOn(fs, 'writeSync')
      .mockImplementationOnce((fd) => write(fd, Buffer.from('partial frame')))
      .mockImplementationOnce(() => {
        throw new Error('recording write failed');
      });
    expect(() => r.output(Buffer.from('failed frame'))).toThrow(RecordingError);
    expect(r.close()).toEqual({
      sha256: createHash('sha256').update(prefix).digest('hex'),
      bytes: prefix.length,
      events: 1,
      truncated: true,
    });
    expect(readFileSync(file)).toEqual(prefix);
  });

  it('never overwrites an existing file and never follows a symlink', () => {
    writeFileSync(join(dir, `${ID}.cast`), 'old');
    expect(() => make()).toThrow(RecordingError);
    expect(readFileSync(join(dir, `${ID}.cast`), 'utf8')).toBe('old');
    rmSync(join(dir, `${ID}.cast`));
    symlinkSync(join(dir, 'elsewhere'), join(dir, `${ID}.cast`));
    expect(() => make()).toThrow(RecordingError);
  });

  it('builds names only from a canonical session UUID', () => {
    expect(recordingFile('/var/lib/gw/recordings', ID)).toBe(
      `/var/lib/gw/recordings/${ID}.cast`,
    );
    for (const bad of ['../x', `${ID}/..`, ID.toUpperCase(), '']) {
      expect(() => recordingFile(dir, bad)).toThrow(RecordingError);
    }
  });

  it('fails closed when the directory does not exist', () => {
    expect(
      () =>
        new SessionRecorder({ directory: join(dir, 'none'), sessionId: ID }),
    ).toThrow(RecordingError);
  });
});
