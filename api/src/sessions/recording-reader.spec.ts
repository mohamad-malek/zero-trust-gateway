import { createHash } from 'node:crypto';
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  MAX_FRAMES,
  RecordingReadError,
  parseCast,
  readRecording,
} from './recording-reader';

const ID = '0f9d3d7e-0b5e-4f3c-9d2a-1a2b3c4d5e6f';
const CAST =
  '{"version":2,"width":100,"height":30,"timestamp":1}\n' +
  '[0.5,"o","hello\\r\\n"]\n[1.25,"o","<script>x</script>"]\n';

describe('readRecording (verified playback)', () => {
  let dir: string;
  let file: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'zt-play-'));
    file = join(dir, `${ID}.cast`);
    writeFileSync(file, CAST);
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  type Input = Parameters<typeof readRecording>[0];
  const stored = (over: Partial<Input> = {}): Input => ({
    directory: dir,
    sessionId: ID,
    storedPath: file,
    storedSha256: createHash('sha256').update(CAST).digest('hex'),
    storedBytes: Buffer.byteLength(CAST),
    ...over,
  });

  const failure = async (input: Input): Promise<string> => {
    try {
      await readRecording(input);
    } catch (error: unknown) {
      expect(error).toBeInstanceOf(RecordingReadError);
      return (error as RecordingReadError).failure;
    }
    throw new Error('expected a failure');
  };

  it('returns timed frames of an intact recording, text untouched', async () => {
    const r = await readRecording(stored());
    expect(r).toEqual({
      width: 100,
      height: 30,
      durationMs: 1250,
      frames: [
        { t: 500, data: 'hello\r\n' },
        { t: 1250, data: '<script>x</script>' },
      ],
      truncatedForPlayback: false,
    });
  });

  it('refuses a modified file (same size or not) and returns nothing of it', async () => {
    writeFileSync(file, CAST.replace('hello', 'HELLO'));
    expect(await failure(stored())).toBe('integrity_mismatch');
    writeFileSync(file, `${CAST}[2,"o","x"]\n`);
    expect(await failure(stored())).toBe('integrity_mismatch');
  });

  it('never follows a stored path other than <dir>/<id>.cast, nor a symlink', async () => {
    expect(await failure(stored({ storedPath: '/etc/passwd' }))).toBe(
      'integrity_mismatch',
    );
    const real = join(dir, 'real.cast');
    writeFileSync(real, readFileSync(file));
    rmSync(file);
    symlinkSync(real, file);
    expect(await failure(stored())).toBe('unreadable');
  });

  it('distinguishes not recorded and missing', async () => {
    expect(await failure(stored({ storedSha256: null }))).toBe('not_recorded');
    rmSync(file);
    expect(await failure(stored())).toBe('missing');
  });

  it('bounds playback to MAX_FRAMES and says so', () => {
    const lines = ['{"version":2,"width":80,"height":24}'];
    for (let i = 0; i < MAX_FRAMES + 5; i += 1) lines.push(`[${i},"o","x"]`);
    const r = parseCast(lines.join('\n'));
    expect(r.frames).toHaveLength(MAX_FRAMES);
    expect(r.truncatedForPlayback).toBe(true);
    expect(r.durationMs).toBe((MAX_FRAMES + 4) * 1000);
  });

  it('rejects input events or malformed lines', () => {
    expect(() => parseCast('{"version":2}\n[0.1,"i","password"]\n')).toThrow(
      RecordingReadError,
    );
    expect(() => parseCast('not json')).toThrow(RecordingReadError);
  });
});
