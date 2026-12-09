/**
 * Reads one session recording for authorised playback.
 *
 * Path: ONLY <configured directory>/<session id>.cast, built here from the
 * validated session UUID. The stored recording_path must be exactly that
 * path (the database constraint and this check agree), so neither a
 * request nor a database value can point the API at another file.
 *
 * Integrity: the whole file is hashed and compared (constant time) with
 * the SHA-256 the gateway shell reported at session end, which is also in
 * the audited session.ended event. A mismatch or a size change refuses
 * playback; nothing of a modified file is returned.
 *
 * Bounds (dashboard contract): at most MAX_FRAMES output frames and at
 * most MAX_PAYLOAD_CHARS of frame text; a longer recording is returned
 * truncated and says so. The file is opened with O_NOFOLLOW and must be a
 * regular file no larger than MAX_FILE_BYTES.
 *
 * The text is terminal output (may contain escape sequences and anything
 * the target printed). Clients must render it as text in a terminal
 * emulator, never as HTML.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';

export const MAX_FILE_BYTES = 40 * 1024 * 1024;
export const MAX_FRAMES = 10_000;
/** About 2 MiB of JSON once quoted; checked on the decoded text. */
export const MAX_PAYLOAD_CHARS = 1_800_000;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type RecordingFailure =
  'not_recorded' | 'missing' | 'integrity_mismatch' | 'unreadable';

export class RecordingReadError extends Error {
  constructor(readonly failure: RecordingFailure) {
    super(`recording ${failure}`);
    this.name = 'RecordingReadError';
  }
}

export interface RecordingFrame {
  /** Milliseconds since the start of the session. */
  readonly t: number;
  readonly data: string;
}

export interface Recording {
  readonly width: number;
  readonly height: number;
  readonly durationMs: number;
  readonly frames: readonly RecordingFrame[];
  readonly truncatedForPlayback: boolean;
}

export function expectedRecordingPath(
  directory: string,
  sessionId: string,
): string {
  if (!UUID.test(sessionId)) {
    throw new RecordingReadError('not_recorded');
  }
  return `${directory}/${sessionId}.cast`;
}

/** Parses asciicast v2 text that already passed the integrity check. */
export function parseCast(text: string): Recording {
  const lines = text.split('\n');
  let header: unknown;
  try {
    header = JSON.parse(lines[0] ?? '');
  } catch {
    throw new RecordingReadError('unreadable');
  }
  if (
    typeof header !== 'object' ||
    header === null ||
    (header as { version?: unknown }).version !== 2
  ) {
    throw new RecordingReadError('unreadable');
  }
  const h = header as { width?: unknown; height?: unknown };
  const width =
    Number.isInteger(h.width) && (h.width as number) > 0
      ? (h.width as number)
      : 80;
  const height =
    Number.isInteger(h.height) && (h.height as number) > 0
      ? (h.height as number)
      : 24;
  const frames: RecordingFrame[] = [];
  let chars = 0;
  let truncated = false;
  let durationMs = 0;
  for (const line of lines.slice(1)) {
    if (line.length === 0) continue;
    let event: unknown;
    try {
      event = JSON.parse(line);
    } catch {
      throw new RecordingReadError('unreadable');
    }
    if (
      !Array.isArray(event) ||
      event.length !== 3 ||
      typeof event[0] !== 'number' ||
      !Number.isFinite(event[0]) ||
      event[0] < 0 ||
      event[1] !== 'o' ||
      typeof event[2] !== 'string'
    ) {
      throw new RecordingReadError('unreadable');
    }
    const t = Math.round(event[0] * 1000);
    durationMs = Math.max(durationMs, t);
    if (truncated) continue;
    if (
      frames.length >= MAX_FRAMES ||
      chars + event[2].length > MAX_PAYLOAD_CHARS
    ) {
      truncated = true;
      continue;
    }
    chars += event[2].length;
    frames.push({ t, data: event[2] });
  }
  return { width, height, durationMs, frames, truncatedForPlayback: truncated };
}

/** Reads, verifies and parses the recording of one session. */
export async function readRecording(input: {
  readonly directory: string;
  readonly sessionId: string;
  readonly storedPath: string | null;
  readonly storedSha256: string | null;
  readonly storedBytes: number | null;
}): Promise<Recording> {
  const expected = expectedRecordingPath(input.directory, input.sessionId);
  if (
    input.storedPath === null ||
    input.storedSha256 === null ||
    input.storedBytes === null ||
    !/^[0-9a-f]{64}$/.test(input.storedSha256)
  ) {
    throw new RecordingReadError('not_recorded');
  }
  if (input.storedPath !== expected) {
    // Never follow a stored path that is not the one this API builds.
    throw new RecordingReadError('integrity_mismatch');
  }
  let handle;
  try {
    handle = await open(expected, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error: unknown) {
    throw new RecordingReadError(
      (error as { code?: unknown }).code === 'ENOENT'
        ? 'missing'
        : 'unreadable',
    );
  }
  let data: Buffer;
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > MAX_FILE_BYTES) {
      throw new RecordingReadError('unreadable');
    }
    if (info.size !== input.storedBytes) {
      throw new RecordingReadError('integrity_mismatch');
    }
    data = await handle.readFile();
  } finally {
    await handle.close();
  }
  const digest = createHash('sha256').update(data).digest();
  const stored = Buffer.from(input.storedSha256, 'hex');
  if (data.length !== input.storedBytes || !timingSafeEqual(digest, stored)) {
    throw new RecordingReadError('integrity_mismatch');
  }
  return parseCast(data.toString('utf8'));
}
