/**
 * Session recording in asciicast v2 (one JSON header line, then one JSON
 * array per event: [seconds, "o", text]).
 *
 * What is recorded: ONLY the output the target sends back (what the user
 * sees, including the echo of what they type). Raw keystrokes ("i" events)
 * are NOT recorded: a password typed at a prompt with echo off would
 * otherwise be stored in clear text. A screen can still show secrets
 * (for example `cat` of a key file), so a recording is sensitive data:
 * the file is created 0640 in a directory that only the shell's service
 * account and the API's group can read.
 *
 * Integrity: a SHA-256 digest is computed over exactly the bytes written,
 * in the same order, and reported to the API when the session ends. The
 * API stores it (sessions.recording_sha256, and in the session.ended audit
 * event of the hash chain) and recomputes it before every playback.
 *
 * The file name is derived from the session id only (a UUID checked
 * here); nothing from the user or the target becomes part of a path. The
 * file is opened with O_CREAT|O_EXCL|O_NOFOLLOW so an existing file or a
 * planted symlink is never written through.
 *
 * A size limit bounds the disk use of one session; after it, output is
 * still relayed to the user but no longer recorded, and the recording is
 * marked truncated.
 */
import { createHash, type Hash } from 'node:crypto';
import {
  closeSync,
  constants,
  fsyncSync,
  ftruncateSync,
  openSync,
  writeSync,
} from 'node:fs';
import { join } from 'node:path';
import { StringDecoder } from 'node:string_decoder';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Default limit of one recording file (bytes). */
export const MAX_RECORDING_BYTES = 32 * 1024 * 1024;
/** Fixed terminal size in the header: resize is not forwarded yet. */
export const RECORDING_WIDTH = 80;
export const RECORDING_HEIGHT = 24;

export interface RecordingSummary {
  readonly sha256: string;
  readonly bytes: number;
  readonly events: number;
  readonly truncated: boolean;
}

export class RecordingError extends Error {
  constructor() {
    super('session recording could not be written');
    this.name = 'RecordingError';
  }
}

/** The recording file of a session: <dir>/<session id>.cast */
export function recordingFile(directory: string, sessionId: string): string {
  if (!UUID.test(sessionId)) {
    throw new RecordingError();
  }
  return join(directory, `${sessionId}.cast`);
}

export interface RecorderOptions {
  readonly directory: string;
  readonly sessionId: string;
  readonly term?: string;
  readonly maxBytes?: number;
  /** Test hook: monotonic milliseconds. */
  readonly now?: () => number;
  /** Test hook: wall clock seconds for the header. */
  readonly wallSeconds?: number;
}

export class SessionRecorder {
  private readonly fd: number;
  private readonly hash: Hash = createHash('sha256');
  private readonly decoder = new StringDecoder('utf8');
  private readonly startMs: number;
  private readonly now: () => number;
  private readonly maxBytes: number;
  private bytes = 0;
  private events = 0;
  private truncated = false;
  private playable = true;
  private closed: RecordingSummary | null = null;
  private finalized = false;

  constructor(options: RecorderOptions) {
    const file = recordingFile(options.directory, options.sessionId);
    this.now = options.now ?? (() => performance.now());
    this.maxBytes = options.maxBytes ?? MAX_RECORDING_BYTES;
    try {
      this.fd = openSync(
        file,
        constants.O_WRONLY |
          constants.O_CREAT |
          constants.O_EXCL |
          constants.O_NOFOLLOW,
        0o640,
      );
    } catch {
      throw new RecordingError();
    }
    this.startMs = this.now();
    const header = {
      version: 2,
      width: RECORDING_WIDTH,
      height: RECORDING_HEIGHT,
      timestamp: options.wallSeconds ?? Math.floor(Date.now() / 1000),
      env: { TERM: options.term ?? 'xterm' },
    };
    try {
      this.append(`${JSON.stringify(header)}\n`, true);
      fsyncSync(this.fd);
    } catch {
      closeSync(this.fd);
      throw new RecordingError();
    }
  }

  /** Records one chunk of output. A write failure stops the relay. */
  output(chunk: Buffer): void {
    if (this.finalized || this.truncated) return;
    const text = this.decoder.write(chunk);
    if (text.length === 0) return;
    const seconds = Math.max(0, (this.now() - this.startMs) / 1000);
    const line = `${JSON.stringify([Number(seconds.toFixed(6)), 'o', text])}\n`;
    this.append(line, false);
  }

  /** Flushes, syncs and closes the file. Idempotent. */
  close(): RecordingSummary {
    if (this.closed !== null) return this.closed;
    if (this.finalized) throw new RecordingError();
    this.finalized = true;
    const rest = this.decoder.end();
    try {
      if (rest.length > 0 && !this.truncated) {
        const seconds = Math.max(0, (this.now() - this.startMs) / 1000);
        try {
          this.append(
            `${JSON.stringify([Number(seconds.toFixed(6)), 'o', rest])}\n`,
            false,
          );
        } catch {
          // A complete prefix can still be saved after rolling back the write.
        }
      }
      if (!this.playable) throw new RecordingError();
      fsyncSync(this.fd);
    } catch {
      throw new RecordingError();
    } finally {
      closeSync(this.fd);
    }
    this.closed = {
      sha256: this.hash.digest('hex'),
      bytes: this.bytes,
      events: this.events,
      truncated: this.truncated,
    };
    return this.closed;
  }

  private append(text: string, header: boolean): void {
    const data = Buffer.from(text, 'utf8');
    if (!header && this.bytes + data.length > this.maxBytes) {
      this.truncated = true;
      return;
    }
    let offset = 0;
    try {
      while (offset < data.length) {
        const written = writeSync(this.fd, data, offset, data.length - offset);
        if (written === 0) throw new RecordingError();
        offset += written;
      }
    } catch {
      this.truncated = true;
      if (offset > 0) {
        try {
          ftruncateSync(this.fd, this.bytes);
        } catch {
          this.playable = false;
        }
      }
      throw new RecordingError();
    }
    this.hash.update(data);
    this.bytes += data.length;
    if (!header) this.events += 1;
  }
}
