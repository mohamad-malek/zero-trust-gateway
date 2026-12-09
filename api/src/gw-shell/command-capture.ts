/**
 * Command capture from the terminal stream: OBSERVED INPUT, not proof of
 * execution.
 *
 * The gateway shell sees the bytes the user types and the bytes the target
 * prints. It does not see what the target's shell finally executes
 * (aliases, history recall, tab completion, scripts, a command typed into
 * an editor or a REPL all differ). So every captured line is reported as
 * "observed terminal input" (source PTY_INPUT); verified execution would
 * need a second source on the target (auditd execve), which is not part
 * of this component.
 *
 * Rules:
 *   - A line editor follows printable characters, Backspace/DEL (remove
 *     last), Ctrl-U (clear) and Ctrl-C (discard). Enter (CR or LF) submits.
 *   - Escape sequences (arrow keys, history), Tab and other control keys
 *     set `edited`: the submitted text may differ from what ran.
 *   - SECRET SAFETY: a line is reported only if its text is ECHOED by the
 *     target: in the output since the previous submission, or within
 *     ECHO_WAIT_MS after Enter (the echo of a fast or pasted line arrives
 *     after the Enter key). Input typed while the target's echo is off
 *     (password prompts: sudo, su, passwd, ssh) does not appear in the
 *     output, so it is dropped and never leaves this process. An empty
 *     edited line (for example history recall with arrow keys only) has no
 *     text and is not reported.
 *   - Lines are bounded (MAX_COMMAND_LENGTH) and contain printable
 *     characters only.
 *
 * Known gaps (reported, not hidden): commands run from history or tab
 * completion are partial or missing; input to programs that echo (an
 * editor, a REPL) is captured like shell input; a secret typed where the
 * target DOES echo it is captured (the same text is in the recording).
 */

export const MAX_COMMAND_LENGTH = 1_000;
/** How long a submitted line may wait for its echo. */
export const ECHO_WAIT_MS = 2_000;
/** How much recent output is kept for the echo check. */
const ECHO_WINDOW = 16 * 1024;
/** Lines waiting for their echo at the same time. */
const MAX_WAITING = 8;

export interface CapturedCommand {
  /** 1, 2, 3 ... per session (idempotent re-delivery). */
  readonly seq: number;
  readonly text: string;
  /** Milliseconds since the session started. */
  readonly offsetMs: number;
  /** Editing keys were used: the text may differ from what ran. */
  readonly edited: boolean;
}

// CSI ... final byte, OSC ... BEL/ST, other two-byte ESC sequences.
const ANSI =
  // eslint-disable-next-line no-control-regex
  /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR = /^[\x00-\x1f\x7f]$/;

/**
 * Terminal output reduced to printable text (for the echo check only).
 * Backspace deletes the previous character, as on the screen, so the echo
 * of a corrected line ("x", BS, " ", BS) reads as the corrected text.
 */
export function visibleText(text: string, before = ''): string {
  let out = before;
  for (const ch of text.replace(ANSI, '')) {
    if (ch === '\b') {
      out = [...out].slice(0, -1).join('');
    } else if (!CONTROL_CHAR.test(ch)) {
      out += ch;
    }
  }
  return out;
}

interface Waiting {
  readonly text: string;
  readonly offsetMs: number;
  readonly edited: boolean;
  readonly submittedAt: number;
  output: string;
}

export class CommandCapture {
  private line = '';
  private edited = false;
  private overflow = false;
  private inEscape = false;
  private echoed = '';
  private seq = 0;
  private dropped = 0;
  private waiting: Waiting[] = [];
  private readonly startMs: number;

  constructor(
    private readonly onCommand: (command: CapturedCommand) => void,
    private readonly now: () => number = () => performance.now(),
  ) {
    this.startMs = now();
  }

  /** Lines whose text was never echoed (never stored or sent). */
  get unechoedCount(): number {
    return this.dropped;
  }

  /** Target output: feeds the echo check. */
  output(chunk: Buffer): void {
    const raw = chunk.toString('utf8');
    this.echoed = visibleText(raw, this.echoed).slice(-ECHO_WINDOW);
    for (const entry of this.waiting) {
      entry.output = visibleText(raw, entry.output).slice(-ECHO_WINDOW);
    }
    this.settle(false);
  }

  /** User input: lines are reported through onCommand once echoed. */
  input(chunk: Buffer): void {
    for (const ch of chunk.toString('utf8')) {
      const code = ch.codePointAt(0) ?? 0;
      if (this.inEscape) {
        // CSI/SS3 sequences end with a letter or ~; stop at the first byte
        // in @..~ after the introducer.
        if (code >= 0x40 && code <= 0x7e && ch !== '[' && ch !== 'O') {
          this.inEscape = false;
        }
        continue;
      }
      if (ch === '\r' || ch === '\n') {
        this.submit();
        continue;
      }
      if (code === 0x1b) {
        this.inEscape = true;
        this.edited = true;
      } else if (code === 0x7f || code === 0x08) {
        this.line = [...this.line].slice(0, -1).join('');
      } else if (code === 0x15) {
        this.line = '';
      } else if (code === 0x03) {
        this.reset();
        this.echoed = '';
      } else if (code < 0x20) {
        this.edited = true;
      } else if (this.line.length < MAX_COMMAND_LENGTH) {
        this.line += ch;
      } else {
        this.overflow = true;
      }
    }
    this.settle(false);
  }

  /** End of session: lines still waiting for an echo are dropped. */
  close(): void {
    this.settle(true);
  }

  private submit(): void {
    const text = this.line.trim();
    const edited = this.edited || this.overflow;
    const output = this.echoed;
    this.reset();
    this.echoed = '';
    if (text.length === 0) return;
    if (this.waiting.length >= MAX_WAITING) {
      this.waiting.shift();
      this.dropped += 1;
    }
    const at = this.now();
    this.waiting.push({
      text,
      edited,
      output,
      submittedAt: at,
      offsetMs: Math.max(0, Math.round(at - this.startMs)),
    });
  }

  /** Reports echoed lines in order; drops expired ones. */
  private settle(final: boolean): void {
    const now = this.now();
    while (this.waiting.length > 0) {
      const first = this.waiting[0];
      if (first === undefined) break;
      if (first.output.includes(first.text)) {
        this.waiting.shift();
        this.seq += 1;
        this.onCommand({
          seq: this.seq,
          text: first.text,
          offsetMs: first.offsetMs,
          edited: first.edited,
        });
      } else if (final || now - first.submittedAt > ECHO_WAIT_MS) {
        // Possibly a secret at a no-echo prompt: dropped, never sent.
        this.waiting.shift();
        this.dropped += 1;
      } else {
        break;
      }
    }
  }

  private reset(): void {
    this.line = '';
    this.edited = false;
    this.overflow = false;
    this.inEscape = false;
  }
}
