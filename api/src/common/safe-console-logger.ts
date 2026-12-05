import { ConsoleLogger } from '@nestjs/common';

/** Printed in place of any error-level message that did not come from safeError(). */
export const WITHHELD_ERROR_MESSAGE = 'Internal error (details withheld)';

/** Logger contexts are class-like names; anything else is dropped. */
const CONTEXT_PATTERN = /^[A-Za-z][A-Za-z0-9]{0,63}$/;

function safeContext(optionalParams: readonly unknown[]): string | undefined {
  const last = optionalParams[optionalParams.length - 1];
  return typeof last === 'string' && CONTEXT_PATTERN.test(last)
    ? last
    : undefined;
}

/**
 * Console logger that never prints error details.
 *
 * Error and fatal messages, including those written by NestJS itself
 * during startup and request handling, are replaced by a fixed text. Their
 * message, error objects and stack traces are dropped. Only messages
 * passed to safeError(), which the application builds from fixed text,
 * are printed as given. Other log levels are unchanged.
 */
export class SafeConsoleLogger extends ConsoleLogger {
  override error(_message: unknown, ...optionalParams: unknown[]): void {
    this.printWithheld('error', optionalParams);
  }

  override fatal(_message: unknown, ...optionalParams: unknown[]): void {
    this.printWithheld('fatal', optionalParams);
  }

  /** Prints an application-built message that is known to be safe. */
  safeError(message: string, context: string): void {
    super.error(message, context);
  }

  private printWithheld(
    level: 'error' | 'fatal',
    optionalParams: readonly unknown[],
  ): void {
    const context = safeContext(optionalParams);
    if (level === 'fatal') {
      if (context === undefined) {
        super.fatal(WITHHELD_ERROR_MESSAGE);
      } else {
        super.fatal(WITHHELD_ERROR_MESSAGE, context);
      }
    } else if (context === undefined) {
      super.error(WITHHELD_ERROR_MESSAGE);
    } else {
      super.error(WITHHELD_ERROR_MESSAGE, context);
    }
  }
}
