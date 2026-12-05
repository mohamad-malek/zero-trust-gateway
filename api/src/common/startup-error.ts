import {
  CONFIG_ERROR_MESSAGES,
  ConfigValidationError,
} from '../config/app-config';

/** Used whenever an error is not on an allowlist. */
export const GENERIC_STARTUP_FAILURE = 'Startup failed (details withheld)';

/**
 * System error codes that may appear in startup logs, each mapped to a
 * fixed operational message. Any other code is reported generically.
 */
const SYSTEM_ERROR_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  EADDRINUSE: 'port is already in use',
  EACCES: 'permission denied when binding the port',
  EADDRNOTAVAIL: 'bind address is not available on this host',
});

function lookup(
  table: Readonly<Record<string, string>>,
  key: unknown,
): string | undefined {
  return typeof key === 'string' && Object.hasOwn(table, key)
    ? table[key]
    : undefined;
}

/**
 * Returns a safe, one-line description of a startup failure for the log.
 *
 * Only fixed text is returned: allowlisted configuration messages,
 * allowlisted system error codes, or a generic fallback. The error's own
 * name, message, code text, paths and stack are never copied into the
 * output, and hostile objects (throwing getters, proxies) cannot make
 * this function throw.
 */
export function describeStartupError(error: unknown): string {
  try {
    if (error instanceof ConfigValidationError) {
      const message = lookup(CONFIG_ERROR_MESSAGES, error.setting);
      return message !== undefined
        ? `Invalid configuration: ${message}`
        : GENERIC_STARTUP_FAILURE;
    }
    if (typeof error === 'object' && error !== null) {
      const message = lookup(
        SYSTEM_ERROR_MESSAGES,
        (error as { code?: unknown }).code,
      );
      if (message !== undefined) {
        return `Startup failed: ${message}`;
      }
    }
  } catch {
    // Fall through to the generic message.
  }
  return GENERIC_STARTUP_FAILURE;
}
