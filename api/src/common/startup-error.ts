import {
  AUTH_CONFIG_ERROR_MESSAGES,
  AuthConfigError,
} from '../auth/auth-config';
import {
  CERTIFICATE_CONFIG_ERROR_MESSAGES,
  CertificateConfigError,
} from '../certificates/certificate-config';
import {
  SESSION_CONFIG_ERROR_MESSAGES,
  SessionConfigError,
} from '../sessions/session-config';
import {
  CONFIG_ERROR_MESSAGES,
  ConfigValidationError,
} from '../config/app-config';
import {
  DATABASE_CONFIG_ERROR_MESSAGES,
  DatabaseConfigError,
} from '../database/database-config';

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
 * Only fixed text is returned: allowlisted configuration messages (API,
 * database, authentication, SSH certificate and gateway session settings),
 * allowlisted system error codes, or a generic fallback. The error's own
 * name, message, code text, paths and stack are never copied into the
 * output, and hostile objects (throwing getters, proxies) cannot make
 * this function throw.
 */
export function describeStartupError(error: unknown): string {
  try {
    // Each configuration error maps its setting name to a fixed message;
    // the supplied value is never part of the output.
    const message =
      error instanceof ConfigValidationError
        ? lookup(CONFIG_ERROR_MESSAGES, error.setting)
        : error instanceof DatabaseConfigError
          ? lookup(DATABASE_CONFIG_ERROR_MESSAGES, error.setting)
          : error instanceof AuthConfigError
            ? lookup(AUTH_CONFIG_ERROR_MESSAGES, error.setting)
            : error instanceof CertificateConfigError
              ? lookup(CERTIFICATE_CONFIG_ERROR_MESSAGES, error.setting)
              : error instanceof SessionConfigError
                ? lookup(SESSION_CONFIG_ERROR_MESSAGES, error.setting)
                : undefined;
    if (
      error instanceof ConfigValidationError ||
      error instanceof DatabaseConfigError ||
      error instanceof AuthConfigError ||
      error instanceof CertificateConfigError ||
      error instanceof SessionConfigError
    ) {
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
