/**
 * Fixed client-facing errors for authentication.
 *
 * Every authentication failure gets the same 401 body, whatever the reason
 * (unknown user, wrong password, wrong code, locked, not provisioned...),
 * so responses do not reveal which accounts exist or why an attempt
 * failed. The reason is recorded only in the audit log.
 */
import {
  Catch,
  HttpException,
  Logger,
  HttpStatus,
  ServiceUnavailableException,
  UnauthorizedException,
  type ArgumentsHost,
  type ExceptionFilter,
} from '@nestjs/common';
import type { Response } from 'express';

export const AUTH_FAILED_MESSAGE = 'Authentication failed';
export const AUTH_REQUIRED_MESSAGE = 'Authentication required';
export const AUTH_UNAVAILABLE_MESSAGE = 'Authentication service unavailable';
export const TOO_MANY_REQUESTS_MESSAGE = 'Too many requests';

export function authFailed(): UnauthorizedException {
  return new UnauthorizedException(AUTH_FAILED_MESSAGE);
}

export function authRequired(): UnauthorizedException {
  return new UnauthorizedException(AUTH_REQUIRED_MESSAGE);
}

/** `cause` is kept for the operator alert only; it is never sent. */
export function authUnavailable(cause?: unknown): ServiceUnavailableException {
  // The description must be given with options, or the body loses its
  // standard "error" field.
  return new ServiceUnavailableException(
    AUTH_UNAVAILABLE_MESSAGE,
    cause === undefined
      ? undefined
      : { cause, description: 'Service Unavailable' },
  );
}

/**
 * Sanitized description of why a request failed closed: the error class
 * name and, if present, a short code (SQLSTATE, driver or Prisma code).
 * Never a message, value or stack.
 */
export function failureCause(error: unknown): string {
  const name = error instanceof Error ? error.name : typeof error;
  const raw = (error as { code?: unknown } | null)?.code;
  const code =
    typeof raw === 'string' && /^[A-Za-z0-9_]{1,16}$/.test(raw) ? raw : null;
  return code === null ? name : `${name} code=${code}`;
}

export function tooManyRequests(): HttpException {
  return new HttpException(
    {
      statusCode: HttpStatus.TOO_MANY_REQUESTS,
      message: TOO_MANY_REQUESTS_MESSAGE,
      error: 'Too Many Requests',
    },
    HttpStatus.TOO_MANY_REQUESTS,
  );
}

/** Response headers for anything carrying credentials or user data. */
export function setNoStore(response: Response): void {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Pragma', 'no-cache');
}

/**
 * For the authentication controllers: HTTP exceptions keep their standard
 * NestJS body; any other error (database or directory failure, programming
 * error) becomes a generic 503, so the request fails closed without
 * details. Every response is marked no-store.
 */
@Catch()
export class AuthExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger('AuthExceptionFilter');

  catch(exception: unknown, host: ArgumentsHost): void {
    const response = host.switchToHttp().getResponse<Response>();
    if (response.headersSent) {
      return;
    }
    const known =
      exception instanceof HttpException ? exception : authUnavailable();
    if (known.getStatus() === 503) {
      // Operator alert for every fail-closed request (database or directory
      // outage, pending audit delivery...). Sanitized: class and code only.
      const cause =
        exception instanceof HttpException ? exception.cause : exception;
      this.logger.error(
        `AUTH UNAVAILABLE: request failed closed, no credential issued (cause=${cause === undefined ? 'unspecified' : failureCause(cause)})`,
      );
    }
    setNoStore(response);
    if (known.getStatus() === 401) {
      response.setHeader('WWW-Authenticate', 'Bearer');
    }
    response.status(known.getStatus()).json(known.getResponse());
  }
}
