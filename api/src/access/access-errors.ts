/**
 * Client-facing errors for the RBAC and access-request endpoints.
 *
 *   400 Invalid request          malformed body or id (values never echoed)
 *   401 Authentication required  missing/invalid token, or the account is no
 *                                longer usable (from the guard or at the
 *                                decision time)
 *   404 Not found                unknown server id; an access request that
 *                                does not exist OR belongs to someone else
 *                                (same body, so existence is not revealed)
 *   503 Service unavailable      database, audit or data-consistency failure,
 *                                an unknown COMMIT outcome (fail closed), or
 *                                decision capacity reached (overload; same
 *                                body, plus Retry-After: 1)
 *
 * HTTP exceptions keep their standard NestJS body. Any other error becomes
 * the generic 503 and a sanitized "ACCESS UNAVAILABLE" operator alert
 * (error class and code only); an overload refusal is logged as a fixed
 * "ACCESS OVERLOADED" warning instead. Every response is marked no-store.
 */
import {
  Catch,
  HttpException,
  Logger,
  NotFoundException,
  ServiceUnavailableException,
  type ArgumentsHost,
  type ExceptionFilter,
} from '@nestjs/common';
import type { Response } from 'express';
import { failureCause, setNoStore } from '../auth/auth-errors';
import { AccessOverloadedError } from './access-write-admission';

export const NOT_FOUND_MESSAGE = 'Not found';
export const ACCESS_UNAVAILABLE_MESSAGE = 'Service unavailable';
export const OVERLOAD_RETRY_AFTER_SECONDS = '1';

export function notFound(): NotFoundException {
  return new NotFoundException(NOT_FOUND_MESSAGE);
}

export function accessUnavailable(): ServiceUnavailableException {
  return new ServiceUnavailableException(ACCESS_UNAVAILABLE_MESSAGE);
}

@Catch()
export class AccessExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger('AccessExceptionFilter');

  catch(exception: unknown, host: ArgumentsHost): void {
    const response = host.switchToHttp().getResponse<Response>();
    if (response.headersSent) {
      return;
    }
    const known =
      exception instanceof HttpException ? exception : accessUnavailable();
    const overloaded = exception instanceof AccessOverloadedError;
    if (overloaded) {
      this.logger.warn(
        'ACCESS OVERLOADED: decision refused before any transaction, capacity reached',
      );
    } else if (known.getStatus() === 503) {
      const cause =
        exception instanceof HttpException ? exception.cause : exception;
      this.logger.error(
        `ACCESS UNAVAILABLE: request failed closed, no decision reported (cause=${cause === undefined ? 'unspecified' : failureCause(cause)})`,
      );
    }
    setNoStore(response);
    if (known.getStatus() === 401) {
      response.setHeader('WWW-Authenticate', 'Bearer');
    }
    if (overloaded) {
      response.setHeader('Retry-After', OVERLOAD_RETRY_AFTER_SECONDS);
    }
    response.status(known.getStatus()).json(known.getResponse());
  }
}
