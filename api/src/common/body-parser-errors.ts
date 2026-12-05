import { STATUS_CODES } from 'node:http';
import type { NextFunction, Request, Response } from 'express';

interface BodyErrorResponse {
  readonly status: number;
  readonly message: string;
}

/**
 * Client-caused request body errors raised by the body parsers, keyed by
 * their `type`. Each maps to a correct status and a fixed generic message,
 * so parser details and submitted content are never returned.
 */
const BODY_ERROR_RESPONSES: Readonly<Record<string, BodyErrorResponse>> =
  Object.freeze({
    'entity.parse.failed': {
      status: 400,
      message: 'Request body could not be parsed',
    },
    'request.aborted': {
      status: 400,
      message: 'Request body was not received completely',
    },
    'request.size.invalid': {
      status: 400,
      message: 'Request body size does not match Content-Length',
    },
    'entity.too.large': { status: 413, message: 'Request body is too large' },
    'parameters.too.many': {
      status: 413,
      message: 'Request body has too many parameters',
    },
    'charset.unsupported': {
      status: 415,
      message: 'Request body charset is not supported',
    },
    'encoding.unsupported': {
      status: 415,
      message: 'Request body encoding is not supported',
    },
  });

function classify(error: unknown): BodyErrorResponse | undefined {
  try {
    if (typeof error !== 'object' || error === null) {
      return undefined;
    }
    const type: unknown = (error as { type?: unknown }).type;
    return typeof type === 'string' && Object.hasOwn(BODY_ERROR_RESPONSES, type)
      ? BODY_ERROR_RESPONSES[type]
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Express error middleware placed directly after the body parsers.
 * Known client body errors get a generic response with the correct status;
 * everything else is passed on to NestJS (which answers unknown errors with
 * a generic 500).
 */
export function handleBodyParserError(
  error: unknown,
  _request: Request,
  response: Response,
  next: NextFunction,
): void {
  const known = classify(error);
  if (known === undefined || response.headersSent) {
    next(error);
    return;
  }
  response.status(known.status).json({
    statusCode: known.status,
    message: known.message,
    error: STATUS_CODES[known.status],
  });
}
