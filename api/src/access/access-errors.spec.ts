import {
  ArgumentsHost,
  BadRequestException,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import type { Response } from 'express';
import { AccessExceptionFilter, notFound } from './access-errors';
import { AccessOverloadedError } from './access-write-admission';

class FakeResponse {
  headersSent = false;
  headers: Record<string, string> = {};
  statusCode = 0;
  body: unknown;
  setHeader(name: string, value: string): void {
    this.headers[name] = value;
  }
  status(code: number): this {
    this.statusCode = code;
    return this;
  }
  json(body: unknown): this {
    this.body = body;
    return this;
  }
}

function host(response: FakeResponse): ArgumentsHost {
  return {
    switchToHttp: () => ({
      getResponse: () => response as unknown as Response,
    }),
  } as unknown as ArgumentsHost;
}

describe('AccessExceptionFilter', () => {
  let errors: string[];
  beforeEach(() => {
    errors = [];
    jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation((message: unknown) => {
        errors.push(String(message));
      });
  });
  afterEach(() => jest.restoreAllMocks());

  it('unexpected errors become a generic 503 with a sanitized alert', () => {
    const response = new FakeResponse();
    const secretish = Object.assign(
      new Error('relation "gateway.access_requests" SENTINEL_DB_DETAIL'),
      { code: '57014' },
    );
    new AccessExceptionFilter().catch(secretish, host(response));
    expect(response.statusCode).toBe(503);
    expect(response.body).toEqual({
      statusCode: 503,
      message: 'Service unavailable',
      error: 'Service Unavailable',
    });
    expect(response.headers['Cache-Control']).toBe('no-store');
    expect(errors).toEqual([
      'ACCESS UNAVAILABLE: request failed closed, no decision reported (cause=Error code=57014)',
    ]);
    expect(JSON.stringify(response.body)).not.toContain('SENTINEL');
  });

  it('HTTP errors keep their status and body; 401 adds WWW-Authenticate', () => {
    const r401 = new FakeResponse();
    new AccessExceptionFilter().catch(
      new UnauthorizedException('Authentication required'),
      host(r401),
    );
    expect(r401.statusCode).toBe(401);
    expect(r401.headers['WWW-Authenticate']).toBe('Bearer');

    const r404 = new FakeResponse();
    new AccessExceptionFilter().catch(notFound(), host(r404));
    expect(r404.statusCode).toBe(404);
    expect(r404.body).toEqual({
      statusCode: 404,
      message: 'Not found',
      error: 'Not Found',
    });

    const r400 = new FakeResponse();
    new AccessExceptionFilter().catch(
      new BadRequestException('Invalid request'),
      host(r400),
    );
    expect(r400.statusCode).toBe(400);
    expect(errors).toEqual([]);
  });

  it('overload: the same generic 503 body, Retry-After, a fixed warning and no error alert', () => {
    const warnings: string[] = [];
    jest
      .spyOn(Logger.prototype, 'warn')
      .mockImplementation((message: unknown) => {
        warnings.push(String(message));
      });
    const response = new FakeResponse();
    new AccessExceptionFilter().catch(
      new AccessOverloadedError(),
      host(response),
    );
    expect(response.statusCode).toBe(503);
    expect(response.body).toEqual({
      statusCode: 503,
      message: 'Service unavailable',
      error: 'Service Unavailable',
    });
    expect(response.headers['Retry-After']).toBe('1');
    expect(response.headers['Cache-Control']).toBe('no-store');
    expect(warnings).toEqual([
      'ACCESS OVERLOADED: decision refused before any transaction, capacity reached',
    ]);
    expect(errors).toEqual([]);
  });

  it('does nothing once headers were sent', () => {
    const response = new FakeResponse();
    response.headersSent = true;
    new AccessExceptionFilter().catch(new Error('x'), host(response));
    expect(response.statusCode).toBe(0);
  });
});
