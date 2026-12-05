import {
  BadRequestException,
  Logger,
  type ArgumentsHost,
} from '@nestjs/common';
import {
  AuthExceptionFilter,
  authFailed,
  authUnavailable,
  failureCause,
} from './auth-errors';

function fakeHost(): {
  host: ArgumentsHost;
  sent: { status?: number; body?: unknown; headers: Record<string, string> };
} {
  const sent: {
    status?: number;
    body?: unknown;
    headers: Record<string, string>;
  } = { headers: {} };
  const response = {
    headersSent: false,
    setHeader: (name: string, value: string) => {
      sent.headers[name.toLowerCase()] = value;
    },
    status: (code: number) => {
      sent.status = code;
      return response;
    },
    json: (body: unknown) => {
      sent.body = body;
    },
  };
  const host = {
    switchToHttp: () => ({ getResponse: () => response }),
  } as unknown as ArgumentsHost;
  return { host, sent };
}

describe('AuthExceptionFilter', () => {
  const filter = new AuthExceptionFilter();

  it('turns unexpected errors into a generic 503 without details', () => {
    const { host, sent } = fakeHost();
    filter.catch(
      new Error('connect ECONNREFUSED 10.10.10.30:5432 password=SENTINEL'),
      host,
    );
    expect(sent.status).toBe(503);
    expect(sent.body).toEqual({
      statusCode: 503,
      message: 'Authentication service unavailable',
      error: 'Service Unavailable',
    });
    expect(JSON.stringify(sent)).not.toContain('SENTINEL');
    expect(sent.headers['cache-control']).toBe('no-store');
  });

  it('keeps HTTP errors and adds WWW-Authenticate to 401', () => {
    const { host, sent } = fakeHost();
    filter.catch(authFailed(), host);
    expect(sent.status).toBe(401);
    expect(sent.body).toEqual({
      statusCode: 401,
      message: 'Authentication failed',
      error: 'Unauthorized',
    });
    expect(sent.headers['www-authenticate']).toBe('Bearer');

    const second = fakeHost();
    filter.catch(new BadRequestException('Invalid request'), second.host);
    expect(second.sent.status).toBe(400);
    expect(second.sent.headers['www-authenticate']).toBeUndefined();
  });
});

describe('fail-closed operator alert', () => {
  let logged: string[];
  beforeEach(() => {
    logged = [];
    jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation((message: unknown) => {
        logged.push(String(message));
      });
  });
  afterEach(() => jest.restoreAllMocks());

  it('every 503 logs one sanitized AUTH UNAVAILABLE line: class and code only, never the message', () => {
    const filter = new AuthExceptionFilter();
    const outage = Object.assign(
      new Error('connect ECONNREFUSED 10.10.10.30:5432 password=SENTINEL'),
      { code: 'ECONNREFUSED' },
    );
    filter.catch(outage, fakeHost().host);
    filter.catch(authUnavailable(outage), fakeHost().host);
    const { host, sent } = fakeHost();
    filter.catch(authUnavailable(), host);
    expect(JSON.stringify(sent)).not.toContain('ECONNREFUSED');
    const withCause = fakeHost();
    filter.catch(authUnavailable(outage), withCause.host);
    logged.pop();
    expect(withCause.sent.body).toEqual({
      statusCode: 503,
      message: 'Authentication service unavailable',
      error: 'Service Unavailable',
    });
    expect(JSON.stringify(withCause.sent)).not.toContain('SENTINEL');
    expect(logged).toEqual([
      'AUTH UNAVAILABLE: request failed closed, no credential issued (cause=Error code=ECONNREFUSED)',
      'AUTH UNAVAILABLE: request failed closed, no credential issued (cause=Error code=ECONNREFUSED)',
      'AUTH UNAVAILABLE: request failed closed, no credential issued (cause=unspecified)',
    ]);
  });

  it('401 and 400 responses log nothing', () => {
    const filter = new AuthExceptionFilter();
    filter.catch(authFailed(), fakeHost().host);
    filter.catch(new BadRequestException(), fakeHost().host);
    expect(logged).toEqual([]);
  });

  it('failureCause drops codes that are not short identifiers', () => {
    expect(failureCause({ code: 'P1001' })).toBe('object code=P1001');
    expect(failureCause(Object.assign(new Error('x'), { code: 'a b=c' }))).toBe(
      'Error',
    );
    expect(failureCause('text')).toBe('string');
  });
});
