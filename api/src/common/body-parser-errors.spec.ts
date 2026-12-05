import type { NextFunction, Request, Response } from 'express';
import { handleBodyParserError } from './body-parser-errors';

const SENTINEL = 'SENTINEL_BODY_8e0f';

function fakeResponse(headersSent = false): {
  response: Response;
  status: jest.Mock;
  json: jest.Mock;
} {
  const json = jest.fn();
  const status = jest.fn().mockReturnValue({ json });
  const response = { headersSent, status } as unknown as Response;
  return { response, status, json };
}

describe('handleBodyParserError', () => {
  const request = {} as Request;

  it.each([
    ['entity.parse.failed', 400, 'Bad Request'],
    ['request.aborted', 400, 'Bad Request'],
    ['request.size.invalid', 400, 'Bad Request'],
    ['entity.too.large', 413, 'Payload Too Large'],
    ['parameters.too.many', 413, 'Payload Too Large'],
    ['charset.unsupported', 415, 'Unsupported Media Type'],
    ['encoding.unsupported', 415, 'Unsupported Media Type'],
  ])('answers %s with a generic %i', (type, statusCode, reason) => {
    const { response, status, json } = fakeResponse();
    const next = jest.fn() as NextFunction;
    const error = Object.assign(new SyntaxError(SENTINEL), {
      type,
      status: 599,
      body: SENTINEL,
      charset: SENTINEL,
    });

    handleBodyParserError(error, request, response, next);

    expect(next).not.toHaveBeenCalled();
    expect(status).toHaveBeenCalledWith(statusCode);
    const body = (json.mock.calls[0] as unknown[])[0];
    expect(body).toEqual({
      statusCode,
      message: expect.any(String) as unknown,
      error: reason,
    });
    expect(JSON.stringify(body)).not.toContain(SENTINEL);
  });

  it.each([
    ['unknown type', { type: 'something.else' }],
    ['server-side stream error', { type: 'stream.not.readable' }],
    ['prototype key as type', { type: 'constructor' }],
    ['no type', {}],
    ['non-string type', { type: 400 }],
  ])('passes other errors on: %s', (_label, props) => {
    const { response, status } = fakeResponse();
    const next = jest.fn();
    const error = Object.assign(new Error(SENTINEL), props);

    handleBodyParserError(error, request, response, next as NextFunction);

    expect(next).toHaveBeenCalledWith(error);
    expect(status).not.toHaveBeenCalled();
  });

  it('passes the error on when the response has already started', () => {
    const { response, status } = fakeResponse(true);
    const next = jest.fn();
    const error = Object.assign(new Error(), { type: 'entity.parse.failed' });

    handleBodyParserError(error, request, response, next as NextFunction);

    expect(next).toHaveBeenCalledWith(error);
    expect(status).not.toHaveBeenCalled();
  });

  it('passes on hostile error objects without throwing', () => {
    const { response } = fakeResponse();
    const next = jest.fn();
    const hostile = new Proxy(
      {},
      {
        get(): never {
          throw new Error(SENTINEL);
        },
      },
    );

    expect(() =>
      handleBodyParserError(hostile, request, response, next as NextFunction),
    ).not.toThrow();
    // Compare by identity: Jest's matchers would trip over the hostile proxy.
    expect(next).toHaveBeenCalledTimes(1);
    expect((next.mock.calls[0] as unknown[])[0] === hostile).toBe(true);
  });
});
