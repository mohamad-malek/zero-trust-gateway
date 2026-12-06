import { Injectable, Logger, Module } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import {
  SafeConsoleLogger,
  WITHHELD_ERROR_MESSAGE,
} from './safe-console-logger';
import { accessOutcomeUnknownEvent } from './safe-log-events';

const SENTINEL = 'SENTINEL_LOGGER_c42b';

/** Captures everything written to stdout and stderr during `fn`. */
async function captureOutput(fn: () => unknown): Promise<string> {
  let output = '';
  const collect = (chunk: unknown): boolean => {
    output += String(chunk);
    return true;
  };
  const out = jest.spyOn(process.stdout, 'write').mockImplementation(collect);
  const err = jest.spyOn(process.stderr, 'write').mockImplementation(collect);
  try {
    await fn();
  } finally {
    out.mockRestore();
    err.mockRestore();
  }
  return output;
}

describe('SafeConsoleLogger', () => {
  let logger: SafeConsoleLogger;

  beforeEach(() => {
    logger = new SafeConsoleLogger();
  });

  it('withholds error messages, error objects and stacks', async () => {
    const output = await captureOutput(() => {
      logger.error(
        new Error(`${SENTINEL} /home/user/secret`),
        `Error: ${SENTINEL}\n    at x (/home/user/secret.ts:1:1)`,
        'NestApplication',
      );
      logger.error(`Error: listen EADDRINUSE ${SENTINEL}`, 'NestApplication');
      logger.error({ password: SENTINEL });
    });

    expect(output).not.toContain(SENTINEL);
    expect(output).not.toContain('/home/');
    expect(output).toContain(WITHHELD_ERROR_MESSAGE);
    expect(output).toContain('[NestApplication]');
  });

  it('withholds fatal messages', async () => {
    const output = await captureOutput(() =>
      logger.fatal(`${SENTINEL} fatal`, 'Bootstrap'),
    );

    expect(output).not.toContain(SENTINEL);
    expect(output).toContain(WITHHELD_ERROR_MESSAGE);
  });

  it('drops contexts that are not simple names', async () => {
    const output = await captureOutput(() => {
      logger.error('x', `${SENTINEL} context with spaces`);
      logger.error('x', `ctx/${SENTINEL}`);
    });

    expect(output).not.toContain(SENTINEL);
  });

  it('prints application-built safe messages unchanged', async () => {
    const output = await captureOutput(() =>
      logger.safeError('Startup failed: port is already in use', 'Bootstrap'),
    );

    expect(output).toContain('Startup failed: port is already in use');
    expect(output).toContain('[Bootstrap]');
  });

  it('leaves non-error levels unchanged', async () => {
    const output = await captureOutput(() =>
      logger.log('Listening on http://127.0.0.1:3000', 'Bootstrap'),
    );

    expect(output).toContain('Listening on http://127.0.0.1:3000');
  });

  it('sanitises calls made through the global Nest Logger', async () => {
    Logger.overrideLogger(logger);
    const output = await captureOutput(() => {
      new Logger('ExceptionHandler').error(new Error(SENTINEL));
      Logger.error(`${SENTINEL} static`, 'NestApplication');
    });

    expect(output).not.toContain(SENTINEL);
    expect(output).toContain(WITHHELD_ERROR_MESSAGE);
  });

  it('sanitises NestJS internal logging when module initialisation fails', async () => {
    @Injectable()
    class FailingProvider {
      constructor() {
        throw new Error(`${SENTINEL} constructor failure /home/user/secret`);
      }
    }
    @Module({ providers: [FailingProvider] })
    class FailingModule {}

    let rejected: unknown;
    const output = await captureOutput(async () => {
      await NestFactory.create(FailingModule, {
        logger,
        abortOnError: false,
      }).catch((error: unknown) => {
        rejected = error;
      });
    });

    expect(rejected).toBeInstanceOf(Error);
    expect(output).toContain(WITHHELD_ERROR_MESSAGE);
    expect(output).not.toContain(SENTINEL);
    expect(output).not.toContain('/home/');
  });
});

describe('SafeConsoleLogger allowlisted events (safe-log-events.ts)', () => {
  const REQUEST = '0b9e6f4c-3c1d-4f7a-9d2e-5a8b7c6d1e2f';
  const USER = '7d4c2b1a-9e8f-4a6b-8c5d-3e2f1a0b9c8d';
  const EVENT = `ACCESS DECISION OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by request id (request=${REQUEST} user=${USER} cause=Error code=ECONNRESET)`;
  let logger: SafeConsoleLogger;

  beforeEach(() => {
    logger = new SafeConsoleLogger();
    Logger.overrideLogger(logger);
  });

  it('prints the exact event, as a Nest Logger instance call sends it, with its context', async () => {
    const built = accessOutcomeUnknownEvent(
      REQUEST,
      USER,
      Object.assign(new Error(`${SENTINEL} db text`), { code: 'ECONNRESET' }),
    );
    expect(built).toBe(EVENT);
    const output = await captureOutput(() =>
      new Logger('AccessRepository').error(built),
    );
    expect(output).toContain(EVENT);
    expect(output).toContain('[AccessRepository]');
    expect(output).not.toContain(WITHHELD_ERROR_MESSAGE);
    expect(output).not.toContain(SENTINEL);
  });

  it.each([
    ['extra trailing text', `${EVENT} ${SENTINEL}`],
    ['extra leading text', `${SENTINEL} ${EVENT}`],
    ['a new line inside', EVENT.replace(' user=', `\n${SENTINEL} user=`)],
    ['an uppercase id', EVENT.replace(REQUEST, REQUEST.toUpperCase())],
    ['text in the cause', EVENT.replace('cause=Error', `cause=${SENTINEL} x`)],
    ['a long code', EVENT.replace('ECONNRESET', `${SENTINEL}_LONG_CODE_X`)],
    ['the prefix only', 'ACCESS DECISION OUTCOME UNKNOWN: ' + SENTINEL],
  ])('withholds a near miss: %s', async (_label, message) => {
    const output = await captureOutput(() =>
      new Logger('AccessRepository').error(message),
    );
    expect(output).toContain(WITHHELD_ERROR_MESSAGE);
    expect(output).not.toContain(SENTINEL);
    expect(output).not.toContain('OUTCOME UNKNOWN');
  });

  it('withholds the event when it comes with an error object, a stack or a bad context', async () => {
    const output = await captureOutput(() => {
      logger.error(EVENT, new Error(SENTINEL), 'AccessRepository');
      logger.error(EVENT, `Error: ${SENTINEL}\n    at x`, 'AccessRepository');
      logger.error(EVENT, `ctx ${SENTINEL}`);
      logger.error(new Error(EVENT));
    });
    expect(output).not.toContain(SENTINEL);
    expect(output).not.toContain('OUTCOME UNKNOWN');
    expect(output.split(WITHHELD_ERROR_MESSAGE)).toHaveLength(5);
  });

  it('never prints the event at fatal level', async () => {
    const output = await captureOutput(() =>
      logger.fatal(EVENT, 'AccessRepository'),
    );
    expect(output).toContain(WITHHELD_ERROR_MESSAGE);
    expect(output).not.toContain(REQUEST);
  });

  it('an id that is not a canonical UUID yields a message that is withheld', async () => {
    const built = accessOutcomeUnknownEvent(`${SENTINEL}`, USER, new Error());
    expect(built).not.toContain(SENTINEL);
    const output = await captureOutput(() =>
      new Logger('AccessRepository').error(built),
    );
    expect(output).toContain(WITHHELD_ERROR_MESSAGE);
  });

  it('existing authentication error logs are unchanged: still withheld', async () => {
    const output = await captureOutput(() => {
      const auth = new Logger('AccountStateRepository');
      auth.error(
        `FAILURE OUTCOME UNKNOWN: commit not acknowledged, not retried; reconcile by event id (event=${REQUEST} user=${USER}) backend=123`,
      );
      auth.error(
        `OUTCOME UNKNOWN: login success may have committed; no credential was returned; reconcile by attempt id (attempt=${REQUEST} user=${USER} backend=123)`,
      );
      new Logger('AuthExceptionFilter').error(
        `AUTHENTICATION UNAVAILABLE: ${SENTINEL}`,
      );
      new Logger('AccessRepository').error(
        `ACCESS DECISION NOT RECORDED: transaction rolled back (request=${REQUEST} user=${USER} cause=Error)`,
      );
    });
    expect(output).not.toContain(REQUEST);
    expect(output).not.toContain(SENTINEL);
    expect(output.split(WITHHELD_ERROR_MESSAGE)).toHaveLength(5);
  });
});
