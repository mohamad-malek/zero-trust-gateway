import { Injectable, Logger, Module } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import {
  SafeConsoleLogger,
  WITHHELD_ERROR_MESSAGE,
} from './safe-console-logger';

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
