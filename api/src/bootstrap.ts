import { NestFactory } from '@nestjs/core';
import type { LoggerService, LogLevel } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from './app.module';
import { handleBodyParserError } from './common/body-parser-errors';
import { SafeConsoleLogger } from './common/safe-console-logger';
import { createTrustedProxyMiddleware } from './auth/guards/trusted-proxy';
import type { AppConfig, TrustedProxyConfig } from './config/app-config';

/** Global route prefix: every endpoint is served under /api/v1. */
export const API_PREFIX = 'api/v1';

export interface CreateAppOptions {
  /** Defaults to a SafeConsoleLogger. Tests may pass `false` to silence output. */
  readonly logger?: LoggerService | LogLevel[] | false;
  /** Trusted local reverse proxy; none means all forwarding headers are ignored. */
  readonly trustedProxy?: TrustedProxyConfig | null;
}

/**
 * Applies the HTTP settings shared by production startup and the E2E tests,
 * so tests exercise exactly the production configuration.
 */
export function configureApp(
  app: NestExpressApplication,
  trustedProxy: TrustedProxyConfig | null = null,
): void {
  // Do not advertise the server framework.
  app.disable('x-powered-by');
  // First middleware: decides who the client address is before anything
  // else reads it (never installed without a configured proxy token).
  if (trustedProxy !== null) {
    app.use(createTrustedProxyMiddleware(trustedProxy));
  }
  // Same parsers NestJS registers by default, but registered here so the
  // error handler below runs directly after them and can replace parser
  // error details with generic responses.
  app.useBodyParser('json');
  app.useBodyParser('urlencoded', { extended: true });
  app.use(handleBodyParserError);
  app.setGlobalPrefix(API_PREFIX);
  // Run Nest shutdown hooks (close the HTTP server, dispose modules) on SIGTERM/SIGINT.
  app.enableShutdownHooks();
}

/** Creates and configures the application without starting the listener. */
export async function createApp(
  options: CreateAppOptions = {},
): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    // CORS stays disabled: no cross-origin browser access is granted.
    cors: false,
    // Body parsers are registered explicitly in configureApp().
    bodyParser: false,
    // Throw initialisation errors to the caller instead of calling process.abort().
    abortOnError: false,
    logger: options.logger ?? new SafeConsoleLogger(),
  });
  configureApp(app, options.trustedProxy ?? null);
  return app;
}

/** Creates the application and starts listening on the validated address. */
export async function startApp(
  config: AppConfig,
  options: CreateAppOptions = {},
): Promise<NestExpressApplication> {
  const app = await createApp(options);
  try {
    await app.listen(config.port, config.host);
  } catch (error: unknown) {
    await app.close().catch(() => undefined);
    throw error;
  }
  return app;
}
