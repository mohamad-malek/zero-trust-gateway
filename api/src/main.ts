import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { startApp } from './bootstrap';
import { SafeConsoleLogger } from './common/safe-console-logger';
import { describeStartupError } from './common/startup-error';
import { loadAppConfig, loadTrustedProxyConfig } from './config/app-config';

const LOG_CONTEXT = 'Bootstrap';

// Install the sanitising logger before anything else, so every log call,
// including NestJS's own startup error logging, goes through it.
const logger = new SafeConsoleLogger();
Logger.overrideLogger(logger);

async function main(): Promise<void> {
  // Validate configuration first, so an invalid value never results in a
  // running listener.
  const config = loadAppConfig(process.env);
  const trustedProxy = loadTrustedProxyConfig(process.env);
  await startApp(config, { logger, trustedProxy });
  logger.log(`Listening on http://${config.host}:${config.port}`, LOG_CONTEXT);
}

main().catch((error: unknown) => {
  logger.safeError(describeStartupError(error), LOG_CONTEXT);
  process.exitCode = 1;
});
