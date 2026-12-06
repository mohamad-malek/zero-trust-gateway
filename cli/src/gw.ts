#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import passwordPrompt from '@inquirer/password';
import { Command, CommanderError } from 'commander';
import { ApiClient } from './api.js';
import { connect } from './connect.js';
import { CliError, EXIT, USERNAME } from './contract.js';
import { loadConfig, readTrustFile, saveLogin } from './local.js';

async function login(controller: AbortController): Promise<void> {
  const stop = controller.signal;
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    throw new CliError('Run gw login in an interactive terminal.');
  }
  const config = loadConfig();
  const api = new ApiClient(config.origin, readTrustFile(config.caFile), stop);
  const reader = createInterface({ input: process.stdin, output: process.stderr });
  reader.once('SIGINT', () => controller.abort());
  let username: string;
  try {
    username = (await reader.question('Username: ', { signal: stop })).trim();
  } finally {
    reader.close();
  }
  if (!USERNAME.test(username)) throw new CliError('Invalid username.');
  const context = { input: process.stdin, output: process.stderr, signal: stop };
  const password = await passwordPrompt({ message: 'LDAP password:', mask: false }, context);
  const totp = await passwordPrompt({ message: 'TOTP code:', mask: false }, context);
  if (!password || password.length > 1024 || !/^\d{6}$/.test(totp)) {
    throw new CliError('Enter a password and a six-digit TOTP code.');
  }
  const response = await api.call('/auth/login', { username, password, totp });
  stop.throwIfAborted();
  saveLogin(config, response);
  console.log('Logged in.');
}

process.umask(0o077);
const controller = new AbortController();
const stop = () => controller.abort();
const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
for (const signal of signals) process.on(signal, stop);

const program = new Command()
  .name('gw')
  .description('Zero-Trust Gateway CLI')
  .exitOverride()
  .configureOutput({ writeErr: () => {} });
program.command('login').description('Sign in with LDAP and TOTP')
  .action(() => login(controller));
program.command('connect')
  .description('Request and open an interactive session through the Gateway')
  .argument('<server>')
  .requiredOption('--reason <text>', 'reason for access')
  .action((target: string, options: { reason: string }) => connect(target, options.reason, controller.signal));

try {
  await program.parseAsync();
  process.exitCode = EXIT.success;
} catch (error) {
  if (error instanceof CommanderError && error.exitCode === 0) {
    process.exitCode = EXIT.success;
  } else {
    let message = controller.signal.aborted ? 'Interrupted.' : 'Gateway operation failed.';
    let code: number = EXIT.connection;
    if (!controller.signal.aborted && error instanceof CliError) {
      ({ message, code } = error);
    } else if (error instanceof CommanderError) {
      message = 'Invalid command or arguments. Run gw --help.';
    }
    console.error(message);
    process.exitCode = code;
  }
} finally {
  for (const signal of signals) process.off(signal, stop);
}
