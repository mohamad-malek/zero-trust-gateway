/**
 * The requested target, read from SSH_ORIGINAL_COMMAND with strict
 * validation. The client controls this string completely, so it is accepted
 * only if it is EXACTLY one server name (see target-name.ts): no spaces,
 * options, paths, quotes or shell characters. An interactive login without
 * a command, scp, sftp, rsync and any other command all fail here. The API
 * checks the name again against the approved request.
 */
import { isValidTarget } from '../sessions/target-name';

/** The message shown for every refused command (nothing is echoed). */
export const USAGE_MESSAGE =
  'Usage: ssh <gateway> <server>. Only an interactive session to an approved server is supported.';

export class UsageError extends Error {
  constructor() {
    super(USAGE_MESSAGE);
    this.name = 'UsageError';
  }
}

export function parseTarget(command: string | undefined): string {
  if (!isValidTarget(command)) {
    throw new UsageError();
  }
  return command;
}
