/**
 * Server names as the gateway accepts them: lowercase letters, digits and
 * hyphens (LDH), no dots, at most 63 characters. Shared by the gateway shell
 * (SSH_ORIGINAL_COMMAND) and the API (request validation). Pure, no I/O.
 */
export const TARGET_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;

/**
 * Names that are really transfer or subsystem commands. sshd passes
 * "internal-sftp" (or a similar word) as SSH_ORIGINAL_COMMAND for an sftp
 * request, and these words look like server names, so they are refused
 * outright instead of relying only on the inventory lookup.
 */
const RESERVED_TARGETS: ReadonlySet<string> = new Set([
  'internal-sftp',
  'sftp',
  'sftp-server',
  'scp',
  'rsync',
]);

export function isValidTarget(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    TARGET_PATTERN.test(value) &&
    !RESERVED_TARGETS.has(value)
  );
}
