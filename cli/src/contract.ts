export const EXIT = { success: 0, denied: 2, pending: 3, connection: 4 } as const;

export class CliError extends Error {
  constructor(message: string, readonly code: number = EXIT.connection) {
    super(message);
  }
}

export const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export const USERNAME = /^[a-z0-9_][a-z0-9_.-]{0,31}$/;
export const PRINCIPAL = /^[a-z_][a-z0-9_.-]{0,31}$/;
export const TARGET = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const RESERVED_TARGETS = new Set(['internal-sftp', 'sftp', 'sftp-server', 'scp', 'rsync']);

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function isoTime(value: unknown): number {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value)) {
    return NaN;
  }
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value ? time : NaN;
}
