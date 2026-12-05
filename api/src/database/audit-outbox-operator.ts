/**
 * Operator recovery for the audit outbox (see migration
 * 20261206120000_audit_outbox). Runs as the operator role (the schema
 * owner): the runtime role cannot execute these functions or read the
 * outbox.
 *
 * Every statement is fixed SQL calling the outbox functions; nothing here
 * prints event details, only ids, fixed fields and outcomes.
 */
import type { Client, PoolClient } from 'pg';

type Db = Client | PoolClient;

/** Same bounded lock wait as the application's transactions. */
const LOCK_TIMEOUT = '3000ms';

export interface PendingEvent {
  readonly eventId: string;
  readonly createdAt: Date;
  readonly action: string;
  readonly reason: string;
  readonly actorId: string;
}

export async function pendingCount(db: Db): Promise<number> {
  const result = await db.query<{ n: string }>(
    'SELECT gateway.audit_outbox_pending_count() AS n',
  );
  return Number(result.rows[0]?.n ?? 0);
}

export async function listPending(
  db: Db,
  limit = 100,
): Promise<PendingEvent[]> {
  const result = await db.query<{
    event_id: string;
    created_at: Date;
    action: string;
    reason: string;
    actor_id: string;
  }>(
    'SELECT event_id, created_at, action, reason, actor_id FROM gateway.audit_outbox_pending($1)',
    [limit],
  );
  return result.rows.map((r) => ({
    eventId: r.event_id,
    createdAt: r.created_at,
    action: r.action,
    reason: r.reason,
    actorId: r.actor_id,
  }));
}

/**
 * Delivers one event in its own READ COMMITTED transaction. Safe to repeat
 * and to run concurrently: the function appends at most one audit entry
 * per event id.
 * @returns 'delivered', 'already_delivered', 'not_found', or 'failed:<Error>'.
 */
export async function deliverOne(db: Db, eventId: string): Promise<string> {
  try {
    await db.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await db.query("SELECT set_config('lock_timeout', $1, true)", [
      LOCK_TIMEOUT,
    ]);
    const result = await db.query<{ outcome: string }>(
      'SELECT gateway.audit_outbox_deliver($1::uuid) AS outcome',
      [eventId],
    );
    await db.query('COMMIT');
    return result.rows[0]?.outcome ?? 'failed:no_answer';
  } catch (error: unknown) {
    await db.query('ROLLBACK').catch(() => undefined);
    const code = (error as { code?: unknown }).code;
    return `failed:${typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code) ? code : error instanceof Error ? error.name : 'unknown'}`;
  }
}

/** Delivers pending events, oldest first; one transaction per event. */
export async function deliverPending(
  db: Db,
  limit = 100,
): Promise<Record<string, number>> {
  const outcomes: Record<string, number> = {};
  for (const event of await listPending(db, limit)) {
    const outcome = await deliverOne(db, event.eventId);
    outcomes[outcome] = (outcomes[outcome] ?? 0) + 1;
  }
  return outcomes;
}

export interface Evidence {
  /** Outbox row for this id: committed failure (pending or delivered). */
  readonly outboxState: 'absent' | 'pending' | 'delivered';
  /** Audit entries carrying the id (eventId or attemptId). */
  readonly auditEntries: number;
  /**
   * Whether the original lock session still existed when checked, BEFORE
   * the evidence was read; null if no backend pid was given.
   */
  readonly originalSessionAlive: boolean | null;
  readonly conclusion:
    | 'committed'
    | 'unresolved_session_alive'
    | 'unresolved_no_backend_id'
    | 'no_committed_evidence';
}

/**
 * Committed evidence for one attempt/event id, on the primary.
 *
 * Order matters. Committed evidence (an outbox row, or an audit entry with
 * the id) is definitive whenever it is seen. ABSENT evidence is definitive
 * only if the original transaction can no longer commit, so:
 *   1. first establish that the original backend (the pid from the log
 *      line) has exited;
 *   2. only then read the evidence, in a later statement with a fresh
 *      snapshot.
 * If the backend was still alive at step 1, or no pid is known, absent
 * evidence stays provisional ('unresolved_...'): the transaction might
 * still commit (or might have committed in a way this check cannot tie to
 * the session). A reused pid only makes the answer more conservative.
 *
 * `db` must not be inside a transaction: each statement then runs in its
 * own transaction, with a fresh snapshot (PostgreSQL also keeps one
 * pg_stat_activity snapshot per transaction).
 */
export async function inspect(
  db: Db,
  eventId: string,
  backendPid?: number,
): Promise<Evidence> {
  let originalSessionAlive: boolean | null = null;
  if (backendPid !== undefined) {
    const alive = await db.query<{ alive: boolean }>(
      'SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = $1::int) AS alive',
      [backendPid],
    );
    // Anything but a clear "gone" counts as alive (conservative).
    originalSessionAlive = alive.rows[0]?.alive !== false;
  }
  const evidence = await db.query<{
    outbox_state: Evidence['outboxState'];
    audit_entries: string;
  }>(
    'SELECT outbox_state, audit_entries FROM gateway.audit_event_evidence($1::uuid)',
    [eventId],
  );
  const row = evidence.rows[0];
  const outboxState = row?.outbox_state ?? 'absent';
  const auditEntries = Number(row?.audit_entries ?? 0);
  const committed = outboxState !== 'absent' || auditEntries > 0;
  return {
    outboxState,
    auditEntries,
    originalSessionAlive,
    conclusion: committed
      ? 'committed'
      : originalSessionAlive === null
        ? 'unresolved_no_backend_id'
        : originalSessionAlive
          ? 'unresolved_session_alive'
          : 'no_committed_evidence',
  };
}
