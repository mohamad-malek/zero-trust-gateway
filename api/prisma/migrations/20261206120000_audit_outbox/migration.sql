-- Audit outbox: one durable path for confirmed authentication failures.
--
-- Forward-only: the three earlier migrations are not changed.
--
-- A confirmed failure (wrong password or TOTP code) is counted and its
-- audit event is ENQUEUED here in ONE transaction, on the session that owns
-- the account's attempt lock. That transaction does not take the
-- audit-chain lock, so audit-chain contention cannot roll back a counted
-- failure. The event is then appended to the audit hash chain by
-- gateway.audit_outbox_deliver(), which locks the outbox row, appends
-- exactly one audit entry and marks the row delivered, atomically.
--
--   - event_id is the attempt id: a second enqueue for the same attempt
--     fails on the primary key and rolls back its counter change too;
--   - rows are never deleted: a delivered row stays as the deduplication
--     record for its event id;
--   - the runtime role may only INSERT the payload columns. It cannot read,
--     change or delete outbox rows; it can deliver an event only through
--     the delivery function;
--   - the operator (the schema owner, as for MFA bootstrap) lists, counts
--     and inspects events through owner-only functions.
--
-- The whole migration is ONE explicit transaction: the table, triggers,
-- functions, the PUBLIC revocations and the final grants become visible
-- together at COMMIT, or not at all. Other sessions never see a function
-- that still has PostgreSQL's default PUBLIC EXECUTE, and a failure at any
-- point leaves nothing behind.

BEGIN;

-- ---------------------------------------------------------------------
-- 1. Table
-- ---------------------------------------------------------------------
CREATE TABLE "audit_outbox" (
    "event_id" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT clock_timestamp(),
    "action" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "actor_id" UUID NOT NULL,
    "target" TEXT NOT NULL,
    "details" JSONB NOT NULL DEFAULT '{}',
    "delivered_at" TIMESTAMPTZ(6),

    CONSTRAINT "audit_outbox_pkey" PRIMARY KEY ("event_id")
);

ALTER TABLE "audit_outbox" ADD CONSTRAINT "audit_outbox_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE RESTRICT;

-- Allowlisted actions and reasons; the target is always the actor's user
-- reference; details are bounded and limited to known, typed keys.
ALTER TABLE gateway.audit_outbox
  ADD CONSTRAINT audit_outbox_action_allowed
    CHECK (action IN ('auth.login.failed', 'mfa.enrollment.failed')),
  ADD CONSTRAINT audit_outbox_reason_allowed
    CHECK (reason IN ('invalid_password', 'invalid_totp')),
  ADD CONSTRAINT audit_outbox_target_is_actor
    CHECK (target = 'user:' || actor_id::text),
  ADD CONSTRAINT audit_outbox_details_bounded
    CHECK (jsonb_typeof(details) = 'object'
       AND octet_length(details::text) <= 512
       AND (details - ARRAY['source', 'failedCount', 'lockoutStarted']) = '{}'::jsonb
       AND (NOT details ? 'source'
            OR (jsonb_typeof(details -> 'source') = 'string'
                AND length(details ->> 'source') <= 64))
       AND (NOT details ? 'failedCount'
            OR jsonb_typeof(details -> 'failedCount') = 'number')
       AND (NOT details ? 'lockoutStarted'
            OR jsonb_typeof(details -> 'lockoutStarted') = 'boolean')),
  ADD CONSTRAINT audit_outbox_times_valid
    CHECK (isfinite(created_at)
       AND (delivered_at IS NULL
            OR (isfinite(delivered_at) AND delivered_at >= created_at)));

-- ---------------------------------------------------------------------
-- 2. Row protection: no delete, no truncate; the only change ever allowed
--    is setting delivered_at once, with every other column unchanged.
--    (Defence in depth: the runtime role has no UPDATE/DELETE at all.)
-- ---------------------------------------------------------------------
CREATE FUNCTION gateway.audit_outbox_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_OP = 'UPDATE'
     AND OLD.delivered_at IS NULL
     AND NEW.delivered_at IS NOT NULL
     AND (NEW.event_id, NEW.created_at, NEW.action, NEW.reason,
          NEW.actor_id, NEW.target, NEW.details)
         IS NOT DISTINCT FROM
         (OLD.event_id, OLD.created_at, OLD.action, OLD.reason,
          OLD.actor_id, OLD.target, OLD.details) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'audit_outbox rows are kept: % is not allowed', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END
$$;

REVOKE ALL ON FUNCTION gateway.audit_outbox_guard() FROM PUBLIC;

CREATE TRIGGER audit_outbox_guard_update_delete
  BEFORE UPDATE OR DELETE ON gateway.audit_outbox
  FOR EACH ROW EXECUTE FUNCTION gateway.audit_outbox_guard();

CREATE TRIGGER audit_outbox_guard_truncate
  BEFORE TRUNCATE ON gateway.audit_outbox
  FOR EACH STATEMENT EXECUTE FUNCTION gateway.audit_outbox_guard();

-- ---------------------------------------------------------------------
-- 3. Delivery: exactly one audit entry per event id
-- ---------------------------------------------------------------------
-- In the caller's transaction (READ COMMITTED, required by the audit
-- trigger): lock the outbox row, return if it is already delivered, append
-- the event through the normal hash-chain trigger with the original event
-- id and time in the hashed details, then mark the row delivered. The
-- append and the marker commit or roll back together. A concurrent
-- delivery of the same event waits for the row lock and then sees it
-- delivered. Lock order: outbox row, then the audit-chain lock (taken by
-- the audit trigger in the INSERT), never the reverse.
--
-- SECURITY DEFINER, owned by the schema owner (the same trusted
-- non-superuser definer as the audit-chain trigger). Fixed SQL only, every
-- object schema-qualified, search_path pinned so a caller's search_path or
-- temporary objects cannot redirect anything.
CREATE FUNCTION gateway.audit_outbox_deliver(p_event_id uuid)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_event gateway.audit_outbox%ROWTYPE;
BEGIN
  SELECT o.* INTO v_event
    FROM gateway.audit_outbox o
   WHERE o.event_id = p_event_id
     FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'not_found';
  END IF;
  IF v_event.delivered_at IS NOT NULL THEN
    RETURN 'already_delivered';
  END IF;

  INSERT INTO gateway.audit_log (actor_id, action, target, details)
  VALUES (
    v_event.actor_id,
    v_event.action,
    v_event.target,
    pg_catalog.jsonb_build_object('reason', v_event.reason)
      OPERATOR(pg_catalog.||) v_event.details
      OPERATOR(pg_catalog.||) pg_catalog.jsonb_build_object(
        'eventId', v_event.event_id::text,
        'eventCreatedAt', pg_catalog.to_char(
          v_event.created_at AT TIME ZONE 'UTC',
          'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));

  UPDATE gateway.audit_outbox o
     SET delivered_at = pg_catalog.clock_timestamp()
   WHERE o.event_id = p_event_id;
  RETURN 'delivered';
END
$$;

-- ---------------------------------------------------------------------
-- 4. Operator functions (owner only; SECURITY INVOKER, so they also need
--    the owner's table access)
-- ---------------------------------------------------------------------
CREATE FUNCTION gateway.audit_outbox_pending_count()
RETURNS bigint
LANGUAGE sql
STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT pg_catalog.count(*) FROM gateway.audit_outbox o
   WHERE o.delivered_at IS NULL
$$;

-- Oldest first; identifiers and fixed fields only (no details).
CREATE FUNCTION gateway.audit_outbox_pending(p_limit integer)
RETURNS TABLE (event_id uuid, created_at timestamptz, action text,
               reason text, actor_id uuid)
LANGUAGE sql
STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT o.event_id, o.created_at, o.action, o.reason, o.actor_id
    FROM gateway.audit_outbox o
   WHERE o.delivered_at IS NULL
   ORDER BY o.created_at, o.event_id
   LIMIT LEAST(GREATEST(p_limit, 1), 1000)
$$;

-- Committed evidence for one attempt or event id: the outbox state
-- ('absent', 'pending' or 'delivered') and the number of audit entries
-- that carry the id (as eventId for failures, attemptId for successes).
CREATE FUNCTION gateway.audit_event_evidence(p_event_id uuid,
  OUT outbox_state text, OUT audit_entries bigint)
LANGUAGE sql
STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT
    coalesce((SELECT CASE WHEN o.delivered_at IS NULL THEN 'pending'
                          ELSE 'delivered' END
                FROM gateway.audit_outbox o
               WHERE o.event_id = p_event_id), 'absent'),
    (SELECT pg_catalog.count(*) FROM gateway.audit_log a
      WHERE a.details OPERATOR(pg_catalog.->>) 'eventId' = p_event_id::text
         OR a.details OPERATOR(pg_catalog.->>) 'attemptId' = p_event_id::text)
$$;

-- ---------------------------------------------------------------------
-- 5. Privileges
-- ---------------------------------------------------------------------
REVOKE ALL ON gateway.audit_outbox FROM PUBLIC;
REVOKE ALL ON FUNCTION gateway.audit_outbox_deliver(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION gateway.audit_outbox_pending_count() FROM PUBLIC;
REVOKE ALL ON FUNCTION gateway.audit_outbox_pending(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION gateway.audit_event_evidence(uuid) FROM PUBLIC;

-- Runtime: enqueue payload columns only (created_at and delivered_at are
-- set by the database), and deliver through the function.
GRANT INSERT (event_id, action, reason, actor_id, target, details)
  ON gateway.audit_outbox TO sna12_app;
GRANT EXECUTE ON FUNCTION gateway.audit_outbox_deliver(uuid) TO sna12_app;

COMMIT;
