-- Audit hash chain version 2, and limits for MFA activation and lockout
-- timestamps.
--
-- Forward-only: the initial migration is not changed, and existing audit
-- entries keep their stored hashes. They are marked hash_version 1 and are
-- still verified with the version-1 encoding.

-- ---------------------------------------------------------------------
-- 1. Audit log: hash version
-- ---------------------------------------------------------------------
-- Existing rows become version 1 (no row rewrite, no UPDATE trigger).
-- New rows are always version 2: the insert trigger sets the value.
ALTER TABLE "audit_log" ADD COLUMN "hash_version" SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE "audit_log" ALTER COLUMN "hash_version" SET DEFAULT 2;

ALTER TABLE gateway.audit_log
  ADD CONSTRAINT audit_log_hash_version_known CHECK (hash_version IN (1, 2)),
  ADD CONSTRAINT audit_log_ts_finite CHECK (isfinite(ts));

-- Version 2 encodes the timestamp as signed microseconds since the Unix
-- epoch (UTC). Every timestamp has exactly one encoding; version 1 printed
-- the year without its era, so 2026 AD and 2026 BC were encoded the same,
-- and both infinities printed as NULL. Non-finite timestamps are rejected.
CREATE FUNCTION gateway.audit_log_entry_hash_v2(
  p_prev_hash text, p_id bigint, p_ts timestamptz, p_actor_id uuid,
  p_action text, p_target text, p_details jsonb)
RETURNS text
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF p_ts IS NULL OR NOT isfinite(p_ts) THEN
    RAISE EXCEPTION 'audit_log timestamps must be finite'
      USING ERRCODE = 'datetime_field_overflow';
  END IF;
  RETURN encode(sha256(convert_to(jsonb_build_array(
    'zt-audit-v2',
    p_prev_hash,
    p_id::text,
    (extract(epoch FROM p_ts) * 1000000)::numeric(20, 0)::text,
    p_actor_id::text,
    p_action,
    p_target,
    p_details
  )::text, 'UTF8')), 'hex');
END
$$;

-- Same locking, isolation check and id/ts assignment as before; only the
-- hash version and encoding change. Ownership and grants are kept.
CREATE OR REPLACE FUNCTION gateway.audit_log_before_insert()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_prev_hash text;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'audit_log appends require READ COMMITTED isolation'
      USING ERRCODE = 'invalid_transaction_state';
  END IF;

  -- Serialise appends (lock key is fixed for this purpose only).
  PERFORM pg_advisory_xact_lock(7458291036542118401);

  SELECT a.hash INTO v_prev_hash
    FROM gateway.audit_log a
    ORDER BY a.id DESC
    LIMIT 1;

  NEW.id := nextval('gateway.audit_log_id_seq');
  NEW.ts := clock_timestamp();
  NEW.details := coalesce(NEW.details, '{}'::jsonb);
  NEW.prev_hash := coalesce(v_prev_hash, repeat('0', 64));
  NEW.hash_version := 2;
  NEW.hash := gateway.audit_log_entry_hash_v2(
    NEW.prev_hash, NEW.id, NEW.ts, NEW.actor_id, NEW.action, NEW.target, NEW.details);
  RETURN NEW;
END
$$;

-- Recomputes the whole chain in id order (one snapshot). An entry is
-- invalid when its link or hash does not match, when its timestamp is not
-- finite, when it is a version-1 entry after a version-2 entry, or when it
-- is a version-1 entry dated before year 1 AD (outside the only range
-- where the version-1 encoding is unambiguous; real entries are always
-- AD because the trigger uses the clock).
CREATE OR REPLACE FUNCTION gateway.audit_log_verify(
  OUT valid boolean, OUT checked_entries bigint, OUT first_invalid_id bigint)
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  r gateway.audit_log%ROWTYPE;
  v_expected_prev text := repeat('0', 64);
  v_seen_v2 boolean := false;
  v_hash text;
BEGIN
  checked_entries := 0;
  FOR r IN SELECT * FROM gateway.audit_log ORDER BY id LOOP
    v_hash := NULL;
    IF r.prev_hash = v_expected_prev AND isfinite(r.ts) THEN
      IF r.hash_version = 2 THEN
        v_seen_v2 := true;
        v_hash := gateway.audit_log_entry_hash_v2(
          r.prev_hash, r.id, r.ts, r.actor_id, r.action, r.target, r.details);
      ELSIF r.hash_version = 1 AND NOT v_seen_v2
            AND r.ts >= '0001-01-01 00:00:00+00'::timestamptz THEN
        v_hash := gateway.audit_log_entry_hash(
          r.prev_hash, r.id, r.ts, r.actor_id, r.action, r.target, r.details);
      END IF;
    END IF;
    IF v_hash IS NULL OR r.hash IS DISTINCT FROM v_hash THEN
      valid := false;
      first_invalid_id := r.id;
      RETURN;
    END IF;
    v_expected_prev := r.hash;
    checked_entries := checked_entries + 1;
  END LOOP;
  valid := true;
  first_invalid_id := NULL;
END
$$;

REVOKE ALL ON FUNCTION gateway.audit_log_entry_hash_v2(text, bigint, timestamptz, uuid, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  gateway.audit_log_entry_hash_v2(text, bigint, timestamptz, uuid, text, text, jsonb)
  TO sna12_app;

-- ---------------------------------------------------------------------
-- 2. Users: finite times, activation lifetime, bootstrap issuance
-- ---------------------------------------------------------------------
ALTER TABLE gateway.users
  ADD CONSTRAINT users_locked_until_finite
    CHECK (locked_until IS NULL OR isfinite(locked_until)),
  ADD CONSTRAINT users_failed_login_window_finite
    CHECK (failed_login_window_start IS NULL OR isfinite(failed_login_window_start)),
  ADD CONSTRAINT users_mfa_activation_finite_times
    CHECK ((mfa_activation_issued_at IS NULL OR isfinite(mfa_activation_issued_at))
       AND (mfa_activation_expires_at IS NULL OR isfinite(mfa_activation_expires_at))),
  -- An activation credential is valid for at most 15 minutes.
  ADD CONSTRAINT users_mfa_activation_lifetime_max
    CHECK (mfa_activation_expires_at IS NULL
       OR mfa_activation_expires_at <= mfa_activation_issued_at + interval '15 minutes');

-- An activation credential normally names the issuing administrator. A
-- credential WITHOUT an issuer is reserved for operator bootstrap: only the
-- owner of the users table (the migration/administration role, never the
-- runtime role) may write one, and every such write is recorded in the
-- audit log in the same transaction. Clearing a credential is always
-- allowed. SECURITY INVOKER, so current_user is the role running the
-- statement.
CREATE FUNCTION gateway.users_mfa_activation_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.mfa_activation_hash IS NOT NULL
     AND NEW.mfa_activation_issued_by IS NULL
     AND (TG_OP = 'INSERT'
          OR (NEW.mfa_activation_hash, NEW.mfa_activation_issued_at,
              NEW.mfa_activation_expires_at, NEW.mfa_activation_issued_by)
             IS DISTINCT FROM
             (OLD.mfa_activation_hash, OLD.mfa_activation_issued_at,
              OLD.mfa_activation_expires_at, OLD.mfa_activation_issued_by)) THEN
    IF NOT EXISTS (
      SELECT 1 FROM pg_class c
       WHERE c.oid = TG_RELID
         AND c.relowner = (SELECT r.oid FROM pg_roles r WHERE r.rolname = current_user)
    ) THEN
      RAISE EXCEPTION 'an MFA activation credential needs an issuer; issuer-less bootstrap is reserved for the operator'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO gateway.audit_log (action, target, details)
    VALUES ('mfa.activation.bootstrap_issued', NEW.id::text,
            jsonb_build_object('db_role', current_user::text,
                               'expires_at', NEW.mfa_activation_expires_at));
  END IF;
  RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION gateway.users_mfa_activation_guard() FROM PUBLIC;

CREATE TRIGGER users_mfa_activation_guard
  BEFORE INSERT OR UPDATE ON gateway.users
  FOR EACH ROW EXECUTE FUNCTION gateway.users_mfa_activation_guard();
