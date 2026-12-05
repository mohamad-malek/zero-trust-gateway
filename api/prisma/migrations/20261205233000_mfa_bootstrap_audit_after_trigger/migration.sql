-- MFA activation bootstrap: write the audit event from an AFTER row trigger.
--
-- Forward-only: the two earlier migrations are not changed.
--
-- The previous version wrote the audit event from the BEFORE trigger.
-- BEFORE INSERT row triggers run before ON CONFLICT is resolved, so an
-- INSERT ... ON CONFLICT DO NOTHING that skipped the row still recorded an
-- issuance. AFTER row triggers run only for rows that were really written,
-- after the row's constraints were checked.
--
--   BEFORE  users_mfa_activation_guard            authorization only (runs
--                                                 before the row is written)
--   AFTER   users_mfa_activation_bootstrap_audit  one audit event per written
--                                                 issuer-less credential

-- Authorization only; unchanged rule, no audit write.
CREATE OR REPLACE FUNCTION gateway.users_mfa_activation_guard()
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
  END IF;
  RETURN NEW;
END
$$;

-- Same condition, evaluated on the row as written. The owner check is
-- repeated so an event is never recorded for a role that is not allowed.
-- SECURITY INVOKER: current_user is the role running the statement.
CREATE FUNCTION gateway.users_mfa_activation_bootstrap_audit()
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
  RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION gateway.users_mfa_activation_bootstrap_audit() FROM PUBLIC;

CREATE TRIGGER users_mfa_activation_bootstrap_audit
  AFTER INSERT OR UPDATE ON gateway.users
  FOR EACH ROW EXECUTE FUNCTION gateway.users_mfa_activation_bootstrap_audit();
