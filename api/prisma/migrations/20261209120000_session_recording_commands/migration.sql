-- Phase 3: session recording metadata, liveness, termination requests and
-- observed commands. Forward-only and additive: no existing column, row,
-- constraint or audit entry is changed.
--
--   sessions.last_heartbeat_at        last liveness report of the gateway
--                                     shell process (internal heartbeat)
--   sessions.terminate_requested_*    an administrator's termination request
--                                     (who, when, why); set once
--   sessions.recording_bytes          size the shell reported with the digest
--   sessions.recording_truncated      the size limit or a write error stopped
--                                     the recording before the session ended
--   sessions.commands_dropped         observed lines that never reached the API
--   commands                          observed terminal input (PTY_INPUT) or,
--                                     later, executed commands (AUDITD)
--
-- Command auditing is unavailable. The runtime role has no commands grants.
-- Existing recording path/digest values with no verified size remain
-- untouched and unavailable for playback.

BEGIN;
SET LOCAL lock_timeout = '5s';

-- CreateEnum
CREATE TYPE "command_category" AS ENUM ('SAFE', 'SENSITIVE', 'DANGEROUS', 'UNCLASSIFIED');

-- CreateEnum
CREATE TYPE "command_source" AS ENUM ('PTY_INPUT', 'AUDITD');

-- AlterTable
ALTER TABLE "sessions" ADD COLUMN     "commands_dropped" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "last_heartbeat_at" TIMESTAMPTZ(6),
ADD COLUMN     "recording_bytes" BIGINT,
ADD COLUMN     "recording_truncated" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "terminate_reason" TEXT,
ADD COLUMN     "terminate_requested_at" TIMESTAMPTZ(6),
ADD COLUMN     "terminate_requested_by" UUID;

-- CreateTable
CREATE TABLE "commands" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "session_id" UUID NOT NULL,
    "seq" INTEGER NOT NULL,
    "ts" TIMESTAMPTZ(6) NOT NULL DEFAULT clock_timestamp(),
    "offset_ms" INTEGER,
    "command" TEXT NOT NULL,
    "category" "command_category" NOT NULL,
    "risk_score" SMALLINT,
    "source" "command_source" NOT NULL,
    "edited" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "commands_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "commands_session_id_ts_idx" ON "commands"("session_id", "ts");

-- CreateIndex
CREATE UNIQUE INDEX "commands_session_id_source_seq_key" ON "commands"("session_id", "source", "seq");

-- CreateIndex
CREATE INDEX "sessions_terminate_requested_by_idx" ON "sessions"("terminate_requested_by");

-- AddForeignKey
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_terminate_requested_by_fkey" FOREIGN KEY ("terminate_requested_by") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE RESTRICT;

-- AddForeignKey
ALTER TABLE "commands" ADD CONSTRAINT "commands_session_id_fkey" FOREIGN KEY ("session_id") REFERENCES "sessions"("id") ON DELETE RESTRICT ON UPDATE RESTRICT;

-- ---------------------------------------------------------------------
-- Rules Prisma cannot express
-- ---------------------------------------------------------------------
ALTER TABLE gateway.sessions
  ADD CONSTRAINT sessions_terminate_request_complete
    CHECK ((terminate_requested_at IS NULL) = (terminate_requested_by IS NULL)
       AND (terminate_requested_at IS NULL) = (terminate_reason IS NULL)),
  ADD CONSTRAINT sessions_terminate_reason_length
    CHECK (terminate_reason IS NULL
           OR (char_length(terminate_reason) BETWEEN 1 AND 200
               AND terminate_reason = btrim(terminate_reason))),
  ADD CONSTRAINT sessions_terminate_after_start
    CHECK (terminate_requested_at IS NULL OR terminate_requested_at >= started_at),
  ADD CONSTRAINT sessions_heartbeat_finite
    CHECK (last_heartbeat_at IS NULL OR isfinite(last_heartbeat_at)),
  -- Recording paths are produced by the API from the session id only.
  ADD CONSTRAINT sessions_recording_path_format
    CHECK (recording_bytes IS NULL
           OR recording_path ~ '^(/[A-Za-z0-9._-]+)+/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.cast$'),
  ADD CONSTRAINT sessions_recording_metadata_together
    CHECK (recording_bytes IS NULL
           OR (recording_path IS NOT NULL AND recording_sha256 IS NOT NULL)),
  ADD CONSTRAINT sessions_recording_bytes_non_negative
    CHECK (recording_bytes IS NULL OR recording_bytes >= 0),
  ADD CONSTRAINT sessions_commands_dropped_non_negative
    CHECK (commands_dropped >= 0);

ALTER TABLE gateway.commands
  ADD CONSTRAINT commands_seq_positive CHECK (seq >= 1),
  ADD CONSTRAINT commands_offset_range
    CHECK (offset_ms IS NULL OR (offset_ms >= 0 AND offset_ms <= 7200000)),
  ADD CONSTRAINT commands_text_bounded
    CHECK (char_length(command) BETWEEN 1 AND 1000 AND command !~ '[[:cntrl:]]'),
  ADD CONSTRAINT commands_risk_score_range
    CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 10000),
  ADD CONSTRAINT commands_ts_finite CHECK (isfinite(ts));

REVOKE ALL ON gateway.commands FROM PUBLIC, sna12_app;

-- Membership is deliberately not UPDATE-able by the runtime role. The
-- owner takes the row locks without extending the runtime table grants.
CREATE FUNCTION gateway.lock_session_terminator(actor_id uuid)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM 1
    FROM gateway.users u
    JOIN gateway.user_roles ur ON ur.user_id = u.id
    JOIN gateway.roles r ON r.id = ur.role_id
   WHERE u.id = actor_id
     AND u.status = 'ACTIVE'
     AND u.mfa_enabled
     AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
     AND r.name = 'senior'
     FOR SHARE OF u, ur, r;
  RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION gateway.lock_session_terminator(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway.lock_session_terminator(uuid) TO sna12_app;

COMMIT;
