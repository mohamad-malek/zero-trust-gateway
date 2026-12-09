# Phase 3 handoff

Branch `feature/session-recording-audit` is based on `beb0bd85c6c6c51b4a2aecb9fe1446124be5c66d`. The candidate is for local integration after Phase 2 acceptance.

## Current implementation

- The gateway shell records target output only. SSH starts after the recording header is written and synced. A write failure ends the relay and preserves an intact prefix when the filesystem can roll back the partial frame. Playback checks the size and SHA-256, derives the path from the session UUID and audits access.
- The shell sends an independent heartbeat and acknowledges an administrative termination after SSH closes. The API confirms termination only after that acknowledgment and certificate revocation. Deadline reconciliation records `ENDED`.
- Raw PTY input capture and ingestion are disabled. The earlier command prototype remains as source outside the gateway shell runtime. The command table is reserved and the application role has no access to it.
- Session cursors keep PostgreSQL timestamp precision. The additive migration preserves legacy recording metadata and requires verified size for playback. The termination transaction locks the session and checks and locks the operator’s account and senior membership.

## Verification

- Local review-fix run: 1,063 unit and process tests across 60 suites and 305 HTTP and compiled process tests across 13 suites. Typecheck, lint, formatting and Prisma schema validation passed.
- On 9 December 2026, `npm run test:db:sessions` passed 51 tests across three suites on the guarded local PostgreSQL 16.16 fixture. The suite applied all five migrations and tested an upgrade over populated Phase 2 data, including legacy recordings and stale live sessions. It also covered termination authorization and acknowledgment, deadline reconciliation, command ingestion refusal, timestamp pagination, corrupt recordings and recording failures with fake SSH.
- The Dashboard branch passed 10 frontend contract tests, a production build, five browser fixture groups and five browser groups against the real local API and PostgreSQL. The latter used a fake directory and simulated SSH acknowledgment. Real FreeIPA, SSH and Gateway HTTPS checks remain release gates.

## Integration and rollback

Use the [Phase 3 API contract](api/README.md#session-recording-and-termination-phase-3), [ADR-020](docs/architecture-decisions.md#adr-020-session-recording-termination-and-reconciliation-phase-3), and the Dashboard branch’s integration runbook. After Phase 2 acceptance, apply migration `20261209120000_session_recording_commands` with the migration role over verified TLS. Install the matching API artifact and shell closure together. Configure `/var/lib/gw/recordings` as `2750 gwshell:gwapi` and use the same directory in the shell and API configurations.

To roll back, restore the previous API artifact and matching shell closure under maintenance isolation. Keep the additive migration and existing recordings. Restore code and configuration without reverting the live KRL or accepted Phase 2 security settings.
