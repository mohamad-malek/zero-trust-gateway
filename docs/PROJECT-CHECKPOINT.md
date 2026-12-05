# Project checkpoint — repository handoff

**Date:** 2026-12-06. **Last verified infrastructure commit:** `57f930c`. **Current main:** `e451047` (merge of PR #2, Gate A database foundation). **Current work:** Gate B authentication on branch `feature/authentication`. It is implemented and under independent review. It is **not committed, and Gate B is not closed**. Phase 2 is in progress.

**Gate A (database foundation) — verified, approved, NOT committed:**

- **Scope:** Prisma 7.10.1 schema and three forward-only migrations in a `gateway` schema; migration role and restricted runtime role; CHECK constraints; audit hash chain (version 2, unambiguous timestamp encoding; legacy version-1 entries still verify); MFA activation limits (finite times, 15-minute lifetime, issuer required, owner-only audited bootstrap written by an AFTER trigger); idempotent seed; Prisma CLI trust pinned to the approved CA; local Docker PostgreSQL 16.16 fixture (`scripts/dev-db.sh`) with isolated `zt_dev` and `zt_test`, a separate test migration role, and an admin-owned fixture marker checked before any destructive test reset. Details: [ADR-014](architecture-decisions.md) and `api/README.md`.
- **Independent review:** Codex security review raised four blockers (reset guard, CLI TLS trust, audit timestamp encoding, MFA schema) and, on re-review, three narrower ones (column-level marker privileges, CLI trust directory, bootstrap audit trigger). All were fixed and Codex issued **COMMIT APPROVED**.
- **Evidence (local, 2026-12-05, Node.js 24.23.0):** real-database suite 161/161 passed on `zt_test` (two consecutive runs, 0 skipped); unit 107/107; E2E 44/44; type check, ESLint, Prettier, `prisma validate` and build passed; production `npm audit` 0 findings; high-level audit gate passed (18 moderate dev-only findings). Migrations 2 and 3 were applied to `zt_dev`: the 15 existing audit entries stayed byte-identical and the chain verifies; earlier migration checksums unchanged; `migrate diff` reports no drift; seed re-run created nothing.
- **Not done:** commit, push, GitHub CI run and merge. Not applied to the lab IDP database (needs an approved migration-role and ownership plan). Database tests do not run in CI. Deferred to later milestones: certificate issuance constraints, provisioning permissions, external audit anchoring, CI database tests, and separate runtime-role passwords for `zt_dev` and `zt_test`.

**Gate B (authentication) — implemented, under review, NOT committed, NOT closed:**

- **Scope:**
  - LDAPS password check against FreeIPA, through a service-account search, a user bind and a two-request search bound;
  - TOTP MFA enrollment with single-use activation codes issued by a `senior`;
  - login with 30-minute access tokens, and `GET /api/v1/me`;
  - a per-account PostgreSQL advisory attempt lock. All result writes are fenced on the lock session; if the lock is lost, the attempt is aborted and any bind in progress is cancelled;
  - confirmed-failure counting with a 5-failure / 15-minute lockout;
  - a durable **audit outbox** (fourth forward-only migration `20261206120000_audit_outbox`). The counter increment and the outbox event are written in one fenced transaction. A bounded `SECURITY DEFINER` delivery then appends exactly one chained audit entry;
  - an operator recovery command, `npm run audit:outbox`;
  - a corrected COMMIT classifier: rollback only when proven, and 08007/40003 treated as unknown, never retried.
  - Details: ADR-015 and `api/README.md`.
- **Review history:**
  - Security review findings H1, M1–M3 and L1–L2 were remediated.
  - The independent Codex review accepted lock-ownership fencing, the COMMIT classifier, the outbox architecture, exactly-once delivery and the schema-owner definer (Recommendation A, an accepted least-privilege limitation).
  - Two final corrections are implemented: migration 4 is one explicit transaction (atomic publication, with no `PUBLIC EXECUTE` window), and operator `inspect` checks backend termination before it reads evidence.
  - The final targeted re-review is pending.
- **Evidence (local, 2026-12-06, Node.js 24.23.0, guarded `zt_test`):**
  - Tests: unit 333/333; E2E 96/96 (previous run; no app code it covers changed since); real-database 166/166 in 7 suites (including migration-4 atomic publication); real-database authentication 121/121 in 9 suites, run sequentially.
  - Static checks and build: type check, ESLint, Prettier, `prisma validate` and `prisma generate`, and build all passed; `migrate diff` reports no drift.
  - Audits: production `npm audit` 0 findings; the high-level gate passed (18 moderate dev-only findings).
  - CLI smoke test on `zt_test`: the runtime role is refused; the operator `status`/`deliver` commands work.
  - Mutation checks: unfenced result writes, and the delivery function without its row lock or without its delivered check, each make tests fail.
  - Migrations: the three original migration checksums are unchanged and still match `zt_dev`.
  - `zt_dev`, read-only check: the 15 historical audit entries are byte-identical to the Gate A baseline and the chain verifies. The fourth migration is **not applied** to `zt_dev`.
- **Not done / prerequisites:**
  - focused independent review;
  - commit, push, CI and merge;
  - applying the fourth migration to `zt_dev`, and later to the lab IDP database (needs an approved migration plan);
  - live FreeIPA verification: certificate chain, service-account read rights, the paged results control and size limits, the DN format, and how FreeIPA's own lockout interacts with this API's counter;

**Step 75B (documentation only, committed as `ae7d326`):** The shared documentation set was applied with a backup outside the repository (`~/sna12-backups/step75b-docs-20261204-115617/`), then corrected after owner and ChatGPT review: the accidental character in the ADR file was removed, planned final ports from reference section 4.2 were added to the IP plan, the CLI technology was documented, and the remaining reference automation requirements were listed in [phase status](phase1-status.md). No infrastructure, VM, SSH, firewall or database change was made. Private reference material is kept outside Git at `~/sna12-project-reference/`.

**Step 77 (NestJS API foundation) — merged to main** as `689318a` (PR #1, merge `4cd1d65`; GitHub CI result not re-checked in this update). Historical review notes: Steps 77B–77D are implemented on local branch `feature/phase2-api-foundation`, created from `ae7d326`. The first implementation was reviewed (architecture provisionally accepted). Review corrections were applied: generic request-body errors, allowlisted startup messages, a sanitising logger that also covers NestJS internal error logs, `.env` start-command tests, stricter TypeScript, and product naming. They are **not staged, committed or pushed**, and the API CI workflow has not run on GitHub yet. Local evidence from a clean run (Claude Code, VS Code Flatpak, Node.js 24.23.0 / npm 11.21.3): `npm ci`, both audits (production: 0 findings), type check, ESLint, Prettier check, build, 81 unit tests and 44 E2E tests passed with 0 skipped. The compiled app was observed listening only on `127.0.0.1:3000` (kernel `/proc/net/tcp`) and answered `GET /api/v1/health` with `200 {"status":"ok"}`. The host-terminal `ss` listener check (procedure in HANDOFF) is still pending. Step 77 is complete only after ChatGPT review, user approval, commit, push and a green API CI run. See [HANDOFF](HANDOFF.md).

## Current state

- Six-node VirtualBox lab, Zorin controller, network `10.10.10.0/24` via `vboxnet1`; see [IP plan](ip-plan.md).
- FreeIPA `idp.aegis.test`, realm `AEGIS.TEST`, PostgreSQL 16 on IDP; gateway-only TLS database access. Dedicated runtime role `sna12_app`, DB `sna12_gateway` owned by postgres; migration/DDL ownership not decided.
- OpenSSH user CA on Gateway, separate FreeIPA X.509 CA for PostgreSQL; targets accept certificates only, and new target SSH connections must originate from Gateway. Ansible uses a short-lived certificate via Gateway; IDP has a separate management key path.
- Current lab SSH, firewall, TLS reload and Ansible convergence verified. See [phase status](phase1-status.md) and [ADRs](architecture-decisions.md) for evidence and constraints.
- Fresh Vagrant deployment, full initial bootstrap, change-path safety and recovery remain open. No progress percentage is asserted.
- Not yet implemented and tracked: final port policy (reference section 4.2), target services, Ansible `gateway`/`target`/`workstation` roles, `site.yml`/`teardown.yml`, `Makefile` and Ansible Vault. Final CLI technology is open (reference primary: Go + Cobra; allowed alternative: Node + Commander).
- API foundation (`api/`, Step 77, merged): NestJS 11.2.12 modular monolith on Node.js 24.23.0 ([ADR-013](architecture-decisions.md)), npm with an exact lockfile, loopback-only `127.0.0.1` binding, global prefix `/api/v1`, liveness endpoint `GET /api/v1/health`, and the API CI workflow `.github/workflows/api-ci.yml`. Gate A adds the database layer (staged, not committed); no LDAP, authentication, RBAC or certificate code yet. Not deployed to the Gateway VM.

## Tracked requirements raised by Step 77

- The reference defines `/health` as reporting service, LDAP and DB status. Step 77 is liveness only; dependency status comes with the DB and LDAP tasks.
- The reference's `api/src/config/` reads `gateway.yaml`. Step 77 uses validated environment variables only.
- The reference suggests pnpm for a monorepo; the owner chose npm.
- Structured JSON logging (pino), input validation (class-validator or zod) and an nginx TLS reverse proxy on Gateway 443 are not implemented yet.
- 18 moderate dev-only `npm audit` findings (Jest → glob/minimatch); no production findings. See `api/README.md`.
- Unknown routes return NestJS's default 404 body, which echoes the requested path and query string. A generic 404 body is recommended as a follow-up.
- Repository naming: the product name is Zero-Trust Gateway. New product-facing files avoid academic identifiers and step numbers; development tracking stays in this checkpoint and in HANDOFF. Existing databases, infrastructure resources, accounts and the Phase 1 Ansible CI workflow are not renamed. The feature branch name is to be verified and possibly renamed on the host before committing.

## Next actions

1. Focused independent Codex review of the Gate B outbox pass (migration, permission model, COMMIT classifier, recovery workflow).
2. After approval: the owner commits and pushes `feature/authentication`, checks the API CI and Phase 1 CI runs, then opens and merges the pull request.
3. Plan and approve applying migration 4 to `zt_dev`, then the lab IDP database change (migration role, schema ownership, all four migrations) with an operation and recovery plan.
4. Live FreeIPA verification of the authentication prerequisites listed above.
5. Phase 2 proposed task order (unchanged): RBAC, access requests, SSH certificate management, simple gw-shell, CLI and end-to-end tests. Work on one bounded task at a time, with user review, real test evidence and checkpoint updates. Do not implement the risk engine or recording prematurely.

The private cumulative `SNA-12-CHECKPOINT.md`, Technical Study Report, original reference and full implementation conversation contain more detail. This repository handoff is intentionally concise; do not publish private transcripts or secrets. Historical entries in the cumulative checkpoint are not current instructions. Update this file after verified milestones.
