# Project checkpoint — repository handoff

**Date:** 2026-12-05. **Last verified infrastructure commit:** `57f930c` (main, pushed; CI #3 successful according to the user's screenshot). **Current main:** `4cd1d65` (merge of PR #1, `feature/api-foundation`; local `main` and `origin/main` equal in the local clone on 2026-12-05). **Current work:** Gate A database foundation on branch `feature/database-authentication`, verified and independently approved, **staged for review; commit, push, CI and merge pending**. Phase 1 operational baseline ready; Phase 2 in progress.

**Gate A (database foundation) — verified, approved, NOT committed:**

- **Scope:** Prisma 7.10.1 schema and three forward-only migrations in a `gateway` schema; migration role and restricted runtime role; CHECK constraints; audit hash chain (version 2, unambiguous timestamp encoding; legacy version-1 entries still verify); MFA activation limits (finite times, 15-minute lifetime, issuer required, owner-only audited bootstrap written by an AFTER trigger); idempotent seed; Prisma CLI trust pinned to the approved CA; local Docker PostgreSQL 16.16 fixture (`scripts/dev-db.sh`) with isolated `zt_dev` and `zt_test`, a separate test migration role, and an admin-owned fixture marker checked before any destructive test reset. Details: [ADR-014](architecture-decisions.md) and `api/README.md`.
- **Independent review:** Codex security review raised four blockers (reset guard, CLI TLS trust, audit timestamp encoding, MFA schema) and, on re-review, three narrower ones (column-level marker privileges, CLI trust directory, bootstrap audit trigger). All were fixed and Codex issued **COMMIT APPROVED**.
- **Evidence (local, 2026-12-05, Node.js 24.23.0):** real-database suite 161/161 passed on `zt_test` (two consecutive runs, 0 skipped); unit 107/107; E2E 44/44; type check, ESLint, Prettier, `prisma validate` and build passed; production `npm audit` 0 findings; high-level audit gate passed (18 moderate dev-only findings). Migrations 2 and 3 were applied to `zt_dev`: the 15 existing audit entries stayed byte-identical and the chain verifies; earlier migration checksums unchanged; `migrate diff` reports no drift; seed re-run created nothing.
- **Not done:** commit, push, GitHub CI run and merge. Not applied to the lab IDP database (needs an approved migration-role and ownership plan). Database tests do not run in CI. Deferred to later milestones: certificate issuance constraints, provisioning permissions, external audit anchoring, CI database tests, and separate runtime-role passwords for `zt_dev` and `zt_test`.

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

1. Owner approves the staged Gate A change set, then commits and pushes `feature/database-authentication`. Confirm that the API CI and Phase 1 CI runs succeed, then open and merge the pull request.
2. Plan the lab IDP database change for Gate A (migration role, schema ownership, applying the three migrations) with an operation and recovery plan before any lab change.
3. Gate B (authentication: LDAP/TOTP/JWT) starts only after Gate A is merged and the user approves its plan.
4. Phase 2 proposed task order (unchanged): Prisma schema/migrations/seed (Gate A, staged), LDAP/TOTP/JWT authentication, RBAC, access requests, SSH certificate management, simple gw-shell, CLI and end-to-end tests. Use one bounded task at a time, user review, real test evidence and checkpoint updates. Do not implement risk engine or recording prematurely.

The private cumulative `SNA-12-CHECKPOINT.md`, Technical Study Report, original reference and full implementation conversation contain more detail. This repository handoff is intentionally concise; do not publish private transcripts or secrets. Historical entries in the cumulative checkpoint are not current instructions. Update this file after verified milestones.
