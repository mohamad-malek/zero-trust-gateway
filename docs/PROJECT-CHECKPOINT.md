# Project checkpoint — repository handoff

**Date:** 2026-12-05. **Last verified infrastructure commit:** `57f930c` (main, pushed; CI #3 successful according to the user's screenshot). **Current main:** `ae7d326` (Step 75B documentation, committed and pushed; local, `origin/main` and remote main verified equal on the Zorin host on 2026-12-05). **Last verified implementation milestone:** Step 74 acceptance review (Step 77 is implemented but not yet verified). Phase 1 operational baseline ready; Phase 2 started.

**Step 75B (documentation only, committed as `ae7d326`):** The shared documentation set was applied with a backup outside the repository (`~/sna12-backups/step75b-docs-20261204-115617/`), then corrected after owner and ChatGPT review: the accidental character in the ADR file was removed, planned final ports from reference section 4.2 were added to the IP plan, the CLI technology was documented, and the remaining reference automation requirements were listed in [phase status](phase1-status.md). No infrastructure, VM, SSH, firewall or database change was made. Private reference material is kept outside Git at `~/sna12-project-reference/`.

**Step 77 (NestJS API foundation) — implemented, under review, NOT complete:** Steps 77B–77D are implemented on local branch `feature/phase2-api-foundation`, created from `ae7d326`. The first implementation was reviewed (architecture provisionally accepted). Review corrections were applied: generic request-body errors, allowlisted startup messages, a sanitising logger that also covers NestJS internal error logs, `.env` start-command tests, stricter TypeScript, and product naming. They are **not staged, committed or pushed**, and the API CI workflow has not run on GitHub yet. Local evidence from a clean run (Claude Code, VS Code Flatpak, Node.js 24.23.0 / npm 11.21.3): `npm ci`, both audits (production: 0 findings), type check, ESLint, Prettier check, build, 81 unit tests and 44 E2E tests passed with 0 skipped. The compiled app was observed listening only on `127.0.0.1:3000` (kernel `/proc/net/tcp`) and answered `GET /api/v1/health` with `200 {"status":"ok"}`. The host-terminal `ss` listener check (procedure in HANDOFF) is still pending. Step 77 is complete only after ChatGPT review, user approval, commit, push and a green API CI run. See [HANDOFF](HANDOFF.md).

## Current state

- Six-node VirtualBox lab, Zorin controller, network `10.10.10.0/24` via `vboxnet1`; see [IP plan](ip-plan.md).
- FreeIPA `idp.aegis.test`, realm `AEGIS.TEST`, PostgreSQL 16 on IDP; gateway-only TLS database access. Dedicated runtime role `sna12_app`, DB `sna12_gateway` owned by postgres; migration/DDL ownership not decided.
- OpenSSH user CA on Gateway, separate FreeIPA X.509 CA for PostgreSQL; targets accept certificates only, and new target SSH connections must originate from Gateway. Ansible uses a short-lived certificate via Gateway; IDP has a separate management key path.
- Current lab SSH, firewall, TLS reload and Ansible convergence verified. See [phase status](phase1-status.md) and [ADRs](architecture-decisions.md) for evidence and constraints.
- Fresh Vagrant deployment, full initial bootstrap, change-path safety and recovery remain open. No progress percentage is asserted.
- Not yet implemented and tracked: final port policy (reference section 4.2), target services, Ansible `gateway`/`target`/`workstation` roles, `site.yml`/`teardown.yml`, `Makefile` and Ansible Vault. Final CLI technology is open (reference primary: Go + Cobra; allowed alternative: Node + Commander).
- API foundation (`api/`, Step 77, under review): NestJS 11.2.12 modular monolith on Node.js 24.23.0 ([ADR-013](architecture-decisions.md)), npm with an exact lockfile, loopback-only `127.0.0.1` binding, global prefix `/api/v1`, liveness endpoint `GET /api/v1/health`, and the API CI workflow `.github/workflows/api-ci.yml`. No Prisma, database, LDAP, authentication, RBAC or certificate code. Not deployed to the Gateway VM.

## Tracked requirements raised by Step 77

- The reference defines `/health` as reporting service, LDAP and DB status. Step 77 is liveness only; dependency status comes with the DB and LDAP tasks.
- The reference's `api/src/config/` reads `gateway.yaml`. Step 77 uses validated environment variables only.
- The reference suggests pnpm for a monorepo; the owner chose npm.
- Structured JSON logging (pino), input validation (class-validator or zod) and an nginx TLS reverse proxy on Gateway 443 are not implemented yet.
- 18 moderate dev-only `npm audit` findings (Jest → glob/minimatch); no production findings. See `api/README.md`.
- Unknown routes return NestJS's default 404 body, which echoes the requested path and query string. A generic 404 body is recommended as a follow-up.
- Repository naming: the product name is Zero-Trust Gateway. New product-facing files avoid academic identifiers and step numbers; development tracking stays in this checkpoint and in HANDOFF. Existing databases, infrastructure resources, accounts and the Phase 1 Ansible CI workflow are not renamed. The feature branch name is to be verified and possibly renamed on the host before committing.

## Next actions

1. ChatGPT reviews the Step 77 review-correction handoff and code; the owner approves.
2. Owner verifies the loopback listener on the host terminal (procedure in [HANDOFF](HANDOFF.md)), then verifies or renames the branch, stages, commits and pushes. Confirm that the API CI and Phase 1 CI runs succeed on that commit.
3. Review the original architecture and DB schema with the user before Step 78, including Prisma migration ownership versus the restricted `sna12_app` role and the final CLI technology. Detailed Phase 1 study may continue alongside implementation, rather than block it; review the required infrastructure concepts before related coding tasks.
4. Phase 2 proposed task order (unchanged): read-only project setup inspection (done), NestJS setup (Step 77, under review), Prisma schema/migrations/seed, LDAP/TOTP/JWT authentication, RBAC, access requests, SSH certificate management, simple gw-shell, CLI and end-to-end tests. These are task groupings, not a replacement for reference requirements. Use AI-assisted development with one bounded task at a time, user review, real test evidence and checkpoint updates. Do not implement risk engine or recording prematurely.

The private cumulative `SNA-12-CHECKPOINT.md`, Technical Study Report, original reference and full implementation conversation contain more detail. This repository handoff is intentionally concise; do not publish private transcripts or secrets. Historical entries in the cumulative checkpoint are not current instructions. Update this file after verified milestones.
