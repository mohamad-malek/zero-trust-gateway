# Project checkpoint — repository handoff

**Date:** 2026-12-06. **Last verified infrastructure commit:** `57f930c`. **Current main:** `2e9536c68d610ed830037767fc42b69a6d1527ae` (merge of PR #4, Gate C RBAC and access requests; feature commit `89b1d12`). **Verified Phase 2 progress:** 4/8 milestones = 50% (API foundation, database foundation, authentication, RBAC and access requests). **Current work:** Gate D (SSH certificates and revocation) on branch `feature/ssh-certificates-revocation`, based on `2e9536c`: implemented and locally tested, **not committed, not closed**. Phase 3 has not started. Nothing is deployed.

**Gate A (database foundation) — CLOSED.** PR #2 merged at `e451047e943a77a0caa6c0939ba173410303d576` (feature commit `943e439`); main push CI for that SHA: API CI run 47561181013 and Phase 1 - Ansible CI run 47561180991 both successful.

- **Scope:** Prisma 7.10.1 schema and forward-only migrations in a `gateway` schema; migration role and restricted runtime role; CHECK constraints; audit hash chain (version 2; legacy version-1 entries still verify); MFA activation limits; idempotent seed; Prisma CLI trust pinned to the approved CA; local Docker PostgreSQL 16.16 fixture (`scripts/dev-db.sh`) with isolated `zt_dev` and `zt_test` and an admin-owned fixture marker checked before any destructive test reset. Details: [ADR-014](architecture-decisions.md) and `api/README.md`.
- **Review:** independent Codex review, all blockers fixed, **COMMIT APPROVED**.
- **Not done:** not applied to the lab IDP database; database tests do not run in CI.

**Gate B (authentication) — CLOSED.** Feature commit `05a3234`; PR #3 merged at `85763ad1658e01fb27f33c6b17a739b6e7f56736`; main push CI for that SHA: API CI run 47585127123 and Phase 1 - Ansible CI run 47585127121 both successful.

- **Scope:** LDAPS search-then-bind against FreeIPA (stable `ipaUniqueID` identity, explicit provisioning); TOTP MFA with single-use activation codes issued by a `senior` and an audited operator bootstrap; AES-256-GCM secret storage; separate access and enrollment tokens (30-minute HS256 access JWT); per-request database re-check of account state and roles; per-account PostgreSQL attempt lock with fenced result writes; 5-failure / 15-minute lockout; per-source throttle; durable audit outbox (fourth forward-only migration `20261206120000_audit_outbox`, checksum prefix `1e064557`) with operator recovery (`npm run audit:outbox`); unknown COMMIT outcomes never retried. Details: ADR-015 and `api/README.md`.
- **Review:** independent Codex final **COMMIT APPROVED**. The trusted non-superuser schema-owner `SECURITY DEFINER` is an accepted, documented least-privilege limitation.
- **Evidence at closure (local, Node.js 24.23.0, guarded `zt_test`):** unit 333, real-database 166 (7 suites), real-database authentication 121 (9 suites), HTTP E2E 96 (earlier run); static checks and build passed; production `npm audit` 0 findings (18 moderate dev-only). `zt_dev` read-only: 15 historical audit entries unchanged, chain valid, three original migrations intact, migration 4 not applied. Owner manual demo on loopback with a simulated directory and real `zt_test` succeeded.
- **Deployment prerequisites (unchanged):** apply migration 4 to `zt_dev` and later the lab IDP database only with an approved operation and recovery plan; live FreeIPA verification (certificate chain, service-account attribute access, paging and size limits, DN format, FreeIPA lockout interaction); no external audit journal; MFA lost-device recovery not designed; source throttle is per process; disabling a user only in FreeIPA does not revoke an issued token before expiry.

**Gate C (RBAC and access requests) — CLOSED.** Feature commit `89b1d12`; PR #4 merged at `2e9536c68d610ed830037767fc42b69a6d1527ae`; main push CI for that SHA: API CI run 47670206469 and Phase 1 - Ansible CI run 47670206426 both successful; local main synchronization verified. The notes below are the pre-merge record.

- **Scope:** `GET /api/v1/servers`, `POST /api/v1/access/requests`, `GET /api/v1/access/requests/:id` (new `api/src/access/` module). Additive RBAC from PostgreSQL (seed matrix is data); one-statement snapshot decision as linearization point; final `APPROVED`/`DENIED` row with `decision_method = RBAC`, SQL `NULL` risk fields, `decided_by` `NULL`, validated TCP peer source address, and an `access.request.decided` audit event in the same transaction; unknown COMMIT outcome never retried; owner-only lookups; no certificates, sessions, `PENDING` rows or manual approvals. No migration, grant or dependency added. Details: ADR-016 and `api/README.md` ("RBAC and access requests").
- **Evidence (local working tree, uncommitted, 2026-12-06, Node.js 24.23.0 / npm 11.21.3, Claude Code in VS Code):** `typecheck`, `lint`, `format:check`, `prisma:validate` exit 0; `npm test` 496/496 (31 suites); `npm run test:e2e` 152/152 (7 suites, includes the build; both host-conditional startup cases ran and passed: kernel LISTEN check and non-loopback refusal); `test:db` 166/166 (7); `test:db:auth` 121/121 (9); `test:db:access` 26/26 (1); 0 skipped in every suite; `npm audit --omit=dev` 0 vulnerabilities; `npm audit --audit-level=high` exit 0 (18 moderate, development only). Database suites ran only on the guarded disposable `zt_test`. `zt_dev` read-only check (READ ONLY transaction, TLS 1.3): 15 audit entries, chain valid; migrations 1–3 checksums match; migration 4 (`audit_outbox`) not applied; 0 `access_requests` rows. No CI run, no live FreeIPA, VM or deployment evidence yet.
- **Review remediation (2026-12-06):** two independent reviews moved the lockout cutoff to `transaction_timestamp()`; a third (host CLI) required (1) an operator-visible unknown-COMMIT log in production: an exact-match allowlisted safe event (`src/common/safe-log-events.ts`, the only `SafeConsoleLogger` change; authentication error logs unchanged and still withheld), and (2) protection of the shared 10-connection Prisma pool: bounded, queue-free write admission (4 decision transactions per process, generic `503` with `Retry-After: 1` over the limit). A fourth (host CLI) found that POSTs still reached the pool through the access token guard's account lookup before write admission: `POST /access/requests` now has its own guard (local token check, then one of 4 queue-free permits per process, then the unchanged shared `AccessTokenGuard`), so lookups and decision transactions together use at most 4 pooled connections; the shared guard and all `GET` and authentication routes are unchanged. A deterministic real-database test now pauses the decision transaction before its facts snapshot to check the lockout boundary for `POST`; `GET /servers` cannot be paused without a production hook (documented).
- **Last independent review (host CLI Codex, thread `01a24b8b-9ce6-7263-8c57-c14fdd3ce649`): needs-attention / CHANGES REQUIRED.** Two availability findings remain **open, not fixed**: (1) **High:** a transaction start timeout (`maxWait`) can release both permits before the connection is returned, so a stalled start can let POSTs use more than 4 pooled connections; (2) **Medium:** a stalled account lookup keeps its POST permit, so four stalled lookups refuse every later POST with `503` until they settle. **Owner decision (2026-12-06):** accepted as documented limitations for the isolated, single-process university MVP; no more security hardening in this gate. Future mitigations are in ADR-016. This is not an independent approval.
- **Functional demonstration (2026-12-06, guarded `zt_test`, simulated directory, real password + TOTP login, app on 127.0.0.1; scratchpad script, not in the repository; exit 0):** junior user: `web01` → `201 APPROVED` (`ssh_grant`, 15 min, `RBAC`); `db01` → `201 DENIED` (`no_ssh_grant`); no token or an invalid token → `401`; the owner reads their request → `200`, another user and a random id → the same `404`; 2 stored requests with 2 matching `access.request.decided` audit events, `audit_log_verify()` valid. `zt_dev` was not accessed for this step.
- **Next-gate prerequisite:** public-key binding for certificate issuance (validated OpenSSH key, fingerprint, single use, freshness, re-check of current authorization). An approved row alone must never authorize signing.
- **Closure:** merged and CI green (above); the two availability findings remain accepted limitations (ADR-016).

**Gate D (SSH certificates and revocation) — implemented, NOT committed, NOT closed.** Branch `feature/ssh-certificates-revocation` (working tree, uncommitted).

- **Scope:** optional Ed25519 `publicKey` on `POST /api/v1/access/requests`. For an `APPROVED` decision, a second transaction rechecks current data and then signs:
  - **Recheck** (one snapshot): account, grants, target, approval at most 60 s old, single use, principal.
  - **Signing:** `ssh-keygen -s <CA public key> -U` through a dedicated `ssh-agent`, so the CA stays passphrase protected and the API never reads the private key.
  - **Certificate profile:** at most 15 minutes, `force-command`, key ID = request id, principal = username.
  - **Release:** the certificate is fully verified, and released only after the row and the `certificate.issued` audit event have committed.
  - **Revocation:** `POST /api/v1/certificates/:id/revoke` (owner or a current `senior`) commits the row and the audit event first, then publishes the OpenSSH KRL with every revoked serial of the CA. Publication only adds entries; all KRL writers are serialized by a Gateway-local `flock` (`/usr/bin/flock`). A failed publication returns `503` and logs an allowlisted operator event; a repeated revocation verifies and repairs the KRL.
  - **Admission:** the revoke route shares the Gate C request admission.
  - **Recovery:** a manual stale-KRL procedure, `npm run krl:recover -- lockdown | reconcile`.

  No migration, grant or npm dependency was added. Details: ADR-017 and `api/README.md` ("SSH certificates and revocation", "KRL recovery").
- **Owner design approvals (before implementation):** `ssh-agent` custody; inline issuance in the same `POST`; revocation by the owner or `senior`; `force-command` in the certificate.
- **Independent reviews (Codex, 2026-12-06):**
  1. CHANGES REQUIRED, three findings, all fixed:
     - KRL lost updates (database advisory lock replaced by a Gateway-local `flock`);
     - revocation consistency (commit first, repair on repeat, no swallowed `fsync`);
     - request admission on the revoke route.
  2. The follow-up confirmed those fixes and raised one High finding, unsafe stale-KRL restoration. This is now a manual procedure:
     - isolate user SSH access with a control independent of the KRL for the whole recovery, including on any `fsync` or put-back failure, keeping maintenance or VM console access; re-enable it only after successful reconciliation and verification;
     - stop the API, then lock down (the user CA key is revoked in the KRL) **before** any stale content is restored;
     - reconcile from the lockdown state with database, KRL and unknown-`COMMIT` serials;
     - install in two steps (complete and still locked, then complete and unlocked); if the last directory `fsync` fails, the locked KRL is put back;
     - separate maintenance access is preserved.
  3. Correction requests after that (mandatory order, `fsync` failure after rename) are applied. **No independent approval yet.**
- **Evidence (local, Node.js 24.23.0, guarded disposable `zt_test` only, temporary test CAs only; `zt_dev` not written):**
  - **After the first review fixes (full run):**
    - `typecheck`, `lint`, `format:check`, `prisma:validate`, `build` exit 0;
    - `npm test` 639/639 (39 suites);
    - `npm run test:e2e` 156/156;
    - `test:db` 166/166 (7);
    - `test:db:auth` 121/121 (9);
    - `test:db:access` 26/26 (1);
    - `test:db:certificates` 26/26;
    - all exit 0;
    - `npm audit --omit=dev` 0 vulnerabilities (Gate D implementation run; no dependency change since).
  - **After the stale-KRL recovery and its corrections (focused run):**
    - `typecheck`, `lint`, `format:check`, `prisma:validate` exit 0;
    - certificate and common unit tests 216/216 (13 suites), exit 0;
    - `test:db:certificates` 28/28 (2 suites; the script now builds first), exit 0.
    - **Not re-run** after the recovery changes: the full unit, E2E and other database suites.
  - **Recovery demonstration** (real compiled CLI, full app on `zt_test`, real OpenSSH):
    - Setup: a stale KRL lacked two acknowledged revocations and one KRL-only revocation (unknown `COMMIT`).
    - During lockdown: all four certificates were refused, and a maintenance key was not.
    - Reconcile was refused without the unknown-`COMMIT` id, and succeeded with it.
    - Afterwards: the three revoked certificates are refused, and an unrelated certificate is accepted.
  - **Directory `fsync` failures** (simulated): when the last directory `fsync` fails after the rename, the lockdown is put back. With that step disabled, the test fails.
  - All revocation checks are `ssh-keygen -Q` KRL queries.
- **Limitations:**
  - **No SSH login was tested** (no `sshd` in the sandbox). Real `sshd` enforcement (`TrustedUserCAKeys`, `RevokedKeys`, `force-command`, the lockdown) must be verified at **Gate G** integration, before normal Gateway SSH is enabled.
  - **Not deployed:** the live CA custody (agent, socket permissions, operator unlock), the Gateway `sshd` configuration, the initial KRL and `/usr/bin/flock` availability.
  - **Recovery** is manual and an outage for users (not for maintenance). KRL entries made outside the API after the base was written must be re-added by hand. A locked-down KRL must never be copied to the targets.
  - **Unpublished revocations:** a committed revocation whose KRL publication failed is effective only in the database until the revocation is repeated (at most 15 minutes of certificate validity).
  - **Other:**
    - revocation does not end open sessions;
    - the KRL is not pruned;
    - no `source-address` restriction;
    - the certificate text is not stored.
- **Not done:** independent approval, owner review, commit, push, CI and merge.

**Step 75B (documentation only, committed as `ae7d326`):** The shared documentation set was applied with a backup outside the repository (`~/sna12-backups/step75b-docs-20261204-115617/`), then corrected after owner and ChatGPT review: the accidental character in the ADR file was removed, planned final ports from reference section 4.2 were added to the IP plan, the CLI technology was documented, and the remaining reference automation requirements were listed in [phase status](phase1-status.md). No infrastructure, VM, SSH, firewall or database change was made. Private reference material is kept outside Git at `~/sna12-project-reference/`.

**Step 77 (NestJS API foundation) — merged to main** as `689318a` (PR #1, merge `4cd1d65`; GitHub CI result not re-checked in this update). Historical review notes: Steps 77B–77D are implemented on local branch `feature/phase2-api-foundation`, created from `ae7d326`. The first implementation was reviewed (architecture provisionally accepted). Review corrections were applied: generic request-body errors, allowlisted startup messages, a sanitising logger that also covers NestJS internal error logs, `.env` start-command tests, stricter TypeScript, and product naming. They are **not staged, committed or pushed**, and the API CI workflow has not run on GitHub yet. Local evidence from a clean run (Claude Code, VS Code Flatpak, Node.js 24.23.0 / npm 11.21.3): `npm ci`, both audits (production: 0 findings), type check, ESLint, Prettier check, build, 81 unit tests and 44 E2E tests passed with 0 skipped. The compiled app was observed listening only on `127.0.0.1:3000` (kernel `/proc/net/tcp`) and answered `GET /api/v1/health` with `200 {"status":"ok"}`. The host-terminal `ss` listener check (procedure in HANDOFF) is still pending. Step 77 is complete only after ChatGPT review, user approval, commit, push and a green API CI run. See [HANDOFF](HANDOFF.md).

## Current state

- Six-node VirtualBox lab, Zorin controller, network `10.10.10.0/24` via `vboxnet1`; see [IP plan](ip-plan.md).
- FreeIPA `idp.aegis.test`, realm `AEGIS.TEST`, PostgreSQL 16 on IDP; gateway-only TLS database access. Dedicated runtime role `sna12_app`, DB `sna12_gateway` owned by postgres; migration/DDL ownership not decided.
- OpenSSH user CA on Gateway, separate FreeIPA X.509 CA for PostgreSQL; targets accept certificates only, and new target SSH connections must originate from Gateway. Ansible uses a short-lived certificate via Gateway; IDP has a separate management key path.
- Current lab SSH, firewall, TLS reload and Ansible convergence verified. See [phase status](phase1-status.md) and [ADRs](architecture-decisions.md) for evidence and constraints.
- Fresh Vagrant deployment, full initial bootstrap, change-path safety and recovery remain open. No progress percentage is asserted.
- Not yet implemented and tracked: final port policy (reference section 4.2), target services, Ansible `gateway`/`target`/`workstation` roles, `site.yml`/`teardown.yml`, `Makefile` and Ansible Vault. Final CLI technology is open (reference primary: Go + Cobra; allowed alternative: Node + Commander).
- API foundation (`api/`, Step 77, merged): NestJS 11.2.12 modular monolith on Node.js 24.23.0 ([ADR-013](architecture-decisions.md)), npm with an exact lockfile, loopback-only `127.0.0.1` binding, global prefix `/api/v1`, liveness endpoint `GET /api/v1/health`, and the API CI workflow `.github/workflows/api-ci.yml`. Gate A (database layer), Gate B (authentication) and Gate C (RBAC and access requests) are merged. Gate D (SSH certificates and revocation) is implemented on its feature branch, not committed. Not deployed to the Gateway VM.

## Tracked requirements raised by Step 77

- The reference defines `/health` as reporting service, LDAP and DB status. Step 77 is liveness only; dependency status comes with the DB and LDAP tasks.
- The reference's `api/src/config/` reads `gateway.yaml`. Step 77 uses validated environment variables only.
- The reference suggests pnpm for a monorepo; the owner chose npm.
- Structured JSON logging (pino), input validation (class-validator or zod) and an nginx TLS reverse proxy on Gateway 443 are not implemented yet.
- 18 moderate dev-only `npm audit` findings (Jest → glob/minimatch); no production findings. See `api/README.md`.
- Unknown routes return NestJS's default 404 body, which echoes the requested path and query string. A generic 404 body is recommended as a follow-up.
- Repository naming: the product name is Zero-Trust Gateway. New product-facing files avoid academic identifiers and step numbers; development tracking stays in this checkpoint and in HANDOFF. Existing databases, infrastructure resources, accounts and the Phase 1 Ansible CI workflow are not renamed. The feature branch name is to be verified and possibly renamed on the host before committing.

## Next actions

1. Gate D: owner review, then a targeted independent review of the stale-KRL recovery corrections. If approved, the owner commits and pushes `feature/ssh-certificates-revocation`, checks CI, then opens and merges the pull request.
2. Gate G integration (before normal Gateway SSH is enabled):
   - deploy the CA custody, the Gateway `sshd` configuration and the initial KRL with an approved operation and recovery plan;
   - verify real `sshd` enforcement: certificate login, `force-command`, revoked certificates refused, lockdown refusing user certificates while maintenance access works, and the independent user-SSH isolation used during KRL recovery.
3. Plan and approve applying migration 4 to `zt_dev`, then the lab IDP database change, with an operation and recovery plan.
4. Live FreeIPA verification of the authentication prerequisites listed above.
5. Remaining Phase 2 order: simple gw-shell, CLI (final CLI technology to be reviewed with the owner), end-to-end tests. Do not implement the risk engine or recording prematurely.

The private cumulative `SNA-12-CHECKPOINT.md`, Technical Study Report, original reference and full implementation conversation contain more detail. This repository handoff is intentionally concise; do not publish private transcripts or secrets. Historical entries in the cumulative checkpoint are not current instructions. Update this file after verified milestones.
