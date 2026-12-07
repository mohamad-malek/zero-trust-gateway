# Project checkpoint — repository handoff

**Date:** 2026-12-06. **Last verified infrastructure commit** `57f930c`. **Verified main baseline** `a1e93883e51ffcf7437428e649c6f6a84a40b06a` (PR #6, Gate E gateway shell). **Verified Phase 2 progress** 6/8 milestones (75%). **Current work** Gate F CLI on `feature/cli`, implemented and locally tested, pending owner review and CI. Phase 3 has not started. The Phase 2 application has not been deployed to the lab.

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

**Gate D (SSH certificates and revocation) — CLOSED.** Feature commit `41c1151`; PR #5 merged at `37d649d62b66ba92f7635bb0233f90855fbb9bd7`. Verified in the repository on 2026-12-06: `main`, `origin/main` and the Gate E branch base are all `37d649d`, and `41c1151` is the second parent of that merge. **Not verified from this environment:** the GitHub CI results of the main push for `37d649d` (no GitHub access here); the owner should confirm them. The notes below are the pre-merge record (the evidence counts were taken before the merge).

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
  - **Recovery** is manual and an outage for users (not for maintenance). KRL entries made outside the API after the base was written must be re-added by hand **and verified before the user SSH isolation is lifted** (corrected order, G5-2; procedure in `api/README.md`, "KRL recovery", steps 7 and 8). A locked-down KRL must never be copied to the targets.
  - **Unpublished revocations:** a committed revocation whose KRL publication failed is effective only in the database until the revocation is repeated (at most 15 minutes of certificate validity).
  - **Other:**
    - revocation does not end open sessions;
    - the KRL is not pruned;
    - no `source-address` restriction;
    - the certificate text is not stored.
- **Closure:** merged (above). Still open and unchanged: real `sshd` enforcement and the live CA, KRL and `sshd` deployment are **Gate G**; no SSH login has been tested.

**Gate E (gateway shell) — CLOSED as a development milestone.** Feature commit `cd7b4a8`, merged through PR #6 at `a1e93883e51ffcf7437428e649c6f6a84a40b06a`. Both main push workflows passed on that SHA. Deployment and live enforcement remain Gate G work. [API CI run 47697585837](https://github.com/mohamad-malek/zero-trust-gateway/actions/runs/47697585837) · [Ansible CI run 47697585834](https://github.com/mohamad-malek/zero-trust-gateway/actions/runs/47697585834) · [ADR-018](architecture-decisions.md) · [Gateway shell setup](../gw-shell/README.md)

- **Scope:** forced command `gw-shell` in two stages (front stage as the user, session stage as service account `gwshell` through a one-command `sudo` rule); `POST /internal/grants/check` and `POST /internal/sessions/:id/end` (loopback peer plus a service token whose SHA-256 digest is the only thing the API stores); atomic one-session-per-certificate claim under a certificate row lock; a distinct second-hop certificate (`hop2:<user>`, key ID = session UUID, `source-address`, `permit-pty`, at most 120 s) signed through the existing CA agent for a throw-away Ed25519 key; `ssh -tt` with strict host keys, no forwarding, no `ProxyJump`; relay with deadline, signals, cleanup and `session.started` / `session.denied` / `session.ended` audit events. No migration, grant or dependency was added. No session recording, command auditing, risk scoring, dashboard or CLI.
- **Owner decisions (2026-12-06):** the four MVP design decisions were accepted, subject to the final verification below: principal `hop2:<user>` with per-user target accounts; service account `gwshell` with the sudo rule; the token-digest scheme; one session per certificate.
- **Final verification (2026-12-06, bounded):**
  - **Identity and metadata:** the OS identity is `SUDO_USER` (set by sudo; `env_reset`, three kept variables). Forged `SSH_USER_AUTH` content or location is refused (path pattern, `O_NOFOLLOW`, owner, mode, one `publickey` line). Even a file the user writes can only hold a certificate the CA signed, whose principal, key ID, serial and key fingerprint match a database row owned by that same account, so it cannot name anyone else's certificate. Direct invocation of the session stage cannot reach the API: as the user it cannot read the token (owner `gwshell`, mode `0400`, checked on open); as root it is refused; without sudo there is no `SUDO_USER`. `sessionIdentity` is unit tested (root, Ansible principal, `hop2:` principal, bad uid, multi-line certificate).
  - **Isolation:** the compiled session stage loads only the standard library and six repository files (traced with a require hook: no `@nestjs`, no `node_modules`; `ssh-keygen.js` contains the signing code but the stage only calls its key-generation helper and is given no agent socket); no `SSH_AUTH_SOCK`/`SSH_CA_*` reference in `gw-shell/` or `sessions/` outside the API-side signer; ssh runs with `IdentityAgent=none` and a clean environment. The API alone holds the CA agent socket.
  - **Principal separation:** first-hop (`<user>`, `force-command`, 15 min), second-hop (`hop2:<user>`, `source-address`, no `force-command`) and the Ansible principal `sna12-test` cannot be signed or accepted under each other's profile (real OpenSSH tests, including a maintenance certificate and a second-hop certificate presented as first-hop).
  - **Credential only after commit:** the second-hop certificate is signed inside the claim transaction but returned only after `COMMIT` is acknowledged. New real test: a deferred constraint trigger on `zt_test` makes PostgreSQL refuse the `COMMIT`; result `503`, no certificate in the body, no session row, no audit event, and the claim is not used up. The earlier lost-acknowledgement test (commit succeeded, answer lost) also withholds the certificate and uses the claim up.
  - **Deadline and orphans (defect found and fixed):** the in-process deadline already stopped ssh (`SIGTERM`, then `SIGKILL`). But if the session stage itself died by `SIGKILL`, the ssh process kept running with no bound (certificate expiry does not end an established connection). Fix: ssh now runs under `/usr/bin/timeout` limited to the authorized duration plus 5 s, with `--kill-after`; stop requests go to `timeout`, and the final `SIGKILL` goes to its process group. New compiled-code test (`api/test/gw-shell-orphan.e2e-spec.ts`): the session stage is killed with `SIGKILL`, the fake ssh survives at that moment and is gone after the backstop; with the wrapper bypassed the test fails.
  - **Mutation B hang explained:** removing the duplicate-claim check made 5 tests fail correctly; the run then did not exit because the failing end-to-end test left its fake ssh (`exec cat`) running and Jest waited for the open handle until the outer 300 s `timeout` killed it. A test-cleanup artefact on a failing path, not a product hang. Not changed.
- **Evidence (local working tree, uncommitted, 2026-12-06, Node.js 24.23.0):**
  - `typecheck`, `lint`, `format:check` exit 0;
  - `npm test` 895/895 (52 suites);
  - `npm run test:e2e` 157/157 (8 suites);
  - `test:db` 166/166 (7), `test:db:auth` 121/121 (9), `test:db:access` 26/26 (1), `test:db:certificates` 28/28 (2), `test:db:sessions` 37/37 (1);
  - `npm audit --omit=dev` 0 vulnerabilities;
  - database suites ran only on the guarded disposable `zt_test`; `zt_dev` was not touched; temporary CAs only.
- **Limitations (accepted for the MVP, listed in ADR-018):**
  - **No `sshd`, `sudo` or real second connection was available:** SSH login, the `SSH_USER_AUTH` format and path, sudo `env_keep` and `use_pty`, host-key mismatch rejection (checked only at configuration level with `ssh -G`), target-side `source-address` enforcement and the real orphan behaviour are untested. The relay was tested with fake `ssh` scripts.
  - Revoking a certificate does not end an open session. A `SIGKILL` of the session stage leaves a `LIVE` row and a key on disk (no reaper); the open connection ends at the deadline plus 5 s, not at once. A certificate opens one session. No terminal resize on the second hop.

**Gate F (CLI) — merged** through PR #7 at `eaf25b9359214c764e6ac9958793eac2f3b011bf` (feature commit `8cae4fc`). The notes below are the pre-merge record. The owner approved Node.js 24, TypeScript and Commander. `gw login` uses the existing LDAP/TOTP API and saves an origin-bound JWT with mode `0600`. `gw connect` resolves the authorized target, makes a fresh temporary Ed25519 key, submits one request, verifies the returned certificate against the key and request, then connects to the forced Gateway shell with strict host-key checking. The CLI preserves exit codes 0, 2, 3 and 4. [CLI setup and deferred commands](../cli/README.md)

- Local verification on Node.js `24.23.0` and npm `11.21.3`. A clean `npm ci`, type check and build passed. `npm test` passed 31/31 with zero skips. Tests used a loopback HTTPS API fixture, a pseudo-terminal, temporary OpenSSH certificates and a simulated successful session. Real OpenSSH was exercised for local negotiation failure and signal cleanup. Both the production and full dependency audits reported zero vulnerabilities.
- Gate G still requires the workstation HTTPS endpoint and its CA, an independently trusted Gateway host key, and the live LDAP and two-hop SSH tests.

**Gate G (lab integration) — IN PROGRESS.** Main is `1c8746b947dd1dc79ead5b6792846620dfb67b3e` (trusted proxy, PR #8). The owner reported G0–G4 complete and verified: PostgreSQL and FreeIPA integration, backend deployment, nginx HTTPS and trusted proxy security tests, audit integrity (18 verified entries), SSH CA agent signing and failure without the CA, Zorin hostname resolution and strict HTTPS.

**G5-1 (provenance spike) — VERIFIED and CLOSED** (owner-run on the Gateway, temporary account, rolled back). Without a terminal the PAM hook, the forced command and `sudo` shared audit session ID 170; with a terminal they shared 172. The certificate hashes matched. The hook ran as root, twice per session with identical data. Rollback was verified, a fresh maintenance login worked and all services stayed active.

**G5-2 (SSH authentication provenance) — APPROVED by the independent review (Codex), not yet committed or deployed.** Branch `feature/ssh-auth-provenance` from `1c8746b`. [ADR-019](architecture-decisions.md) · [Authentication provenance](../gw-shell/README.md#authentication-provenance) · [Deploying the PAM change](../gw-shell/README.md#deploying-the-pam-change)

- **Problem fixed:** a gateway user could start the session stage directly through `sudo` with a copied public certificate, with no private key. The API cannot check possession.
- **Fix:** an `optional` `pam_exec` session hook (root, `gw-users` only) writes `/run/gw-auth/<audit session id>` (`0440 root:gwshell`) with the audit session ID, login UID, account and the certificate from `SSH_AUTH_INFO_0`. The session stage requires a matching record for its own `/proc/self/sessionid` and `loginuid` before it reads the token, calls the API or starts `ssh`. Records are atomic and never overwritten; identical duplicate hook calls keep the first record; a conflicting call rejects the session; the record is removed at session close and accepted for at most 60 s. The launchers now use `/opt/gw/node/bin/node`. The API, the sudo rule, the database and the dependencies are unchanged.
- **Trust boundary:** the binding is to the login session, not to one process. Any process in an authenticated gateway session can use that session's certificate, and only that one, within 60 s. `ForceCommand` limits which processes exist there.
- **Review findings fixed (four rounds):**
  - the root hook inherits the PAM environment before `env -i`, at `open_session` and `close_session`, for every SSH account. The rule is `user_readenv=0` on every `pam_env` line, checked by `gw-shell/tools/check-sshd-pam` (strict allowlist for this Gateway; directory links and paths with newlines refused);
  - activation and rollback: `gw-shell/tools/gw-pam` changes only `/etc/pam.d/sshd`, by one rename, under one root-owned lock shared with the timed rollback, with a recorded state. Unsafe settings are never restored while a hook line remains;
  - one KRL path everywhere: `/etc/gw/krl/revoked_keys`;
  - KRL initialization: `gw-shell/tools/init-krl` runs only as `gwapi` and publishes atomically without overwriting. **Never run it on the existing Gateway;**
  - KRL recovery: manual revocations are restored and verified before user SSH is re-enabled.
- **Reviewed tool hashes (SHA-256):**
  - `check-sshd-pam` `5bedfe5365d5e33be0f73b157a482e1ba53672f09efe7c8d2fa8a0f53c475ce9`
  - `gw-pam` `be4b033f07661c5bddbd05f1db68241e55e9f74082c4b5d47642336e159af547`
  - `init-krl` `bb2bcd6712a2db4242601e4c92a94b9e9151bf9e41f5090e62cc04b91e76ccb2`
- **Evidence (local working tree, Node.js 24.23.0, final run):**
  - `lint`, `typecheck`, `format:check` exit 0;
  - `npm test` 993/993 (54 suites); `npm run test:e2e` 285/285 (12 suites);
  - PAM tests also pass with strict POSIX `awk` (77/77);
  - mutation checks: removing the provenance gate, the lock, the other-files guard, the no-overwrite publish, the directory-link refusal, the root refusal, the newline handling or the argument check each made the intended tests fail;
  - owner-run database regression: 37/37 in 11.544 s on the local disposable `zt_test`, branch `feature/ssh-auth-provenance` at `1c8746b`, marker `G5-2-DB-REGRESSION-OK`. No runtime API code changed after it;
  - owner-run Gateway PAM preflight with the **final** checker (`G5-2-PAM-PREFLIGHT-V3-END`, read-only): local and remote SHA-256 matched (`5bedfe5365d5e33be0f73b157a482e1ba53672f09efe7c8d2fa8a0f53c475ce9`); exactly the three expected `pam_env` diagnostics; 2 `pam_env` lines, 0 hook lines; exit 1, as expected before activation. Confirmed by the independent review. (An earlier run with a previous checker version, `G5-2-PAM-PREFLIGHT-END`, gave the same three diagnostics.)
  - intended change set: 25 files (13 modified, 12 new).
- **Not verified:** nothing here has run on the real PAM, `sshd` or `sudo` stack, except the G5-1 spike.

**Step 75B (documentation only, committed as `ae7d326`):** The shared documentation set was applied with a backup outside the repository (`~/sna12-backups/step75b-docs-20261204-115617/`), then corrected after owner and ChatGPT review: the accidental character in the ADR file was removed, planned final ports from reference section 4.2 were added to the IP plan, the CLI technology was documented, and the remaining reference automation requirements were listed in [phase status](phase1-status.md). No infrastructure, VM, SSH, firewall or database change was made. Private reference material is kept outside Git at `~/sna12-project-reference/`.

**Step 77 (NestJS API foundation) — merged to main** as `689318a` (PR #1, merge `4cd1d65`; GitHub CI result not re-checked in this update). Historical review notes: Steps 77B–77D are implemented on local branch `feature/phase2-api-foundation`, created from `ae7d326`. The first implementation was reviewed (architecture provisionally accepted). Review corrections were applied: generic request-body errors, allowlisted startup messages, a sanitising logger that also covers NestJS internal error logs, `.env` start-command tests, stricter TypeScript, and product naming. They are **not staged, committed or pushed**, and the API CI workflow has not run on GitHub yet. Local evidence from a clean run (Claude Code, VS Code Flatpak, Node.js 24.23.0 / npm 11.21.3): `npm ci`, both audits (production: 0 findings), type check, ESLint, Prettier check, build, 81 unit tests and 44 E2E tests passed with 0 skipped. The compiled app was observed listening only on `127.0.0.1:3000` (kernel `/proc/net/tcp`) and answered `GET /api/v1/health` with `200 {"status":"ok"}`. The host-terminal `ss` listener check (procedure in HANDOFF) is still pending. Step 77 is complete only after ChatGPT review, user approval, commit, push and a green API CI run. See [HANDOFF](HANDOFF.md).

## Current state

- Six-node VirtualBox lab, Zorin controller, network `10.10.10.0/24` via `vboxnet1`; see [IP plan](ip-plan.md).
- FreeIPA `idp.aegis.test`, realm `AEGIS.TEST`, PostgreSQL 16 on IDP; gateway-only TLS database access. Dedicated runtime role `sna12_app`, DB `sna12_gateway` owned by postgres; migration/DDL ownership not decided.
- OpenSSH user CA on Gateway, separate FreeIPA X.509 CA for PostgreSQL; targets accept certificates only, and new target SSH connections must originate from Gateway. Ansible uses a short-lived certificate via Gateway; IDP has a separate management key path.
- Current lab SSH, firewall, TLS reload and Ansible convergence verified. See [phase status](phase1-status.md) and [ADRs](architecture-decisions.md) for evidence and constraints.
- Fresh Vagrant deployment, full initial bootstrap, change-path safety and recovery remain open.
- Outstanding infrastructure work includes the final port policy (reference section 4.2), target services, Ansible `gateway`/`target`/`workstation` roles, `site.yml`/`teardown.yml`, `Makefile` and Ansible Vault.
- The merged API foundation uses NestJS 11.2.12 and Node.js 24.23.0, with a loopback-only `127.0.0.1` listener, global prefix `/api/v1` and liveness endpoint `GET /api/v1/health`. Gates A through F and the trusted proxy are merged (main `1c8746b`). Gate G is in progress; G5-2 is approved and awaiting the owner's commit. [ADR-013](architecture-decisions.md)

## Tracked requirements raised by Step 77

- The reference defines `/health` as reporting service, LDAP and DB status. Step 77 is liveness only; dependency status comes with the DB and LDAP tasks.
- The reference's `api/src/config/` reads `gateway.yaml`. Step 77 uses validated environment variables only.
- The reference suggests pnpm for a monorepo; the owner chose npm.
- Structured JSON logging (pino), input validation (class-validator or zod) and an nginx TLS reverse proxy on Gateway 443 are not implemented yet.
- 18 moderate dev-only `npm audit` findings (Jest → glob/minimatch); no production findings. See `api/README.md`.
- Unknown routes return NestJS's default 404 body, which echoes the requested path and query string. A generic 404 body is recommended as a follow-up.
- Repository naming: the product name is Zero-Trust Gateway. New product-facing files avoid academic identifiers and step numbers; development tracking stays in this checkpoint and in HANDOFF. Existing databases, infrastructure resources, accounts and the Phase 1 Ansible CI workflow are not renamed. The feature branch name is to be verified and possibly renamed on the host before committing.

## Next actions

1. G5-2: owner commit, PR and CI on `feature/ssh-auth-provenance` (the Gateway PAM preflight with the final checker is already done).
2. G5 live acceptance tests (each step approved separately, maintenance access kept, `DenyGroups gw-users` until the negative tests pass):
   - install the launchers, the compiled files and `/opt/gw/tools` root-owned with checksums; accounts, tmpfiles, token and the two `api.env` values; sudoers checked with `visudo -cf`;
   - `gw-pam activate`, a new maintenance login, `commit`; the timer rolls back without a commit; a connection opened before activation runs no hook; one opened while active still runs it safely at logout after a rollback;
   - canary: a `~/.pam_environment` marker and a client `LC_*` variable are absent from the hook's environment at open and close;
   - the record holds the right login UID and is removed at logout; users cannot list, read or write `/run/gw-auth`; a maintenance login creates no record;
   - direct `sudo` to the session stage from outside the user's own SSH login, with a real unused certificate, is refused with no grant check in the API audit; a certificate other than the session's and a forged `SSH_USER_AUTH` are refused;
   - the existing KRL is unchanged (same checksum); `SSH_KRL_FILE` and `RevokedKeys` name `/etc/gw/krl/revoked_keys`;
   - target accounts and `hop2:` principals on web01 first, with the host key collected over a trusted channel.
3. Gate G integration (before normal Gateway SSH is enabled):
   - verify the workstation HTTPS API endpoint, trusted CA and Gateway host key, then exercise `gw login` and `gw connect db01 --reason "check slow queries"` on the approved lab setup;
   - deploy the CA custody, the Gateway `sshd` configuration and the initial KRL with an approved operation and recovery plan;
   - verify real `sshd` enforcement: certificate login, `force-command`, revoked certificates refused, lockdown refusing user certificates while maintenance access works, and the independent user-SSH isolation used during KRL recovery;
   - verify the gateway shell on the real stack (list in `gw-shell/README.md`): `SSH_USER_AUTH` provenance, the sudo restrictions and `env_keep`, direct-invocation refusal, scp/sftp/forwarding refusal, the real second hop (host-key mismatch refused, `source-address` enforced by the target, `hop2:<user>` mapping), and orphan ssh handling when the session or front stage is killed.
4. Plan and approve applying migration 4 to `zt_dev`, then the lab IDP database change, with an operation and recovery plan.
5. Live FreeIPA verification of the authentication prerequisites listed above.

## Future Work (optional, not required for Phase 2)

- `gw-pam`: clearer report when the rollback cannot take the lock in time (deferred by the review); check the directories above `/opt/gw/tools` too.
- Remove the `--test-root` test option from `check-sshd-pam` and `gw-pam`, as was done for `init-krl`.
- `api/.env.example` shows the CA agent socket as `/run/zt-gateway/ca-agent/agent.sock`; the deployed socket is `/run/zt-gateway/agent.sock`.
- Separate SSH CAs for Gateway users and Ansible maintenance.
- A reaper for stale `LIVE` sessions; ending open sessions on revocation; terminal resize on the second hop.
- Smaller items: systemd syscall filters for the units, HSTS, a CA agent key lifetime, disabling FreeIPA anonymous user reads, FreeIPA lockout interaction, an admin provisioning command, a Unix socket for the trusted proxy.

The private cumulative `SNA-12-CHECKPOINT.md`, Technical Study Report, original reference and full implementation conversation contain more detail. This repository handoff is intentionally concise; do not publish private transcripts or secrets. Historical entries in the cumulative checkpoint are not current instructions. Update this file after verified milestones.
