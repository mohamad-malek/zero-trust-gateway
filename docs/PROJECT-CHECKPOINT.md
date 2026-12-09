# Project checkpoint — repository handoff

**Date:** 2026-12-09. **Last verified infrastructure commit** `57f930c`. **Main before this closeout** `beb0bd85c6c6c51b4a2aecb9fe1446124be5c66d` (PR #9, SSH authentication provenance); the deployed Gateway release is the same `beb0bd8`. **Gate G (live acceptance) — CLOSED with recorded limitations:** 12 of 13 acceptance packages accepted, P05 (external removable backup) deferred. The closeout change (CLI certificate-pairing fix and regression test, PostgreSQL UTC documentation, this checkpoint) is on `feature/phase2-acceptance`, pending push, CI and review. Phase 3 (session recording) and the dashboard are developed separately and are not part of this closeout. See "Gate G final result" below.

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

**G5-2 (SSH authentication provenance) — CLOSED.** Approved by the independent review (Codex), merged through PR #9 at `beb0bd8`, deployed in G5-3/G5-4. The notes below are the pre-merge record. Branch `feature/ssh-auth-provenance` from `1c8746b`. [ADR-019](architecture-decisions.md) · [Authentication provenance](../gw-shell/README.md#authentication-provenance) · [Deploying the PAM change](../gw-shell/README.md#deploying-the-pam-change)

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

**Gate G live acceptance (2026-12-08).** Owner-verified steps (details in the private cumulative checkpoint):

- **G5-3 — CLOSED.** The pinned release `beb0bd8` is installed on the Gateway (code, configuration, API settings).
- **G5-4 — CLOSED.** Independent SSH isolation (`DenyGroups gw-users` in `05-gw-isolation.conf`), the scoped SSH CA policy and the PAM hook are active and committed. The timed PAM rollback was proven with a held session.
- **G5-5 — CLOSED for web01 only.**
  - Target accounts `gwjunior`/`gwsenior` and principals `hop2:<user>` exist on web01.
  - The Gateway `/etc/gw/known_hosts` pins web01 `SHA256:8asxwqh4IV4s5ejO7UVQfRYWNrdu9l/LiGs3SfWOK5Y`.
  - db01 and files01 are not configured.
- **G5-6 — CLOSED.** Covered:
  - isolation denial;
  - a live first-hop login with `unknown_certificate` refused by the API;
  - refusal of a direct `sudo` with a real unused certificate (no grant check);
  - the live provenance record lifecycle.
- **P01 — CLOSED, P02 — CLOSED.** The PAM environment canaries are absent at open and close. The disposable probe account and its files were removed.
- **P03/P04 — CLOSED (2026-12-08):** authentication provenance negatives, forced-command restrictions and automatic isolation rollback. Bounded root runner, pinned hashes, one owner `sudo`.
  - **Synthetic provenance (root test process, deployed hook): 24/24 PASS.** Refused cases: no record, another certificate, forged `SSH_USER_AUTH`, a stale record, a conflict mark. Only the control reached the API (`unknown_certificate`).
  - **Real SSH, bounded window (only `gwjunior` from 10.10.10.1): 20 PASS, 2 FAIL (harness).**
    - Refused by `sshd`: an expired certificate, a raw key, a `hop2:` principal, another user's certificate, no principals, a foreign CA.
    - Refused at the API: two principals (`invalid_certificate`), a forged environment and a forged `SSH_ORIGINAL_COMMAND`.
    - Refused by the forced command: `-W`, `-R`, X11, legacy scp, arbitrary commands.
    - T2 (scp in SFTP mode) and T3 (sftp) were rejected (`Connection closed`, exit 255, no file created on the Gateway, no extra grant check). They are recorded as FAIL because the expected usage text was not shown to the client.
  - **Automatic rollback (P04-R): verifier 30/30 PASS.**
    - The systemd timer restored isolation exactly once, after the deadline and after the tests. No manual restore was used.
    - Afterwards `gwjunior` was refused and a fresh maintenance login worked.
    - During the window `sshd` accepted only the two expected certificates. The API made exactly 3 grant checks.
    - The baseline (PAM checker, KRL, configuration) was unchanged, and `/run/gw-auth` was empty.
  - **Evidence and cleanup.**
    - Evidence: `/root/g5-p0304/evidence` on the Gateway, and `~/sna12-lab-tests/p03-p04/evidence` on Zorin (with a SHA-256 manifest).
    - Probe private keys were shredded; staging folders were removed.
    - Two root-owned tmpfs folders (`/run/g5-p0304*`) are removed by the next runner.
- **P05–P09 — preparation record from 2026-12-08 (superseded by "Gate G final result" below; the packages were run later).** Scripts, pins and run order are in `~/sna12-lab-tests/p05-p09/README.md`; the Zorin CLI configuration is in place.
  - P05: encrypted MFA key backup (gpg AES-256), with recovery verified on Zorin before any enrollment.
  - P06: live LDAP, MFA and JWT authentication. The bootstrap SQL uses in-transaction assertions instead of `\gset`/`\if`, a live negative control (must roll back), and an independent read-only check.
  - P07: CLI, RBAC and certificate issuance.
  - P08: db01 and files01 accounts, `hop2:` principals and pinned host keys, through Ansible as in G5-5. db01 and files01 answer on port 22 from the Gateway again (2026-12-08). If P08 fails, the batch continues with web01 only.
  - P09: real end-to-end SSH connection: gwjunior to web01, a host-key mismatch, and gwsenior to db01 and files01 if P08 passed.
  - Independent review: Codex cannot run in the editor sandbox. A focused host-side review request is in `REVIEW-REQUEST.md`.
- **Open on 2026-12-08 (closed or recorded in the final result below):**
  - **P11:** actual `sshd` revocation (KRL) enforcement, and the KRL lockdown/recovery isolation.
  - The remaining checklist packages.
  - Gateway-shell checks not covered by P09: target-side `source-address` enforcement, orphan handling on the real stack, `already_claimed`.

**Gate G final result (2026-12-09).** All numbers below are from the evidence files named here. Original runner verdicts were never edited. Where a runner reported FAILED because of a test-script defect, the failed verdict stays on record and the owner accepted the package on recovered evidence (a read-only recheck or an acceptance script that re-reads the stored evidence). Every live run used a bounded window with an automatic restore, and every run ended with the isolation (`DenyGroups gw-users`), the host-key pin, the KRL manifest and the audit chain verified.

| Package | Run | Runner verdict | Final status |
|---|---|---|---|
| P01–P04, P06, P08 | earlier runs (see above and the private checkpoint) | accepted before 2026-12-09 | accepted |
| P05 external removable backup | none | not run (no USB stick available) | **deferred** (still open) |
| P07 CLI, RBAC, certificate ownership and binding | evidence from P10 (O1–O3, K) | none of its own | accepted by the owner on the recovered P10 evidence |
| P09 end-to-end shell | `3a3c7a9cf6fdc0ef` | OK, 7 PASS / 0 FAIL, both markers (gwjunior to web01, a host-key mismatch refused, gwsenior to db01 and files01; sessions correlated by request, certificate and session id) | accepted. Earlier attempts: `b99768ba04f0db4b` failed (certificate pairing, fixed below); three others stopped before any test. |
| P10 hardening | `6ee1a376eeb1542d` | **FAILED**: client 11 PASS / 2 FAIL, Gateway 8 failed checks. All were test-script defects (an invalid `GROUP BY` aborted the evidence SQL, a journal line that sshd never writes, a wrong JSON field name). Earlier attempt `18f15a54d712bbbe` stopped at preflight (CA key not loaded in the agent after a restart). | accepted by the owner on `P10-RECHECK-OK` (read-only, ID-correlated database and journal recheck) and `P10-O2-RECHECK-OK` (API ownership check) |
| P11a revocation | `b1db57df6bbda6ef` | **FAILED** on one check: the baseline comparison still hashed the KRL, which this package changes on purpose | accepted by `p11a-accept.sh` (re-reads the stored evidence, then publishes the manifest). The real `sshd` refused the revoked certificate ("revoked by file"), the control certificate worked, a second revoke returned 409. |
| P11b isolated | `1cda54ac568baa54`, then `777ad27a6f13476b` | first run **FAILED** on one check (the test looked for the CA fingerprint in a log line that names the certificate); rerun OK, 0 failed | accepted (rerun) |
| P11b live lockdown and recovery | `e65960717de2cfb1` | **FAILED** on one check (the matcher did not allow sshd's `error: ` log prefix; the evidence line itself was correct) | accepted by `p11b-accept.sh` (verifies the stored evidence and the live KRL against the pre-drill base, then publishes the manifest). Lockdown refused a valid certificate, reconcile restored it, nothing was lost, the API restarted only after the KRL was verified. |
| P12 orphan handling | `cb6efcad0ad1de41` | Gateway OK (0 failed checks); client **FAILED** 3 of 4 checks | accepted with a **limited scope** (below). An earlier attempt `4925628afa6d87ed` stopped at login before any window. |
| P13 final safe state | `41a8153113ee4160` | Gateway OK; client OK (4 PASS, 0 FAIL) | accepted |

**P12 scope (limited).** The Gateway proved the process chain, the kills and the bounds with the real session scopes, process snapshots, journal lines and database rows: after a client disconnect the whole chain was gone in 0 s; after a front-stage kill the `ssh` to web01 was gone 6 s later; after a session-stage kill the `ssh` stayed until its deadline and was gone 904 s after the kill (bound 909 s). Each transcript shows the web01 login banner, so the second hop was open. The three client checks failed because the runner killed each session about 2 s after it opened, before the owner could type the marker command (`echo P12-READY; sleep 1200`). **The long-running `sleep` workload on web01 was therefore not demonstrated**, and whether a remote command ends when the connection drops depends on the target `sshd`, not on a Gateway control. The failed client verdict is kept. See `P12-ACCEPTANCE.md` in the lab folder.

**Limitations and deferred items (all recorded, none hidden).**

- **P05 deferred:** the encrypted MFA-key backup on removable media was not made (no USB stick). Only the on-host encrypted copy exists.
- **Stale `LIVE` row:** session `08f01136-5895-4b8e-9a73-4ede81b6e41b` (P12 case O1) stays `LIVE` in the database although it expired. This is the documented behaviour: there is no reaper. P13 lists it and confirms no unexpired `LIVE` session exists.
- **Unknown-COMMIT not exercised live:** the KRL recovery drill ran with `--unknown-commits-complete` and zero such events in the retained journal. The unknown-`COMMIT` case is covered only by the repository's database tests, not by a live drill.
- **Revocation does not end an open session**; session recording is Phase 3.
- **Ansible maintenance certificate expired:** the certificate used for Ansible runs to the targets expired and was not renewed (not needed for these packages; renewing it needs the CA passphrase and a separate owner approval).
- **Clock incident:** after a VM pause the IDP and the three targets ran about 8 hours slow (chrony `makestep 1.0 3` cannot step a clock after a pause). A one-time `chronyc makestep` fixed it on 2026-12-09. The permanent chrony configuration was not changed; a lasting fix (for example `makestep 1.0 -1`) and authenticated time sources are future work.
- **Time zone:** three certificates signed before the UTC fix had a shifted validity window. They were never used (zero sessions) and have expired. The required database setting is now documented in [api/README.md](../api/README.md#database) ("Session time zone must be UTC").
- **OpenSSH certificate pairing (fixed):** the CLI passed the certificate twice (`-i <key>` and `CertificateFile=`). With certificate-only `PubkeyAcceptedAlgorithms` OpenSSH then treated the certificate as a private key (`Load key "…-cert.pub": error in libcrypto`) and the login was refused (P09 first failure). The CLI now relies only on the `<key>-cert.pub` pairing and refuses an unpaired path. Regression tests: effective-option assertions and a real `ssh -vvv` trace (CLI suite 32/32).
- **Test tooling:** the live runners, the recheck and acceptance scripts and their pins are kept outside Git in `~/sna12-lab-tests/p09-p13/` (final pins in `PINS-20261209.sha256` and `PINS-recheck-20261209.sha256`; the evidence manifest in `EVIDENCE-FINAL-20261209.sha256`). The evidence-time manifest `evidence/SHA256SUMS` was written while the last client log was still being appended, so that one file differs from it by design; the final manifest covers all 38 evidence files and verifies. The evidence SQL of all packages was validated on a disposable local PostgreSQL with good and bad data (`sqlcheck.mjs`, 31 checks) before the later live runs.
- **Final state:** `DenyGroups gw-users` stays in force. Lifting it for normal use is a separate owner decision with its own plan. The KRL manifest in force is `krl-manifest.p11b`; the original manifest `/root/g5-3/krl.before` is kept as history.

**Local checks for this closeout (2026-12-09):** CLI `npm run typecheck`, `npm test` (32 tests, 0 failed), `npm audit` (production and high level: 0 vulnerabilities); API `npm run format:check` passed. The API database test suites were not run here because they need the shared disposable database `zt_test`, which was reserved for another task; the owner ran the foundation database tests earlier (22/22). The GitHub CI result for the pushed commit is still to be recorded.

**Step 75B (documentation only, committed as `ae7d326`):** The shared documentation set was applied with a backup outside the repository (`~/sna12-backups/step75b-docs-20261204-115617/`), then corrected after owner and ChatGPT review: the accidental character in the ADR file was removed, planned final ports from reference section 4.2 were added to the IP plan, the CLI technology was documented, and the remaining reference automation requirements were listed in [phase status](phase1-status.md). No infrastructure, VM, SSH, firewall or database change was made. Private reference material is kept outside Git at `~/sna12-project-reference/`.

**Step 77 (NestJS API foundation) — merged to main** as `689318a` (PR #1, merge `4cd1d65`; GitHub CI result not re-checked in this update). Historical review notes: Steps 77B–77D are implemented on local branch `feature/phase2-api-foundation`, created from `ae7d326`. The first implementation was reviewed (architecture provisionally accepted). Review corrections were applied: generic request-body errors, allowlisted startup messages, a sanitising logger that also covers NestJS internal error logs, `.env` start-command tests, stricter TypeScript, and product naming. They are **not staged, committed or pushed**, and the API CI workflow has not run on GitHub yet. Local evidence from a clean run (Claude Code, VS Code Flatpak, Node.js 24.23.0 / npm 11.21.3): `npm ci`, both audits (production: 0 findings), type check, ESLint, Prettier check, build, 81 unit tests and 44 E2E tests passed with 0 skipped. The compiled app was observed listening only on `127.0.0.1:3000` (kernel `/proc/net/tcp`) and answered `GET /api/v1/health` with `200 {"status":"ok"}`. The host-terminal `ss` listener check (procedure in HANDOFF) is still pending. Step 77 is complete only after ChatGPT review, user approval, commit, push and a green API CI run. See [HANDOFF](HANDOFF.md).

## Current state

- Six-node VirtualBox lab, Zorin controller, network `10.10.10.0/24` via `vboxnet1`; see [IP plan](ip-plan.md).
- FreeIPA `idp.aegis.test`, realm `AEGIS.TEST`, PostgreSQL 16 on IDP; gateway-only TLS database access. Dedicated runtime role `sna12_app`, DB `sna12_gateway` owned by postgres; migration/DDL ownership not decided.
- OpenSSH user CA on Gateway, separate FreeIPA X.509 CA for PostgreSQL; targets accept certificates only, and new target SSH connections must originate from Gateway. Ansible uses a short-lived certificate via Gateway; IDP has a separate management key path.
- Current lab SSH, firewall, TLS reload and Ansible convergence verified. See [phase status](phase1-status.md) and [ADRs](architecture-decisions.md) for evidence and constraints.
- Fresh Vagrant deployment, full initial bootstrap, change-path safety and recovery remain open.
- Outstanding infrastructure work includes the final port policy (reference section 4.2), target services, Ansible `gateway`/`target`/`workstation` roles, `site.yml`/`teardown.yml`, `Makefile` and Ansible Vault.
- The merged API foundation uses NestJS 11.2.12 and Node.js 24.23.0, with a loopback-only `127.0.0.1` listener, global prefix `/api/v1` and liveness endpoint `GET /api/v1/health`. Gates A through F, the trusted proxy and SSH authentication provenance are merged (main `beb0bd8`). Gate G is in progress (see "Gate G live acceptance"). [ADR-013](architecture-decisions.md)

## Tracked requirements raised by Step 77

- The reference defines `/health` as reporting service, LDAP and DB status. Step 77 is liveness only; dependency status comes with the DB and LDAP tasks.
- The reference's `api/src/config/` reads `gateway.yaml`. Step 77 uses validated environment variables only.
- The reference suggests pnpm for a monorepo; the owner chose npm.
- Structured JSON logging (pino), input validation (class-validator or zod) and an nginx TLS reverse proxy on Gateway 443 are not implemented yet.
- 18 moderate dev-only `npm audit` findings (Jest → glob/minimatch); no production findings. See `api/README.md`.
- Unknown routes return NestJS's default 404 body, which echoes the requested path and query string. A generic 404 body is recommended as a follow-up.
- Repository naming: the product name is Zero-Trust Gateway. New product-facing files avoid academic identifiers and step numbers; development tracking stays in this checkpoint and in HANDOFF. Existing databases, infrastructure resources, accounts and the Phase 1 Ansible CI workflow are not renamed. The feature branch name is to be verified and possibly renamed on the host before committing.

## Next actions

1. Owner: review this branch, push it, open the pull request and record the GitHub CI result (API CI and CLI CI) here.
2. **P05:** make and verify the encrypted removable-media backup of the MFA key (script and procedure are in `~/sna12-lab-tests/p05-removable/`), then record the result.
3. Owner decision on lifting `DenyGroups gw-users` for normal use, with its own plan.
4. Optional hardening found by this acceptance: a reaper for stale `LIVE` rows, a lasting chrony fix and authenticated time sources, renewing the Ansible maintenance certificate, and a live drill for the unknown-`COMMIT` recovery case.
5. Phase 3 (session recording) and the dashboard are integrated separately after this change is merged.
6. Plan and approve applying migration 4 to `zt_dev`, then the lab IDP database change, with an operation and recovery plan.
7. Live FreeIPA verification of the remaining authentication prerequisites (directory search bound, FreeIPA lockout interaction).

## Future Work (optional, not required for Phase 2)

- `gw-pam`: clearer report when the rollback cannot take the lock in time (deferred by the review); check the directories above `/opt/gw/tools` too.
- Remove the `--test-root` test option from `check-sshd-pam` and `gw-pam`, as was done for `init-krl`.
- `api/.env.example` shows the CA agent socket as `/run/zt-gateway/ca-agent/agent.sock`; the deployed socket is `/run/zt-gateway/agent.sock`.
- Separate SSH CAs for Gateway users and Ansible maintenance.
- A reaper for stale `LIVE` sessions; ending open sessions on revocation; terminal resize on the second hop.
- Smaller items: systemd syscall filters for the units, HSTS, a CA agent key lifetime, disabling FreeIPA anonymous user reads, FreeIPA lockout interaction, an admin provisioning command, a Unix socket for the trusted proxy.

The private cumulative `SNA-12-CHECKPOINT.md`, Technical Study Report, original reference and full implementation conversation contain more detail. This repository handoff is intentionally concise; do not publish private transcripts or secrets. Historical entries in the cumulative checkpoint are not current instructions. Update this file after verified milestones.
