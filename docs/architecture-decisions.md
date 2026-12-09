# SNA-12 — Architecture Decision Records

## ADR-001: Rocky Linux for FreeIPA

Decision:
Use Rocky Linux 9.9 for the Identity Provider VM.

Reason:
Rocky Linux is compatible with RHEL and supports
FreeIPA server packages through its repositories.

Alternative:
Ubuntu Server with different identity services.

Trade-off:
The lab uses both Ubuntu and Rocky Linux,
increasing system administration complexity.

## ADR-002: FreeIPA for Centralized Identity

Decision:
Use FreeIPA for LDAP, Kerberos, integrated DNS,
and certificate authority services.

Reason:
Centralize user identities, groups, authentication,
and service discovery.

Alternatives:
OpenLDAP with separately configured Kerberos,
or another identity management platform.

Trade-off:
FreeIPA combines several services, requiring more
RAM and careful maintenance.

## ADR-003: PostgreSQL Placement

Decision:
Deploy PostgreSQL on the idp VM alongside FreeIPA.

Status:
Implemented and verified in the existing lab (PostgreSQL 16.15).

Reason:
The lab runs six VMs on a laptop with 16GB RAM.
Sharing the VM reduces resource requirements.

Alternatives:
A separate database VM or PostgreSQL on gateway.

Trade-off:
FreeIPA and PostgreSQL share CPU, RAM, storage,
and a failure domain.

Security:
Restrict PostgreSQL connections to the gateway,
use a dedicated database account, and protect
credentials and backups.

Production recommendation:
Separate the application database from the
Identity Provider when practical.

## ADR-004: Integrated DNS

Decision:
Use FreeIPA integrated DNS for aegis.test.

External DNS forwarder:
1.1.1.1, selected after DNSSEC response testing.

Internal DNS server:
10.10.10.30

Reason:
Enable internal hostname resolution and Kerberos
service discovery.

Security:
DNS access is allowed from 10.10.10.0/24 using
a firewalld rich rule managed by Ansible.

## ADR-005: Infrastructure Automation

Decision:
Use Ansible from the Zorin OS host.

Reason:
Provide repeatable server configuration and
reduce manual configuration errors.

Limitation:
FreeIPA installation packages and the DNS firewall
rule are automated, but initial ipa-server-install
configuration was performed manually.

## Historical verification of FreeIPA

- FreeIPA installation completed successfully.
- FreeIPA services reported RUNNING.
- Kerberos authentication succeeded with kinit.
- Test user zt-test01 was added to zt-operators.
- DNS forward, reverse, and Kerberos SRV tests passed.
- DNS access from Zorin succeeded after the firewall fix.
- Ansible idp playbook returned changed=0, failed=0.

## ADR-006: Dedicated lab network

**Decision:** Use VirtualBox host-only `vboxnet1` with static `10.10.10.0/24` addressing and separate NAT adapters. Leave the training network `vboxnet0` unchanged.

**Reason:** Stable addresses simplify firewall rules, inventory and testing without changing the host's training network.

**Trade-off:** The host-only LAN is shared by the host and guests. It does not provide access control by itself; host-level and guest firewall controls remain important.

**Status:** Implemented and tested in the existing lab.

## ADR-007: Separate SSH user CA and FreeIPA X.509 CA

**Decision:** Use a passphrase-protected Ed25519 OpenSSH user CA on Gateway for SSH certificates and the FreeIPA X.509 CA for PostgreSQL TLS.

**Reason:** The two certificate formats and trust purposes differ. Target servers receive only the public SSH CA key. The SSH client private key remains separate from the CA private key.

**Trade-off:** Two trust systems and separate certificate lifecycles must be maintained. Automated application signing and key custody must be designed before Phase 2 certificate issuance; do not remove the CA passphrase as a shortcut.

**Status:** Manual signing and Ansible renewal script verified. Application issuance and KRL revocation implemented and tested with temporary test CAs only (ADR-017); the live CA custody change is not deployed.

## ADR-008: Gateway-only target SSH and certificate-only authentication

**Decision:** Target nftables permits new TCP/22 on the lab interface only from `10.10.10.20`. Target sshd trusts the SSH CA, maps `sna12-test` to the `snaadmin` lab account, disables passwords and keyboard-interactive login, and disables raw authorized-key files. Keep publickey authentication enabled for certificates.

**Reason:** Network reachability and credential checks provide separate controls. A valid signed certificate and proof of private-key possession are required under the tested configuration.

**Trade-off:** Direct management SSH from Zorin is no longer available for targets. Recovery must be planned; a Gateway failure can block routine access.

**Status:** Manual enforcement, positive/negative authentication, direct SSH rejection and reboot persistence verified on all three targets. Representative packet capture on web01. Safe automated change/rollback remains untested.

## ADR-009: Certificate-based Ansible maintenance

**Decision:** Use a dedicated Ansible SSH key and short-lived signed certificate via a Gateway ProxyCommand. Keep the IDP management path separate. Disable SSH multiplexing for target management to require fresh connections.

**Reason:** Preserve management access without reopening direct SSH or raw-key login on targets.

**Trade-off:** Certificate expiry and interactive sudo/CA passphrase prompts affect automation. Fresh bootstrap needs its own safe provisioning approach.

**Status:** `ansible/group_vars/targets.yml` and `scripts/renew-ansible-cert.sh` verified; all three target pings passed without temporary extra variables. The lab script is not a production CA service.

## ADR-010: PostgreSQL transport security and least privilege

**Decision:** Use TLS with FreeIPA CA and hostname verification, SCRAM-SHA-256, a dedicated non-superuser application role, and gateway-only TCP/5432. Database `sna12_gateway` remains owned by `postgres`; `sna12_app` has CONNECT but not database CREATE or TEMP privileges.

**Reason:** Separate transport security, network access, authentication and database permissions.

**Trade-off:** Prisma migrations need a deliberately scoped migration/ownership design. Do not grant the runtime role broad privileges to resolve migration errors.

**Status:** TLS, live HBA and firewall, role flags, and database ACL verified. Schema/table privileges and migration design remain open.

## ADR-011: TLS lifecycle with SELinux enforcing

**Decision:** Use Certmonger to track the IPA PostgreSQL certificate and execute a post-save PostgreSQL reload. Keep SELinux Enforcing; install the local narrow CIL allow rule `(allow certmonger_t postgresql_unit_file_t (service (reload)))`.

**Reason:** A verified SELinux denial blocked the original automatic reload; the narrow rule avoids disabling mandatory access control or granting unrelated service permissions.

**Trade-off:** This is a local policy, not a vendor fix, and applies to services sharing the indicated SELinux type. Installed-content drift and automatic recovery need further testing.

**Status:** Controlled renewal and automatic reload verified end to end; disk and served certificate serial 0D, unchanged main PID/start time, and successful TLS 1.3 login. Scheduled expiry-triggered renewal and continuity of existing sessions are untested.

## ADR-012: Automation validation and development baseline

**Decision:** Keep the working lab as the development baseline. Preserve the Vagrant blueprint and Ansible roles; use syntax checks and real existing-state convergence evidence without claiming clean deployment.

**Reason:** Application development can proceed on the operational infrastructure while remaining reproducibility requirements are tracked explicitly.

**Trade-off:** Manual initial FreeIPA and database/certificate bootstrap, changed-state paths and rollback remain work before final delivery. No requirement is waived. The proposed deferral must be managed against the academic deadline.

**Status:** Commit `57f930c`, green CI #3. Vagrant executable absent at Step 67; only historical Ruby syntax check is documented. See [Phase 1 status](phase1-status.md).

## ADR-013: Node.js 24 LTS runtime for the API

**Decision:** Run the NestJS API (and later Node.js components) on Node.js **24.23.0**, an LTS release line, instead of the Node.js 22 named in the original technology plan. The exact version is pinned in `api/.nvmrc`, `package.json` `engines` requires `>=24.23.0 <25`, and CI uses the same version. This is a runtime version decision only; the architecture and the rest of the stack (NestJS, TypeScript, Prisma, PostgreSQL) are unchanged.

**Reason:** Node.js 22 reaches end of life on 2027-04-30, which leaves little supported time after initial delivery. Node.js 24 is supported until 2028-04-30. Node.js 24.23.0 was installed through NVM and checksum-verified on the development host, and NestJS 11 and all selected tools support it.

**Release status (official Node.js schedule, checked 2026-12-05):** Node.js 22 — maintenance LTS since 2025-10-21, end of life 2027-04-30. Node.js 24 — maintenance LTS since 2026-10-20, end of life 2028-04-30. Node.js 26 — active LTS since 2026-10-28, end of life 2029-04-30.

**Alternatives:** Node.js 22, as originally planned: shortest remaining support. Node.js 26: newest active LTS with the longest support, but it was not the version prepared and verified for this project. It can be reviewed as a later upgrade.

**Trade-off:** Node.js 24 is already in its maintenance phase, so it receives security and critical fixes but no new features. The change from the originally planned version must be explained in the project documentation. The Gateway host runtime is not installed yet; the same version must be used there.

**Status:** Used on the development host (NVM) and in the API CI workflow. Gateway host deployment is pending.

## ADR-014: Database foundation (Prisma, roles, audit chain)

**Decision:**

- **Prisma and placement.** Use Prisma 7.10.1 with the `pg` driver adapter. All tables go in a `gateway` schema.
- **Role split.**
  - A migration role (`sna12_migrator`) owns the schema. It is not a superuser and has no database CREATE right.
  - The runtime role (`sna12_app`) receives only table-specific rights through the reviewed migration.
- **TLS.** Required with CA and host-name verification on both the runtime and CLI paths.
- **Tables and rules.** Nine tables in the first migration (a tenth, `audit_outbox`, is added by the fourth migration for authentication, see ADR-015): the remaining approved entities follow in later migrations. Rules Prisma cannot express are reviewed SQL in the migration: CHECK constraints, the composite session/certificate key, the audit hash chain and the grants.
- **Session duration.** The maximum is 60 minutes.
- **Certificates.** More than one certificate per request is allowed for now. Uniqueness is per CA fingerprint plus serial.
- **Forward-only migrations.** Applied migrations are never edited. The independent security review fixes are in the second and third migrations.
- **Audit hash version 2.** The timestamp is encoded as signed epoch microseconds, so the encoding is unambiguous, and timestamps must be finite. Existing version-1 entries keep their hashes and remain verifiable. Version 1 is accepted only before the first version-2 entry and only for AD timestamps.
- **MFA and lockout state.**
  - Timestamps must be finite.
  - An activation credential lives at most 15 minutes and must name its issuer.
  - An issuer-less credential is an operator bootstrap that only the table owner can write, and it is audited automatically by an AFTER row trigger (one event per written row).
- **CLI trust pin.** The Prisma engine adds `sslcert` to OpenSSL's default store. For its own process only, the CLI sets `SSL_CERT_FILE` to the approved CA and `SSL_CERT_DIR` to a private empty directory without `:` in its path.
- **Test isolation.**
  - `zt_test` has its own migration role, with no access to `zt_dev`.
  - An admin-owned fixture marker is checked on the same connection and in the same transaction as the test reset's DDL. The reset refuses a marker the role can write, including through column-level privileges.

**Reason:** Separates schema changes from application access, keeps integrity rules in the database where every writer must follow them, and gives tamper-evident audit records.

**Trade-off:**

- Grants and the schema name are fixed in SQL.
- Audit appends are serialised by a lock.
- The runtime role can still append false audit events, and the owner can bypass triggers. Detecting removal of the newest entries needs an external anchor.
- The lab database needs a separate, approved migration-role and ownership change before this migration is applied there.

**Status:**

- **First verification:** the initial migration was verified against the isolated local PostgreSQL 16.16 container (`scripts/dev-db.sh`) on 2026-12-05, with 112/112 real-database tests passing. The migration and seed ran on `zt_dev`.
- **Security review remediation:** implemented and verified on 2026-12-05.
  - After the `isolate-test` fixture upgrade (with the shared-ownership preflight and the column-privilege probe markers), 161/161 real-database tests passed on `zt_test`, twice.
  - The second and third migrations were applied to `zt_dev`. All 15 existing audit entries kept identical `id`, `prev_hash`, `hash` and `ts` values (now `hash_version` 1), and the chain verifies.
  - The checksums of the earlier migrations are unchanged. `migrate diff` shows no drift. A seed re-run created nothing.
- **Scope:** not applied to the IDP database; not run in CI.

## ADR-015: Authentication (LDAPS, TOTP MFA, short-lived tokens)

**Decision:**

- **Primary factor.** Search-then-bind over LDAPS with `ldapts`: a read-only service account finds exactly one entry by `uid`, then the user's password is checked by binding as that entry. Only `ldaps://` with an explicit CA file and host-name verification (TLS 1.2 or newer). No plain LDAP, StartTLS or insecure fallback. Empty passwords are never sent.
- **Complete search only.** The search uses the paged results control (page size 2) with at most two search requests, not `sizeLimit`, because the pinned `ldapts` 9.3.6 returns a `sizeLimitExceeded` result as a normal partial result when `sizeLimit` is set. A result is accepted only if it fits in the first page; any non-success status, search reference or second page is refused, and a third request is never sent. The pinned client sends the paging control as non-critical and cannot make it critical, so the client cannot bound the size of a response from a server that ignores paging. Verified paging and a service-account size limit (`nsSizeLimit`, `nsPagedSizeLimit`) on FreeIPA are a **mandatory deployment prerequisite**.
- **No user bind for refused identities.** Unknown, unprovisioned, disabled, locked or not-admitted identities get no password bind (it could count against a real FreeIPA account). Refusals are padded to a bounded minimum of 300 ms instead.
- **Identity mapping.** The local account is matched by `users.ldap_id` = FreeIPA `ipaUniqueID`, not by username. Accounts are provisioned explicitly; nothing is created on first login.
- **Second factor.** TOTP (`otplib`): 6 digits, 30 seconds, at most one adjacent step. The last used step is stored, so a code works once.
- **Enrollment.** A `senior` issues a one-time activation code (32 random bytes, SHA-256 hash stored, 15 minutes, never for themselves). The user needs that code and their LDAP password to get a pending secret, then confirms it with a TOTP code and a 10-minute enrollment token bound to that secret. Enabled MFA cannot be replaced through the API. The first `senior` uses the existing owner-only, audited bootstrap path in the database.
- **Secret storage.** AES-256-GCM (Node `crypto`) with an environment key independent of the JWT key; versioned envelope with key id, random nonce and the user id in the additional authenticated data.
- **Tokens.** HS256 JWT, 30 minutes, no refresh tokens. Separate HKDF-derived keys, audiences and `typ` values for access and enrollment tokens. Every request re-reads status, lockout, MFA and roles from PostgreSQL.
- **Attempt admission and lockout.** Every password or TOTP check runs under a per-account PostgreSQL session advisory lock (`pg_try_advisory_lock`, two-key form, separate key space from the audit-chain lock), taken without waiting on a small dedicated pool, outside any transaction: one check per account at a time across all processes; a concurrent attempt is refused before any check and is not counted. Admission (on the locked row, post-lock time) refuses `LOCKED`, an active lockout, or 5 confirmed failures in the window, and writes nothing. `failed_login_count` holds **confirmed failures only**: each wrong password or code is one atomic increment in the window current at write time (an expired window restarts at 1), and the increment that reaches 5 starts the 15-minute lockout once. A full login success resets the failure state only if it is unchanged since admission. Replays, lost races and errors write nothing. **Fencing:** the admission read and every result write (failure count, login success, enrollment start and confirmation) run as transactions on the lock session itself, so they can only execute while that session, and therefore the lock, exists; once the session ends nothing more can be written for the attempt, even if the loss was not noticed in memory. A detected loss (connection error or end, hold limit) aborts the attempt: no new check, and a pending directory bind is cancelled by closing its connection; the request returns 503 with no credentials. **Confirmed failures (audit outbox, migration `20261206120000_audit_outbox`):** one fenced transaction on the lock session increments the counter (lockout at the 5th) and plain-INSERTs the event into `gateway.audit_outbox` (event id = attempt id; a duplicate id rolls the increment back); no audit-chain lock is taken. After the acknowledged enqueue, one bounded call of the `SECURITY DEFINER` function `audit_outbox_deliver(id)` locks the row, appends exactly one chained audit entry (with `eventId` and `eventCreatedAt` in the hashed details) and marks it delivered, atomically; on failure the event stays pending (durable) and the request returns 503. Runtime: column INSERT on payload columns and EXECUTE on delivery only (no SELECT, UPDATE, DELETE, TRUNCATE). Operator (schema owner): pending count, list, delivery (`npm run audit:outbox`) and evidence by id. **COMMIT classification:** rollback only when proven (ROLLBACK tag, SQLSTATE 40001, 40002, 40P01 or class 23); 08007, 40003, timeouts, connection loss and anything else are unknown, never retried, logged with the attempt id and lock-session backend pid, and reconciled by the operator from committed evidence (outbox row, or `attemptId` in a success entry). Every fail-closed 503 logs a sanitized `AUTH UNAVAILABLE` alert. The migration is one explicit transaction, so objects, `PUBLIC` revocations and grants are published atomically (no default-`PUBLIC EXECUTE` window). Operator `inspect` establishes that the original backend has exited **before** reading evidence; absent evidence is definitive only then, otherwise provisional. **Accepted decision (Recommendation A):** the `SECURITY DEFINER` owner stays the trusted non-superuser schema owner; its broader privileges are an accepted least-privilege limitation, contained by fixed SQL, pinned `search_path` and `EXECUTE` grants; no new cluster role. Limitation: during a total database outage the log is the only signal. Lock release is bounded (unlock, or session end on failed unlock, process exit, 60 s hold limit, 90 s server `idle_session_timeout`). No schema or grant change. An in-memory per-source throttle (10 per minute, TCP peer address only) is a second, weaker layer.
- **Locking.** Every authentication transaction has `lock_timeout` 3 s. Lock order: `users` rows by ascending id, then the issuer role row, then the audit-chain lock (last statement). Decisions run after the locks with `clock_timestamp()`; that statement is the linearization point. The attempt lock is outside this order (no row locks, never waited for).
- **Issuer authorization ordering (accepted, READ COMMITTED).** The fresh post-lock issuer check is the authorization decision point. A revocation committed before it causes denial; a revocation overlapping an operation already past it may be ordered after that operation (status, lockout and role renames wait for the row locks; a `user_roles` membership `DELETE` is not lockable by the runtime role and is ordered after it); consuming a code makes a new decision about the issuer. No `user_roles` trigger or extra grant.
- **Audit.** Successes are written in the same transaction as the state change; rejections in their own transaction.
- **No schema change.** The columns from ADR-014 were sufficient; no migration or grant was added.

**Reason:** Keeps FreeIPA as the only password authority, makes MFA mandatory before any token, and keeps every security decision in one atomic database statement so concurrent requests cannot bypass lockout or reuse a code.

**Trade-off:**

- A known username can be locked for 15 minutes by anyone (required policy).
- The source throttle is per process and must be redesigned for a trusted reverse proxy.
- Tokens are not revocable individually; the per-request database check covers account changes.
- MFA recovery for a lost device is not designed yet.
- One credential check per account at a time: a second concurrent attempt is refused even with correct credentials. The lock pool (4 per process) bounds concurrent checks; exhaustion fails closed (503).
- A result that the database cannot record at all is not counted; its response is always 503.
- The directory response size depends on the server honouring paging (deployment prerequisite).
- Disabling a user only in FreeIPA does not revoke an already issued token (up to 30 minutes); also lock the local account.

**Status:** Implemented on 2026-12-05; security review remediation (attempt admission, complete search, no dummy binds, issuer locking, post-lock time, audit-failure tests) implemented on 2026-12-05; targeted remediation (per-account attempt lock with confirmed-failure counting, two-request search bound, documented search size prerequisite and issuer authorization ordering) implemented on 2026-12-05. Lock-ownership fencing and failure-write outcome classification implemented on 2026-12-06. Audit outbox (fourth forward-only migration, applied to the disposable `zt_test` only) and the corrected COMMIT classifier implemented on 2026-12-06; not applied to `zt_dev` or the lab IDP database. Gate B is not closed. Verified with unit tests, HTTP E2E tests, real-TLS transport tests of the LDAP client, and real-database tests on the local `zt_test` with a **fake** directory. **Not yet verified against the live FreeIPA server** (certificate chain, service account read access to `ipaUniqueID`/`nsAccountLock`, paged results control, DN format, interaction with FreeIPA's own password lockout). Pending independent re-review.

## ADR-016: RBAC authorization and access requests

**Decision:**

- **Source of truth.** PostgreSQL decides authorization: `users` state, `user_roles`, `role_permissions` and `servers.enabled`. FreeIPA stays the identity source only. The seed matrix (junior web01 15; operator web01/files01 30; dba db01 30; senior all 60; auditor none; transfer and sudo flags false) is data; no role or server is hard-coded in the policy.
- **Additive RBAC.** A missing row or `can_ssh = false` is the absence of a grant, not a deny. At least one currently assigned role must grant SSH to the enabled target. The session limit is the minimum `max_session_minutes` among SSH-granting roles only. A disabled target is denied for every role, including `senior`. Inconsistent data fails closed (`503`).
- **One-snapshot decision.** One SQL statement reads account eligibility (exists, `ACTIVE`, MFA enabled, no lockout at `transaction_timestamp()`), the target and the grant aggregate. The time cutoff is the transaction start, which always precedes the statement's snapshot, so a lockout expiring after the snapshot cannot be combined with grants read from it. Two independent review findings showed that later clocks are unsafe: `clock_timestamp()` advances during execution, and `statement_timestamp()` is reset by the extended-protocol Execute message after Bind has taken the SELECT snapshot. A lockout that expires between transaction start and the snapshot is conservatively treated as active. `decided_at` equals `requested_at` (both the transaction start). It is the linearization point: changes committed before it are seen in full, later ones are ordered after the decision. The guard's role list is not used. `GET /servers` lists in the same way.
- **Decision lifecycle.** For a known target, one `READ COMMITTED` transaction (`lock_timeout` 3 s) inserts the final `APPROVED` or `DENIED` row (`decision_method = RBAC`, server-generated reason, `decided_by` `NULL`, duration only when approved, `risk_score`/`factor_scores` SQL `NULL`, validated TCP peer address) and the `access.request.decided` audit event as its last statement. No `PENDING` rows, approvals, certificates or sessions. An ineligible account at decision time is `401` and an unknown target `404`; neither is recorded.
- **HTTP semantics.** `201` means decided and recorded; the body's `decision` carries the result. Request lookups are owner-only in SQL; a foreign and a missing id give the same `404`.
- **COMMIT outcome.** An error after all statements succeeded is an unknown outcome: never retried, `503`, logged with the server-generated request id for reconciliation (row id and audit `details.requestId`). The log line is an exact-match allowlisted event (`src/common/safe-log-events.ts`): `SafeConsoleLogger` prints an error-level message only if it matches an allowlisted pattern of fixed text and validated identifiers and comes with no other parameter than a valid context. Everything else stays withheld, including all existing authentication error logs. This is the only change to the safe logger.
- **Write admission.** At most 4 decision transactions per process run at once; the slot is taken before the transaction opens and released on every path. Over the limit the request is refused immediately (generic `503`, `Retry-After: 1`), with no queue. Reason: each transaction waiting for the audit-chain lock holds a connection from the shared 10-connection Prisma pool; 4 leaves at least 6 for reads and authentication, and the audit-chain lock serializes appends, so more concurrent writers add no throughput. The pool size is not increased.
- **POST request admission.** The access token guard reads the account from the database before the controller, so `POST /access/requests` has its own guard: local token check (no database; invalid is `401`, no permit), then one of at most 4 permits per process (otherwise generic `503`, `Retry-After: 1`, no queue, no database access), then the unchanged shared `AccessTokenGuard` (current account state and roles from the database). The permit covers the account lookup and the decision transaction; a POST holds at most one pooled connection at a time, so POSTs use at most 4 of the 10 in both stages together. It is released on guard failure, or by the handler after its database work has settled; a client disconnect never releases it while database work is in flight. The shared guard was not modified; `GET` and authentication routes are unchanged.
- **No schema change.** No migration, grant or dependency was added; the runtime role's existing `SELECT, INSERT` on `access_requests` and `INSERT` on `audit_log` are sufficient.

**Reason:** Keeps every authorization decision consistent with one committed state of the database, makes the recorded decision and its audit event atomic, and keeps all client input out of identity, authorization and decision fields.

**Trade-off:**

- An approval is historical: a revocation committing after the decision statement does not change it. Certificate issuance must decide again on current data.
- Approved rows are not bound to an SSH public key; the certificate feature must add public-key binding (validated key, fingerprint, single use, freshness, current authorization) before any signing.
- The recorded source is the direct TCP peer; a trusted-proxy setting is required when the reverse proxy is deployed.
- No per-user rate limit on access requests; unknown-target probes are not audited.
- Write and request admission are per process; several processes are bounded only by the database connection limit. Under overload, a valid token for an account that is no longer usable gets `503` instead of `401` (the account is not read). Under a burst, excess requests are refused (`503`) instead of waiting, so a client must retry.
- Authentication's own audit writes on the shared pool (for example failed-login audits without an attempt lock) are not covered by this admission (unchanged, out of scope).
- **Open review findings, accepted by the owner (2026-12-06).** The last independent Codex review (host CLI, thread `01a24b8b-9ce6-7263-8c57-c14fdd3ce649`) gave the verdict **needs-attention / CHANGES REQUIRED** with two availability findings. They are **not fixed**. The owner accepted them as documented limitations for the isolated, single-process university MVP. This is not an independent approval.
  1. **High: transaction start timeout can release permits before the connection is returned** (`access.repository.ts`, write admission release). If Prisma's `maxWait` rejects while the adapter is still running `BEGIN` or `SET TRANSACTION` on a checked-out connection, both permits are released while Prisma cleans up in the background. Impact: if that start or cleanup stalls, later POSTs can use more than 4 of the 10 pooled connections, which can delay or fail unrelated protected reads and authentication. Future mitigation: hold both permits until the transaction start completes or the driver returns or discards the connection; add a driver-level test that delays `BEGIN` past `maxWait`.
  2. **Medium: stalled account lookups can hold all POST permits** (`access-request-admission.guard.ts`). The permit is held until the guard's account query settles, and the pool sets no deadline for a running query. Impact: four lookups blocked on a lock or a dead connection make every later valid POST get `503` until they settle, even after the clients have disconnected. Future mitigation: an enforced deadline on the account lookup that cancels the query or discards its connection before the permit is released; a test that POST capacity returns after the deadline.

  Both findings concern availability under database stalls. Neither reported a change to authorization, ownership or audit atomicity.

**Status:** Implemented and tested locally on 2026-12-06 (unit, HTTP E2E with fakes, and real PostgreSQL on the guarded `zt_test`). Last independent review: CHANGES REQUIRED, two availability findings open and accepted by the owner as limitations (above). Pending owner integration and CI. Not deployed.

## ADR-017: SSH certificate issuance, CA custody and KRL revocation

**Decision (approved by the owner on 2026-12-06 before implementation):**

- **CA custody.** The SSH user CA private key keeps its passphrase and is never read by the API. On the Gateway an operator starts a dedicated `ssh-agent` (socket owned by the API service user, mode `0700` directory / `0600` socket) and unlocks the CA into it once with `ssh-add`. The API signs with `ssh-keygen -s <CA public key> -U` through `SSH_CA_AGENT_SOCKET`. KRLs need only the CA public key. Certificate settings are all-or-none; without them, issuance and revocation fail closed (`503`).
- **Request-to-key binding without a migration.** `POST /access/requests` accepts an optional `publicKey` (strict Ed25519 OpenSSH line; other types, certificates, private keys, unsafe characters, oversized input and the CA key are refused before anything is recorded). The RBAC decision transaction (ADR-016) is unchanged. For an `APPROVED` decision, a second transaction in the same HTTP call locks the request row (owner-only) and decides again on current data in one snapshot: account eligibility, current grants and limit, enabled target, approval at most 60 s old, no certificate yet (single use), allowed principal. It then inserts the certificate row, signs, verifies the certificate completely (all fields and the CA's Ed25519 signature) and appends `certificate.issued` last. The certificate is returned only after `COMMIT`. There is no endpoint that signs for an existing request, so an old approval can never become a signing authorization. The certificate row (`request_id`, `public_key_fingerprint`) is the binding.
- **Certificate profile.** Client → Gateway hop only. Key ID = access request UUID (reference `-I <request-id>`); principal = username (strict lowercase POSIX name, unique among accounts, never `root` or the Ansible principal `sna12-test`); random 63-bit serial; `-O clear`, `permit-pty`, critical `force-command=/opt/gw/bin/gw-shell`; validity backdated 30 s with the whole window at most 15 minutes and never past the current or approved session limit.
- **Subprocesses.** `spawn` with argument arrays, no shell, absolute executable, closed stdin, 5 s timeout with `SIGKILL`, capped output, minimal environment (no API secrets), private `mkdtemp` files removed on every path.
- **Revocation.** `POST /certificates/:id/revoke` with a fixed reason code, allowed for the certificate's owner or a current `senior` (re-checked in the transaction; anyone else gets the same `404` as a missing certificate). It uses the same request admission as `POST /access/requests` (one shared set of per-process permits, taken after local token verification and before the account lookup). **Commit first, then publish:** one transaction (row lock, fresh facts, update, read of all revoked serials of the CA, `certificate.revoked` audit last, `COMMIT`) records the durable revocation intent; an audit or database failure rolls back before the KRL is touched. After `COMMIT` the KRL is made to list every revoked serial of the CA. Publication only adds entries, so an effective revocation is never undone. A publication failure keeps the committed revocation, logs the allowlisted event `CERTIFICATE REVOCATION KRL NOT PUBLISHED` and answers `503`. A repeated revocation verifies and repairs the KRL, then answers `409` (or `503`). An unknown `COMMIT` still publishes the serials (fail safe) and logs `CERTIFICATE REVOCATION OUTCOME UNKNOWN` with `krl=listed` or `krl=not_listed`.
- **KRL publication and locking** (revised after the independent review of 2026-12-06, which found that a PostgreSQL advisory lock can be lost with its connection while the old writer still renames a stale KRL). All KRL writers are serialized by a **Gateway-local kernel lock**: `flock(2)` on `<SSH_KRL_FILE>.lock`, taken with `/usr/bin/flock` (util-linux, a base system tool, not a new package) on a descriptor that the API process opens and keeps, so the lock lasts exactly as long as that descriptor and process, independent of any database connection. Under the lock: read the current KRL (missing or corrupt → fail closed; never replaced by an empty KRL), list it with `ssh-keygen -Q -l`, and if serials are missing merge them into a copy with `ssh-keygen -k -u`, verify the copy, `fsync`, atomic `rename`, directory `fsync` (a failure is reported, not ignored). The database advisory lock for the KRL was removed.
- **Stale KRL recovery** (added after the follow-up review of 2026-12-06: restoring an older KRL silently re-enables revoked certificates). A manual, executable procedure, `npm run krl:recover`, with both steps under the same KRL `flock`. **Lockdown** installs a trusted base with the user CA key itself revoked, so OpenSSH refuses every certificate of this CA, while plain keys and other CAs (the Gateway maintenance login; the Ansible target hop, checked by target `sshd`) are unaffected. **Reconcile** runs only from lockdown. It rebuilds from the trusted base with every serial from the current KRL, included KRLs, the database's committed revocations and the certificates named by unknown-`COMMIT` events. The procedure requires isolating user SSH access with a control independent of the KRL (maintenance or VM console access kept) for the whole recovery, including any `fsync` or put-back failure, and lifting it only after successful reconciliation and verification. It also requires stopping the API and running lockdown BEFORE any stale KRL content is restored; stale content enters only as a `--base` that is installed already locked down. Reconcile verifies completeness, then installs the complete KRL still locked down (rename and directory `fsync`), then the complete KRL without the lock. Certificates are accepted again only after that last directory `fsync`; if it fails after the rename, the complete locked-down KRL is put back. Unless the operator states that every unknown-`COMMIT` event is supplied, reconcile is refused while any unrevoked, unlisted certificate is still valid (at most 15 minutes). Every refusal or failure keeps the lockdown. No new service, dependency or migration.
- **Consumption.** The Gateway `sshd` reads the KRL (`/etc/gw/krl/revoked_keys`) with `RevokedKeys` (reference section 11.1); it applies to the next authentication. Revocation does not end existing sessions.
- **No schema change.** No migration, grant or dependency was added.

**Reason:** Keeps the CA passphrase and private key out of the API, makes every certificate depend on a fresh authorization at the moment of signing, keeps the decision record, certificate row and audit event consistent, and makes revocation effective in OpenSSH, not only in the database.

**Trade-off:**

- Whoever can open the agent socket can sign certificates: the socket is as sensitive as the CA while the CA is unlocked. After an agent restart or reboot an operator must unlock the CA again; until then issuance is unavailable.
- A refused or failed issuance leaves an approved request without a certificate; the user makes a new request. Such refusals are logged, not audited.
- No `source-address` restriction on the client certificate (the reverse proxy would hide the client address); no per-user request rate limit.
- The KRL grows with every revocation (no pruning of expired serials).
- A revocation committed while the KRL cannot be published is effective only in the database until someone repeats the revocation (no background repair job); `sshd` may accept the certificate until then or until it expires (at most 15 minutes). The operator event says what to do.
- The KRL lock covers API processes on the Gateway host only; a manual KRL change must take the same `flock`.
- Stale KRL recovery is manual (no automatic detection). It relies on the operator not copying an older KRL into place and, after a system restore, running lockdown before users reach Gateway SSH. KRL entries made outside the API after the base was written must be re-added by hand and verified **before** the user SSH isolation is lifted. Lockdown refuses all user certificates, so it is an outage for users, not for maintenance. A lockdown KRL must never be copied to the targets, because they trust the same CA for the Ansible principal.
- Revocation does not terminate open sessions (later session-termination feature).

**Status:** Implemented and tested on 2026-12-06 with temporary test CAs only: unit tests, real `ssh-keygen`/`ssh-agent` tests (including a two-writer KRL lock test), and real PostgreSQL tests on the guarded `zt_test` with KRL queries (`ssh-keygen -Q`). Revised the same day for the independent review findings (KRL lock, commit-first revocation and repair, shared admission on the revoke route), and for stale KRL recovery (verified on `zt_test` with the real command and KRL queries; real `sshd` enforcement is to be verified at Gate G integration before normal Gateway SSH is enabled). No SSH login test (no disposable `sshd` available). **Not deployed:** live CA custody, Gateway `sshd` configuration and the initial KRL are separate approved operations. Pending owner review and an independent review.

## ADR-018: Gateway shell, grant check and second SSH hop

**Decision (implemented 2026-12-06 on branch `feature/gateway-shell`; pending owner review):**

- **Two stages (privilege separation).** `sshd` runs the forced command `/opt/gw/bin/gw-shell` as the user (front stage: no secret, no network). The front stage validates `SSH_ORIGINAL_COMMAND` (exactly one server name; no scp, sftp, rsync, arbitrary command, option or reserved name), reads the certificate that `sshd` itself authenticated (`ExposeAuthInfo` file named by `SSH_USER_AUTH`, opened with `O_NOFOLLOW`, owner and mode checked) and starts the session stage with `sudo -n -u gwshell` (one command, no arguments, three kept variables). The session stage runs as the service account `gwshell`, the only holder of the internal service token and of the throw-away private key. The OS identity is `SUDO_USER`, set by sudo, never by the client.
- **Identity from sshd, not from the client.** The grant check receives the full first-hop certificate. The API verifies the CA signature itself (`decodeUserCertificate`), then compares the certificate's key ID (access request), serial, subject key fingerprint and principal with the database: certificate row, request binding, owner, validity window, revocation, account status, MFA, current RBAC grant, target enabled and not substituted. Any mismatch is a fixed denial code (`invalid_certificate`, `unknown_certificate`, `certificate_mismatch`, `revoked`, `not_yet_valid`, `expired`, `wrong_user`, `account_ineligible`, `not_approved`, `wrong_target`, `no_longer_authorized`, `principal_not_allowed`, `already_claimed`). Every error path fails closed.
- **Internal endpoints.** `POST /internal/grants/check` and `POST /internal/sessions/:id/end`. They accept only a loopback peer with a bearer token. The API stores only the SHA-256 digest of the token (`GW_INTERNAL_TOKEN_SHA256`) and compares digests in constant time; unconfigured means `503`. They share the existing write admission (no extra pooled connections). Settings are all-or-none (`GW_INTERNAL_TOKEN_SHA256`, `GW_SESSION_SOURCE_ADDRESS`).
- **Atomic claim, no migration.** One transaction locks the certificate row (`FOR NO KEY UPDATE`), re-checks all facts in one snapshot, refuses if any session already exists for the certificate, inserts the `sessions` row (`LIVE`) and appends `session.started` last. Two concurrent checks give exactly one session. A certificate opens **one** session, ever. A denial appends `session.denied` with the fixed reason code. An unknown `COMMIT` is reported as a failure and logged as an allowlisted event.
- **Second hop.** The session stage makes a throw-away Ed25519 key in a private `0700` directory and sends only the public key. The API signs a **distinct** certificate profile through the existing CA agent (the API still holds no CA key; the CA custody of ADR-017 is unchanged): principal `hop2:<username>`, key ID = session UUID, critical option `source-address=<Gateway address>`, extension `permit-pty` only, no `force-command`, validity at most 120 s (backdated 30 s) and never past the grant. It is not stored in `certificates`. The principal `hop2:` is not signable under the first-hop profile and the first-hop principal is not signable under this one. The Ansible principal `sna12-test` is untouched and unused.
- **Target connection.** `ssh -tt` with an argument array (no shell), no `ProxyJump`, no agent or key forwarding, `IdentitiesOnly`, only the session key and certificate, `StrictHostKeyChecking=yes` with `/etc/gw/known_hosts` (root-owned, keyed by server name from the trusted inventory), `BatchMode`, no forwarding of any kind. The address and port come from the API (the trusted `servers` row), never from the user.
- **Lifecycle.** The relay pipes stdio with backpressure; the API supplies the remaining duration and the shell enforces the deadline (`SIGTERM`, then `SIGKILL` after a grace period). Client disconnect, `SIGHUP`/`SIGTERM`/`SIGINT`, target failure and internal errors all end the child, report the end (`ENDED` or `KILLED`, reason, byte counts, three attempts) and remove the key directory in `finally`. `session.ended` is audited. **Orphan bound (final verification, 2026-12-06):** ssh runs under coreutils `timeout` (`/usr/bin/timeout`, fixed path) limited to the authorized duration plus a 5 s backstop, with `--kill-after`. If the session stage dies without cleanup (`SIGKILL`, crash), `timeout` still ends the connection at the deadline; certificate expiry alone never ends an established connection. Stop requests go to `timeout`, which forwards them to ssh, and the final `SIGKILL` goes to their process group.
- **No schema change.** No migration, grant or dependency was added. The runtime role already has `SELECT, INSERT, UPDATE` on `sessions` and `certificates` and `INSERT` on `audit_log`.

**Reason:** The user never holds a target credential and never chooses a target address. Authorization is decided by the API from the certificate sshd authenticated, immediately before use, and the target credential exists for seconds, for one session, from one source address.

**Trade-off:**

- A certificate opens one session. After a dropped connection the user requests access again.
- Revoking a certificate does not end a session that is already open (later session-termination feature).
- If the session stage is killed with `SIGKILL`, the row stays `LIVE` and the key stays on disk; the target certificate expires within two minutes and works only from the Gateway. The open ssh connection ends at the authorized deadline plus the backstop (not immediately). There is no reaper for stale `LIVE` rows yet.
- No terminal resize on the second hop (a pty library would be a new dependency; decide with session recording).
- Needs a service account, a sudoers rule, a token file, a known-hosts file and target principal files (all in `gw-shell/examples/`).

**Status:** Implemented and tested locally on 2026-12-06: unit tests, real `ssh-keygen`/`ssh-agent` tests on a temporary CA, real PostgreSQL tests on the guarded `zt_test` (`npm run test:db:sessions`), and relay tests with fake `ssh` scripts and a fake API. `ssh -G` was used to check the effective client configuration. **No `sshd` was available: real SSH login, `SSH_USER_AUTH` format, sudo environment handling, host-key mismatch rejection and `source-address` enforcement by a target are not verified and are mandatory at Gate G.** **Not deployed.** Final bounded verification on 2026-12-06 (owner-requested): identity and metadata provenance, sudo and direct-invocation resistance, token and CA-agent isolation, principal separation, claim-before-credential ordering (including a real PostgreSQL `COMMIT` refusal) and the deadline/orphan bound; one defect fixed (orphan ssh after `SIGKILL`). The four MVP design decisions (principal `hop2:<user>` and per-user target accounts; service account `gwshell` with the one-command sudo rule; token digest scheme; one session per certificate) were accepted by the owner on 2026-12-06, subject to those checks. All real SSH and sudo checks stay mandatory at Gate G.

## ADR-019: SSH authentication provenance for the session stage

**Problem (found in review before deployment):** the `sudo` rule of ADR-018 lets a gateway user start the session stage directly with any `GW_USER_CERT`. A certificate is public and `SSH_USER_AUTH` is a file of the same account, so code running as that user could claim a copied, unused certificate of the user without the private key. The API cannot check possession.

**Decision:** `sshd` vouches for the login. A PAM session hook (`pam_exec`, `optional`, root, `gw-users` only) writes `/run/gw-auth/<audit session id>` (`0440 root:gwshell`) with the audit session ID, login UID, account and the certificate from `SSH_AUTH_INFO_0`. The session stage requires its own `/proc/self/sessionid` and `loginuid` to match a record equal to `SUDO_USER`, `SUDO_UID` and `GW_USER_CERT`, before it reads the token. Records are atomic, never overwritten (conflicting calls reject the session), removed at session close and valid for 60 s. The API, the `sudo` rule and the front stage are unchanged. No dependency or migration.

**PAM environment (independent review findings):** `pam_exec` starts the root launcher with the PAM environment, and its interpreter reads it before `env -i`, at `open_session` and `close_session`, for every SSH account. So the sshd stack must import no user variable: `gw-shell/tools/check-sshd-pam` accepts only the reviewed shape of this Gateway's stack and its `pam_env` sources and fails on everything else. `gw-shell/tools/gw-pam` changes only `/etc/pam.d/sshd`, by one rename (settings and hook together), under one lock shared with the timed rollback, with a recorded state. A general PAM parser or management tool was deliberately not built.

**Trade-off:** one more root component at login. The binding is per login session, not per process: any process inside an authenticated session can use that session's certificate, and no other. It relies on root, `sshd`, the PAM stack order, the kernel audit subsystem and gateway homes the users cannot write.

**Status:** Implemented on branch `feature/ssh-auth-provenance` with local unit and compiled-code tests. An owner-run spike on the Gateway showed that PAM, the forced command and `sudo` share the audit session ID (with and without a terminal), that the authenticated certificate matches, and that the hook runs twice per session with identical data. **Not deployed; the implemented hook and check are not verified on the real stack.**

## ADR-020: Session recording, termination and reconciliation (Phase 3)

**Recording.** The gateway shell records target output as asciicast v2. The file is created with `O_CREAT|O_EXCL|O_NOFOLLOW` and mode 0640 in a `2750 gwshell:gwapi` directory. The shell requires a written and synced header before starting SSH. A write failure stops the relay and rolls back a partial frame so the complete prefix can be verified. The configured 32 MiB cap marks a recording truncated. The shell reports the size and SHA-256 of the complete frames and the API includes the digest in the audited end event. Playback derives the path from the configured directory and session UUID, checks the content against the stored digest, and requires verified recording metadata. Raw input stays out of the recording. Output displayed by a target can still contain secrets.

**Command auditing.** The dashboard reports `unavailable`. The shell forwards terminal input to SSH without collecting command lines. The API refuses command submissions and the runtime database role has no access to the reserved table.

**Termination.** The request transaction locks the session, then verifies and locks the operator account, senior membership and role through commit. The API revokes the first-hop certificate through the existing KRL path. An independent heartbeat gives the shell the termination request. The shell acknowledges it after SSH closes, and the API returns a successful receipt only for that acknowledgment and a published revocation. An outstanding heartbeat is cancelled at shutdown before the bounded end report.

**Reconciliation.** A live row that passes its deadline by 120 seconds is recorded as `ENDED` with reason `reconciled_after_deadline`. Missing heartbeat information is shown as `heartbeatStale`.

**Migration.** The additive migration preserves legacy recording metadata. Playback becomes available only for records with a verified size. The migration transaction applies privileges and its DDL together.

**Status.** The Phase 3 worktree passed local unit, process and HTTP tests. The guarded PostgreSQL 16.16 session suite passed 51 tests across 3 suites on 9 December 2026, including migration over a populated Phase 2 schema. Dashboard client integration and real SSH verification remain pending.

## Open design decisions for Phase 2

The existing architecture is unchanged. Certificate signing custody and revocation are decided in ADR-017. Review the original schema and requirements before deciding Prisma migration ownership, gateway session enforcement, and the final CLI technology (the reference specifies Go + Cobra as primary, with Node + Commander as an allowed alternative). These are pending design decisions, not implemented features. LDAP transport, identity mapping, MFA enrollment and secret storage are decided in ADR-015 (pending review).
