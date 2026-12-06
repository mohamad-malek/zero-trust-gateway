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

**Status:** Manual signing and Ansible renewal script verified. Application issuance/revocation pending.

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

## Open design decisions for Phase 2

The existing architecture is unchanged. Review the original schema and requirements before deciding Prisma migration ownership, application CA signing interface/key custody, certificate revocation, gateway session enforcement, and the final CLI technology (the reference specifies Go + Cobra as primary, with Node + Commander as an allowed alternative). These are pending design decisions, not implemented features. LDAP transport, identity mapping, MFA enrollment and secret storage are decided in ADR-015 (pending review).
