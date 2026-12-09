# Zero-Trust Gateway API

The REST API of the Zero-Trust Gateway. It is a NestJS **modular monolith**: one deployable application, split into feature modules. Each feature module (authentication, access requests, certificates and so on) will live in its own folder under `src/`.

Currently implemented: the application foundation, a liveness endpoint, the database foundation (Prisma schema, migrations, seed, database module) and **authentication** (LDAPS password check, TOTP MFA enrollment, login, short-lived access tokens and `GET /api/v1/me`). Access requests, general authorization (RBAC on routes), SSH certificates, the gateway shell and the CLI are not implemented yet.

The authentication feature is verified with mocked LDAP and a real local PostgreSQL database. It has **not** been verified against the live FreeIPA server yet (see [Limitations](#limitations)).

## Runtime versions

| Item         | Version                                                           | Where it is set                                              |
| ------------ | ----------------------------------------------------------------- | ------------------------------------------------------------ |
| Node.js      | 24.23.0                                                           | `.nvmrc` (exact), `package.json` `engines` (`>=24.23.0 <25`) |
| npm          | 11.21.3 (bundled with Node.js 24.23.0)                            | `engines` requires `>=11.0.0`                                |
| NestJS       | 11.2.12 (`@nestjs/common`, `core`, `platform-express`, `testing`) | `package.json` (exact pins)                                  |
| TypeScript   | 5.9.3                                                             | `package.json`                                               |
| HTTP adapter | Express 5.2.1 (through `@nestjs/platform-express`)                | transitive                                                   |
| LDAP client  | `ldapts` 9.3.6                                                    | `package.json` (exact pin)                                   |
| TOTP         | `otplib` 13.6.0                                                   | `package.json` (exact pin)                                   |
| QR code      | `qrcode` 1.5.4 (`@types/qrcode` 1.5.6, development only)          | `package.json` (exact pins)                                  |
| JWT          | `@nestjs/jwt` 11.0.2 (CommonJS; 12.x is ESM-only)                 | `package.json` (exact pin)                                   |

`.npmrc` sets:

- `engine-strict=true`: `npm ci` fails on an unsupported Node.js or npm version.
- `ignore-scripts=true`: third-party packages cannot run install-time lifecycle scripts. Commands run with `npm run <script>`, `npm start` and `npm test` still work. Only automatic `pre`/`post` hooks are skipped, and this package defines none.

The architecture decision records in [`docs/architecture-decisions.md`](../docs/architecture-decisions.md) explain the choice of Node.js 24.

## Structure

```text
api/
├── src/
│   ├── main.ts                    # Entry point: safe logger, config validation, start, safe exit
│   ├── bootstrap.ts               # Shared app setup used by main.ts and the E2E tests
│   ├── app.module.ts              # Root module
│   ├── access/                    # RBAC authorization and access requests
│   │   ├── access.module.ts
│   │   ├── access.controller.ts   # GET /servers, POST /access/requests, GET /access/requests/:id
│   │   ├── access.service.ts      # Response shapes; uses the user id only
│   │   ├── access.repository.ts   # One-snapshot policy SQL, decision + audit transaction
│   │   ├── access-policy.ts       # Pure additive-RBAC decision function
│   │   ├── access-errors.ts       # 400/401/404/503 mapping, no-store, sanitized alerts
│   │   ├── access-write-admission.ts # Bounded, queue-free limit on decision transactions
│   │   ├── access-request-admission.ts # POST permits: account lookup + decision, released on settle
│   │   ├── access-request-admission.guard.ts # POST guard: local token check, permit, then the shared guard
│   │   ├── source-address.ts      # TCP peer address only, validated for INET
│   │   └── dto/                   # Strict request body and id parsing
│   ├── auth/                      # Authentication feature module
│   │   ├── auth.module.ts
│   │   ├── auth-config.ts         # LDAP_* / AUTH_* validation (fail fast)
│   │   ├── auth.controller.ts     # /auth/login, /auth/mfa/{enroll,verify,activations}
│   │   ├── me.controller.ts       # GET /me
│   │   ├── auth.service.ts        # Login flow
│   │   ├── primary-authenticator.ts # LDAP lookup + account state + password bind
│   │   ├── account-state.repository.ts # Atomic SQL for lockout, MFA and audit
│   │   ├── attempt-admission.ts   # Admits one credential check per account
│   │   ├── attempt-lock.ts        # Per-account advisory lock; fenced result transactions
│   │   ├── auth-errors.ts         # Generic errors, no-store, exception filter
│   │   ├── failure-pacing.ts      # Bounded minimum duration of 401 responses
│   │   ├── dto/                   # Strict request body parsing
│   │   ├── guards/                # Access-token guard, source throttle guard
│   │   ├── ldap/                  # LDAPS client (ldapts) and directory session
│   │   ├── mfa/                   # TOTP, AES-256-GCM secret envelope, enrollment
│   │   ├── throttle/              # In-memory per-source attempt limit
│   │   └── tokens/                # HS256 access and enrollment tokens
│   ├── certificates/              # SSH user certificates and KRL revocation
│   │   ├── certificates.module.ts # Also owns the shared request and write admission
│   │   ├── certificates.controller.ts # POST /certificates/:id/revoke
│   │   ├── certificates.service.ts # HTTP outcomes, response shapes
│   │   ├── certificates.repository.ts # Issuance recheck + revocation transactions
│   │   ├── certificate-config.ts  # SSH_CA_* / SSH_KRL_FILE validation (all-or-none)
│   │   ├── certificate-profile.ts # Server-controlled principal, key id, serial, options, validity
│   │   ├── ssh-public-key.ts      # Strict Ed25519 public key parsing
│   │   ├── ssh-certificate.ts     # Decodes and verifies every issued certificate
│   │   ├── ssh-keygen.ts          # Bounded ssh-keygen runs: sign (-U), KRL verify/merge, lockdown/reconcile under a flock lock
│   │   ├── krl-recovery.ts        # Reconcile: committed and unknown-COMMIT serials, fail-closed rule
│   │   ├── krl-recovery-cli.ts    # Operator command: npm run krl:recover -- lockdown | reconcile
│   │   ├── ssh-certificate-authority.ts # CA operations; fail closed when not configured
│   │   └── dto/                   # Strict revocation body and id parsing
│   ├── sessions/                  # Grant check, session claim and end (internal endpoints)
│   │   ├── internal.controller.ts # POST /internal/grants/check, /internal/sessions/:id/end
│   │   ├── internal-service.guard.ts # Loopback peer + bearer token digest
│   │   ├── sessions.service.ts, sessions.repository.ts # Verification, atomic claim, audit
│   │   ├── second-hop-profile.ts  # hop2:<user> certificate profile
│   │   ├── session-config.ts      # GW_INTERNAL_TOKEN_SHA256 / GW_SESSION_SOURCE_ADDRESS
│   │   └── dto/                   # Strict internal request parsing
│   ├── gw-shell/                  # Forced command (standard library only): front stage, session stage, relay
│   ├── common/
│   │   ├── body-parser-errors.ts  # Generic responses for invalid request bodies
│   │   ├── safe-console-logger.ts # Logger that withholds error details
│   │   ├── safe-log-events.ts     # Exact allowlist of printable operator events
│   │   └── startup-error.ts       # Allowlisted startup failure messages
│   ├── config/
│   │   └── app-config.ts          # PORT/HOST validation (pure function)
│   └── health/
│       ├── health.module.ts
│       ├── health.controller.ts
│       └── health.service.ts
├── test/                          # E2E tests (in-process and real compiled process)
├── .env.example                   # Non-sensitive example configuration
├── .nvmrc, .npmrc
├── eslint.config.mjs, .prettierrc, .prettierignore
├── tsconfig.json, tsconfig.build.json
└── package.json, package-lock.json
```

Unit tests (`*.spec.ts`) sit next to the code they test.

## Configuration

Configuration comes from environment variables. It is validated **before** the application is created. An invalid value stops startup with exit code 1; it is never replaced by a default.

| Variable | Default     | Rule                                                                                                |
| -------- | ----------- | --------------------------------------------------------------------------------------------------- |
| `PORT`   | `3000`      | Whole number 1–65535, decimal digits only (no sign, no leading zero, no spaces)                     |
| `HOST`   | `127.0.0.1` | Must be exactly `127.0.0.1`. Any other value (`0.0.0.0`, `::`, `localhost`, a LAN IP) stops startup |

**Database** (`DB_*`): see [Database](#database). Required at startup, because the authentication module uses the database.

**Authentication.** All of these are validated at startup; a missing or invalid value stops startup with a fixed message that never contains the value.

| Variable                  | Default | Rule                                                                                                                                       |
| ------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `LDAP_URL`                | none    | `ldaps://<host name>[:port]` only. Plain `ldap://`, StartTLS, IP literals, paths and credentials in the URL are refused. Default port 636. |
| `LDAP_CA_FILE`            | none    | Absolute path to the PEM CA that signed the directory certificate. It replaces Node's default trust roots for LDAP.                        |
| `LDAP_BIND_DN`            | none    | DN of the read-only service account used for the user search.                                                                              |
| `LDAP_BIND_PASSWORD`      | none    | Secret. Service account password.                                                                                                          |
| `LDAP_USER_BASE_DN`       | none    | Search base for users, for example `cn=users,cn=accounts,dc=...`.                                                                          |
| `LDAP_TIMEOUT_MS`         | `5000`  | 1000–30000. Connect and operation timeout.                                                                                                 |
| `AUTH_JWT_SIGNING_KEY`    | none    | Secret. Base64, 32–128 random bytes. Separate per-purpose HS256 keys are derived from it with HKDF-SHA256.                                 |
| `AUTH_MFA_ENCRYPTION_KEY` | none    | Secret. Base64, exactly 32 random bytes (AES-256). Must differ from the JWT key.                                                           |
| `AUTH_MFA_KEY_ID`         | `1`     | 1–255. Written into every MFA secret envelope, so a later key rotation can tell keys apart.                                                |

Generate a key with `openssl rand -base64 32`. Keep secrets out of Git and out of `.env.example`; the MFA encryption key must never be stored in PostgreSQL.

**SSH certificates.** Optional as a group: the first three are set together or not at all (a partial set stops startup). With none of them, certificate issuance and revocation are **disabled and fail closed** (`503`). No setting holds a secret: the CA private key and its passphrase are never given to the API (see [SSH certificates and revocation](#ssh-certificates-and-revocation)).

| Variable                 | Default               | Rule                                                                                                                  |
| ------------------------ | --------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `SSH_CA_PUBLIC_KEY_FILE` | none                  | Absolute path of the CA **public** key; must be one Ed25519 OpenSSH public key.                                       |
| `SSH_CA_AGENT_SOCKET`    | none                  | Absolute path (at most 100 bytes) of the dedicated ssh-agent socket that holds the unlocked CA key.                   |
| `SSH_KRL_FILE`           | none                  | Absolute path of the KRL that the Gateway `sshd` reads (`RevokedKeys`). Must already exist; the API never creates it. |
| `SSH_KEYGEN_PATH`        | `/usr/bin/ssh-keygen` | Absolute path of `ssh-keygen` (no `PATH` lookup).                                                                     |

**Gateway shell and sessions.** Optional as a group (both or neither; a partial set stops startup). Without them the internal endpoints answer `503`.

| Variable                    | Default | Rule                                                                                                                               |
| --------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `GW_INTERNAL_TOKEN_SHA256`  | none    | 64 hex characters: SHA-256 of the service token (hashed without the trailing newline). The token itself is never given to the API. |
| `GW_SESSION_SOURCE_ADDRESS` | none    | Unicast IPv4 address of the Gateway on the target network; the second-hop certificate is bound to it.                              |

The API binds only to IPv4 loopback. In the planned deployment, a TLS reverse proxy (nginx on port 443) on the Gateway host forwards requests to it. That proxy is not part of this package; see [Trusted reverse proxy](#trusted-reverse-proxy) for how the API learns the real client address.

### Trusted reverse proxy

Behind nginx every TCP peer is `127.0.0.1`. To keep the real client address for the source throttle and the recorded source address, the API trusts one header from one authenticated proxy. It never trusts `X-Forwarded-For`, `X-Real-IP` or `Forwarded`, and never trusts "any loopback caller".

| Variable                | Default | Rule                                                                                                                                                                                                                                                |
| ----------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GW_PROXY_TOKEN_SHA256` | none    | Optional. SHA-256 (64 hex characters) of the secret nginx sends in `X-GW-Proxy-Token`. The secret itself is never given to the API. Unset means direct mode. A value that is set but not a digest, an empty value included, stops startup (exit 1). |

With the setting present, per request:

- **No `X-GW-Proxy-Token`**: a direct caller (gateway shell, operator, any local process). Its own TCP peer is its address; `X-GW-Client-IP` and every other forwarding header it sends are ignored, so a local caller cannot choose its address.
- **Token header present twice**: `400`, never compared. **Wrong or malformed token** (not 64 lowercase hex characters), or a non-loopback peer: `401`, the same generic body as other authentication failures. The digest comparison is constant-time.
- **Valid token**: `X-GW-Client-IP` must appear exactly once and be one plain IPv4 or IPv6 host address (no zone index, port, prefix, list or whitespace; not unspecified, multicast or reserved), otherwise `400`. The normalised address becomes the request's source (throttle and `access_requests.source_ip`). It is kept in server memory keyed by the request object; the two proxy headers are then removed from the request.
- **`/api/v1/internal/*`** refuses a proxied request (`401`) even with the correct service token: internal callers connect to the loopback port directly, never through nginx.
- Nothing logs a proxy header value.

nginx must overwrite these headers on every proxied request (`proxy_set_header` replaces a client-supplied header of the same name) and drop the others:

```nginx
proxy_set_header X-GW-Proxy-Token <64 hex characters>;   # kept in a root-only file
proxy_set_header X-GW-Client-IP   $remote_addr;
proxy_set_header X-Forwarded-For  "";
proxy_set_header X-Real-IP        "";
proxy_set_header Forwarded        "";
```

With `GW_PROXY_TOKEN_SHA256` unset the middleware is not installed and all of these headers are ignored (the previous behaviour). Operational limits: (1) whoever can read the nginx configuration holding the token (root) is the authority for client addresses and could claim any address; (2) if nginx is misconfigured and stops sending the token, the API **silently falls back to the direct-caller case** (every client appears as `127.0.0.1`, one shared throttle bucket). That fails safe, since nothing is trusted, but attribution is lost, so check the recorded address after deployment; (3) rotating the secret means changing nginx and this digest together and restarting both.

`npm start` runs `node --enable-source-maps --env-file-if-exists=.env dist/main.js`. Node.js itself loads `.env` from the **current working directory** if the file exists (no `dotenv` package is used). Variables already set in the environment take precedence over values in the file. Copy `.env.example` to `.env` for local changes; `.env` files are ignored by Git.

## Commands

Run from `api/` with Node.js 24.23.0 active (`nvm use`).

```bash
npm ci                  # Clean install from package-lock.json
npm run build           # Compile to dist/ (tsc)
npm start               # Run dist/main.js (listens on 127.0.0.1:3000)
curl -i http://127.0.0.1:3000/api/v1/health   # -> 200 {"status":"ok"}

# Development (two terminals)
npm run build:watch     # Recompile on change
npm run start:dev       # Restart node when dist/ changes

# Checks (none of these modify files)
npm run typecheck
npm run lint
npm run format:check
npm test                # Unit tests
npm run test:e2e        # Clean build, then E2E tests
npm run test:db         # Real-database tests (resets zt_test only; see Database)
npm run test:db:auth    # Real-database authentication tests (resets zt_test only)
npm run test:db:access  # Real-database RBAC and access-request tests (resets zt_test only)
npm run test:cov        # Unit tests with coverage (written to coverage/, ignored by Git)
npm run audit:outbox -- status   # Operator: pending audit events (see Audit outbox recovery)
npm audit --omit=dev    # Production dependency audit
npm audit               # Full dependency audit
```

`npm run lint:fix` and `npm run format` _do_ change files; use them only while developing.

## Endpoint

| Method | Path                           | Auth                          | Body (JSON)                              | Success response                                                                   |
| ------ | ------------------------------ | ----------------------------- | ---------------------------------------- | ---------------------------------------------------------------------------------- |
| GET    | `/api/v1/health`               | none                          | none                                     | `200 {"status":"ok"}`                                                              |
| POST   | `/api/v1/auth/login`           | none                          | `username`, `password`, `totp`           | `200 {accessToken, tokenType:"Bearer", expiresIn:1800, expiresAt}`                 |
| POST   | `/api/v1/auth/mfa/activations` | access token, role `senior`   | `userId`                                 | `201 {activationCode, expiresAt}`                                                  |
| POST   | `/api/v1/auth/mfa/enroll`      | none (activation code inside) | `username`, `password`, `activationCode` | `200 {secret, otpauthUri, qrCodeDataUrl, enrollmentToken, expiresIn:600}`          |
| POST   | `/api/v1/auth/mfa/verify`      | enrollment token              | `totp`                                   | `200 {mfaEnabled:true}`                                                            |
| GET    | `/api/v1/me`                   | access token                  | none                                     | `200 {id, username, fullName, email, status, mfaEnabled, roles}`                   |
| GET    | `/api/v1/servers`              | access token                  | none                                     | `200 {servers:[{id, hostname, description, environment, ssh, maxSessionMinutes}]}` |
| POST   | `/api/v1/access/requests`      | access token                  | `serverId`, `reason`                     | `201` recorded RBAC decision (`decision` is `APPROVED` or `DENIED`)                |
| GET    | `/api/v1/access/requests/:id`  | access token (owner only)     | none                                     | `200` the caller's own request                                                     |

Every other path returns 404, including `/`, `/health` and `/api/v1`. Authentication and access-request bodies must be `application/json` with exactly the listed string fields. Authentication and access responses carry `Cache-Control: no-store`. See [RBAC and access requests](#rbac-and-access-requests) for the exact contract.

This is a **liveness** check: it only shows that the process is running and serving HTTP. It does **not** check PostgreSQL, LDAP, the SSH CA or any other dependency, and must not be used as a readiness signal. Dependency status reporting is planned.

## Authentication

**Account provisioning.** Users are never created automatically. A local `users` row must already exist with `ldap_id` equal to the user's FreeIPA `ipaUniqueID`, `status = ACTIVE` and the intended roles. The username is only used to find the directory entry; the stable `ipaUniqueID` decides which local account it is. Creating users and roles is a separate, later feature.

**Login** (`POST /auth/login`):

1. The per-source throttle runs first (see below).
2. The service account binds over LDAPS and searches for exactly one entry with `uid=<username>` (filter values are escaped by `ldapts`; usernames are also limited to `[a-z0-9_.-]`, 1–32 characters). The search uses the LDAP simple paged results control (page size 2) and sends **at most two** search requests; it does **not** use the `sizeLimit` option: with `sizeLimit` set, the pinned `ldapts` 9.3.6 returns a truncated (`sizeLimitExceeded`) result as if it were complete. An identity is accepted only after a successful, complete search that fits in the first page: any non-success final status, any search reference (referrals are never followed), a continuation cookie on the first page (the second request is only made to see it, its result is always refused and a third request is never sent), zero or two entries, a missing or malformed `ipaUniqueID`, or `nsAccountLock=TRUE` is refused. See **Directory search bound** below for what the client cannot limit.
3. The local account is found by `ldap_id`. **Attempt admission** (below) then runs: the account's attempt lock is taken, and an administrative `LOCKED` status, an active temporary lockout or 5 confirmed failures in the current window are refused here, **before** the user's password is checked.
4. Only an admitted attempt for a provisioned account checks the password, with a bind as the user's own DN. No user bind is ever made for an unknown, filtered, ambiguous, incomplete, disabled, unprovisioned, locked or not-admitted identity, because such a bind would reach a real directory account and could count against its FreeIPA password policy. An empty password is never sent (LDAP would treat it as an anonymous bind and "succeed"). Every `401` from login, enroll and verify is held back to at least 300 ms after the request started, to narrow the timing difference between refusals with and without a bind. This padding is bounded; it does not make responses indistinguishable.
5. MFA must be enabled. The stored secret is decrypted and the TOTP code is checked (6 digits, 30-second steps, at most one step before or after the current one).
6. One conditional SQL `UPDATE` then completes the login: it re-checks `ACTIVE`, MFA still enabled with the same secret, no temporary lockout, and that the TOTP step is newer than the last used one. It stores the step, clears the failure counter and writes the `auth.login.succeeded` audit event in the same transaction. Only after this commits is the access token signed. Two requests with the same code: at most one succeeds.

**Attempt admission, failure counting and lockout.** Every credential check (login password and TOTP code, enrollment password, MFA confirmation code) runs inside an **attempt**:

1. **Attempt lock.** The API takes a per-account PostgreSQL advisory lock (`pg_try_advisory_lock`, session level) on a connection from a small dedicated pool. It never waits: if another attempt for the same account is in progress in any API process, the request is refused at once (`401`, audited as `attempt_in_progress`, not counted) before any check. So at most **one** credential check per account runs at a time, across all processes. The lock is held outside any transaction and holds no row lock, so it never takes part in the lock order below and the audit-chain lock is never held during a directory call.
2. **Admission check.** On the locked account row, at the current database time: an administrative `LOCKED` status, an active temporary lockout, or 5 confirmed failures in the current 15-minute window refuse the attempt. Admission **writes nothing**.
3. **Check, then one result.** The password or code is checked. Then at most one result is written (a second write for the same attempt is refused):
   - **wrong password or wrong TOTP code**: one **confirmed failure** is added, in the window that is current when the result is written. A window older than 15 minutes is replaced by a new one that starts at 1, so a result that arrives late can never lock the account from an expired window. The write that makes the count reach 5 starts the 15-minute temporary lockout, exactly once per window;
   - **full login success**: the failure state is reset in the same transaction that records the TOTP step, but **only if it is still the state the attempt was admitted with**, so a late success can never clear a newer lockout or newer failures;
   - **anything else** (a replayed TOTP code, a lost race, MFA not enabled, a successful enrollment step, a directory or database error): nothing is written to the failure state.
4. **End.** The lock is always released (in a `finally` block).

`failed_login_count` therefore holds confirmed failures only. Attempts in progress, and attempts refused because another one was in progress, are never counted and can never start a lockout.

**Fencing: a result is written only while the attempt still owns the account.** The admission check and every result write (failure count, login success, enrollment start, MFA confirmation) run as transactions **on the lock session itself**, the database connection that holds the attempt lock. A session-level advisory lock lasts exactly as long as its session. So if the lock session ends (network failure, server-side kill, the 60-second hold limit), PostgreSQL releases the lock, a replacement attempt may take it, and the old attempt can write nothing more: its session no longer exists. This does not depend on the application noticing the loss. When it does notice (connection error, hold limit), the attempt is aborted at once: no new check is started, and a password bind in progress is cancelled by closing its directory connection. The request returns `503` with no token, no enrollment secret and no MFA change.

**Confirmed failures: one durable path (audit outbox).** A wrong password or code is recorded in two steps:

1. **Enqueue**, in **one** transaction on the lock session: the counter increment (and, at the 5th failure, the 15-minute lockout) and a plain `INSERT` of the audit event into `gateway.audit_outbox`. The event id is the attempt id. This transaction does not take the audit-chain lock, so a busy or blocked audit chain cannot undo a counted failure. A second event with the same id fails on the primary key and rolls back its counter change too, so one attempt can never be counted twice.
2. **Deliver**, after the enqueue is acknowledged: one bounded call of `gateway.audit_outbox_deliver(event id)`. In one transaction it locks the outbox row, appends exactly one entry to the audit hash chain (through the normal trigger) with the original `eventId` and `eventCreatedAt` in the hashed details, and marks the row delivered. Delivered rows are kept as deduplication records.

What the caller sees:

- enqueue committed and delivered: the normal `401`;
- enqueue committed, delivery failed or timed out (for example the audit chain is blocked): the failure **is** counted and the event stays **pending** (durable); `AUDIT EVENT PENDING` is logged; `503`. The operator delivers it later (see **Audit outbox recovery**);
- enqueue definitely rolled back, or the lock was lost before `COMMIT`: nothing was recorded; `FAILURE NOT RECORDED` is logged; `503`;
- `COMMIT` sent but not acknowledged: **never retried**. It may or may not have committed; `FAILURE OUTCOME UNKNOWN` is logged with the event id and the lock session's server process id, for reconciliation; `503`.

A `COMMIT` error counts as a proven rollback only if the answer establishes it: a `ROLLBACK` command tag, or SQLSTATE `40001`, `40002`, `40P01` or class `23`. Everything else, including `08007` (transaction_resolution_unknown) and `40003` (statement_completion_unknown), a timeout, a lost connection or a fatal error, is an **unknown** outcome. A successful login, enrollment start or confirmation with an unknown outcome returns `503`, issues nothing and logs `OUTCOME UNKNOWN`; its audit entry, if it committed, carries the `attemptId`. Every request that fails closed with `503` also logs a sanitized `AUTH UNAVAILABLE` alert (error class and code only), including during a complete database outage. Log lines contain only fixed text, ids, counters, SQLSTATE codes and error class names, never passwords, codes, secrets, tokens or error messages.

Release of the attempt lock is bounded on every path: a failed unlock ends the database session (PostgreSQL then releases the lock); a crashed or killed process ends its session; an attempt still running after 60 seconds loses its lock; and if the application host becomes unreachable, PostgreSQL ends the idle lock session after 90 seconds (`idle_session_timeout`, set for these sessions only). When the lock pool (4 connections per process) is exhausted, new attempts fail closed with `503` after 3 seconds. Administrative `LOCKED` is separate and is never cleared by the API.

**Transactions and locks.** Every authentication transaction sets `lock_timeout` to 3 seconds, so a request never waits indefinitely for a row or for the audit chain; a timed-out wait rolls back and returns `503`. Locks are always taken in the same order: `users` rows in ascending id order, then the issuer role row, then (in the last statement) the audit-chain lock. Decisions are made by a statement that runs **after** those locks are held, using `clock_timestamp()`, so a lock wait cannot make the decision use an older snapshot or an older time (an activation code that expires during a lock wait is refused).

**Directory search bound (deployment prerequisite).** The pinned `ldapts` sends the paged results control as **non-critical** and has no option to make it critical (`searchPaginated` builds the control itself, and `search()` refuses a paging control supplied by the caller). A directory server that ignores the control may answer one search with every matching entry; the client reads that whole response into memory before the application can refuse it (as ambiguous or incomplete). The application refuses such results and bounds the search time (`timeLimit` and the client timeout), but it **cannot bound the response size**. Before production use, the operator must therefore verify on the FreeIPA server that the service account's paged searches are honoured, and set a small result ceiling for the service account (389 Directory Server `nsSizeLimit` and `nsPagedSizeLimit` on the service account entry). With that ceiling, an oversized result ends with `sizeLimitExceeded`, which the application (searching without `sizeLimit`) refuses. This is a mandatory deployment step and has not been done or verified.

**Source throttle.** At most 10 attempts per 60 seconds per client address on `login`, `enroll` and `verify` (then `429`). The address is the TCP peer address, or, only for requests that carry the valid proxy token, the client address that the trusted proxy supplied ([Trusted reverse proxy](#trusted-reverse-proxy)); `X-Forwarded-For` is always ignored. The table is in memory, capped at 10,000 addresses.

**MFA enrollment.** No user can turn on MFA alone with only a password:

1. A `senior` user issues a one-time activation code for another, `ACTIVE` account that has no MFA yet (`POST /auth/mfa/activations`). Self-issuance is refused. The code is 32 random bytes (base64url). Only its SHA-256 hash is stored, it expires after 15 minutes, and issuing a new code replaces the old one.
2. The user calls `POST /auth/mfa/enroll` with their LDAP password and the code. One conditional `UPDATE` consumes the code (hash matches, not expired, account still `ACTIVE`, MFA not enabled, no lockout, issuer unchanged and still authorized) and stores a new pending secret, encrypted. The response contains the secret, the `otpauth://` URI and a QR code, plus a 10-minute **enrollment token** that is bound to this exact pending secret.
3. The user calls `POST /auth/mfa/verify` with the enrollment token and a code from their app. MFA is enabled only if the account still holds that same pending secret. The enrollment token is not an access token and is refused by every protected route.

**Issuer authorization point.** Issuance locks the issuer and target rows and the `senior` role row; consumption (enrollment start) locks the account and issuer rows and the role row. A fresh statement then checks, at the current database time, that the issuer is `ACTIVE`, has MFA enabled, is not temporarily locked and still holds `senior`. That statement is the **authorization decision point**; the operation takes effect in the same transaction. Ordering under `READ COMMITTED` (an accepted design decision):

- a revocation (status change, lockout, role rename or removal of the `senior` membership) that committed **before** the decision point causes denial;
- a revocation that overlaps an operation already past its decision point may be ordered **after** that operation. Status and lockout changes and role renames wait for the operation's row locks; a membership `DELETE` on `user_roles` does not (the runtime role cannot lock those rows) and is simply ordered after it;
- an issued code grants nothing by itself: its **consumption** makes a **new** decision about the issuer at that time, so a revocation committed before enrollment starts stops the code from being used.

No trigger or extra grant is used for this.

Enabled MFA is never replaced through the API, and there is no public MFA reset. **Interrupted enrollment:** if the user never completes `verify` (lost the QR code, token expired), a `senior` issues a new activation code and the user enrolls again; the new pending secret replaces the unconfirmed one. A lost device after MFA is enabled needs an administrator procedure that does not exist yet; there is no password-only bypass. **Bootstrap:** the first `senior` cannot receive a code from another `senior`. That uses the existing owner-only bootstrap path in the database (a code with no issuer, written by the migration role, audited by a trigger). It is an operator action, never an API call.

**MFA secret storage.** AES-256-GCM with a key that is only in the environment (`AUTH_MFA_ENCRYPTION_KEY`). Envelope: `version (1 byte) | key id (1 byte) | nonce (12 random bytes) | ciphertext | tag (16 bytes)`. The additional authenticated data binds the envelope to the format version, key id and **user id**, so a secret copied to another user's row does not decrypt. Any failure (wrong key, tampering, wrong user) is fail-closed and gives a generic `503`.

**Access tokens.** HS256 JWT, valid exactly 30 minutes. Claims: `iss`, `aud`, `sub` (internal user UUID), `jti`, `typ`, `iat`, `exp`, and nothing else. Verification pins the algorithm and the header, checks issuer, audience, purpose, exact claim set and lifetime, with zero clock tolerance. Access and enrollment tokens use different derived keys, audiences and `typ` values. On every request the guard reloads the account: it must exist, be `ACTIVE`, not temporarily locked, and have MFA enabled. Roles are read from the database each time, so role changes apply immediately. There are no refresh tokens.

**Errors.** Every authentication failure returns the same `401 {"message":"Authentication failed"}` (missing or invalid tokens: `Authentication required`). Directory or database problems return `503 Authentication service unavailable`. Bodies never include passwords, codes, secrets, tokens or the reason.

**Audit events** (in the existing hash chain): `auth.login.succeeded`, `auth.login.failed`, `mfa.activation.issued`, `mfa.activation.denied`, `mfa.enrollment.started`, `mfa.enrollment.completed`, `mfa.enrollment.failed`. Details contain a reason code, the source address and counters, never secrets. Successful events are written in the same transaction as the state change, so a rolled-back change records no success. Rejected attempts are written in their own transaction, so they are kept.

## RBAC and access requests

PostgreSQL is the authorization source of truth (FreeIPA is only the identity source). The seed's permission matrix (below) is **data**, not code: every decision reads the current rows.

| Role       | SSH targets and maximum session minutes |
| ---------- | --------------------------------------- |
| `junior`   | `web01` 15                              |
| `operator` | `web01` 30, `files01` 30                |
| `dba`      | `db01` 30                               |
| `senior`   | `web01` 60, `db01` 60, `files01` 60     |
| `auditor`  | none                                    |

File-transfer and sudo-request flags stay `false`; those features do not exist yet.

**Policy (additive RBAC).** For one user and one target, at one database time:

1. The account must exist, be `ACTIVE`, have MFA enabled and not be temporarily locked. Otherwise the caller is not authenticated any more: `401`, nothing recorded.
2. The target id must be in the `servers` inventory. Otherwise `404`, nothing recorded.
3. A disabled target is `DENIED` (`server_disabled`) for everyone, including `senior`.
4. At least one **currently assigned** role must have a `role_permissions` row for the target with `can_ssh = true`. A missing row or `can_ssh = false` is the absence of a grant, never an overriding deny. Otherwise `DENIED` (`no_ssh_grant`).
5. `APPROVED` (`ssh_grant`): `maxSessionMinutes` is the **minimum** `max_session_minutes` among the SSH-granting roles only.

No role is special-cased. Inconsistent data (for example a grant without a valid 1–60 minute duration) is never guessed around: the request fails closed with `503`.

**Freshness and consistency.** The access token guard checks the account on every request, but the roles it loads are **not** used for decisions. The decision re-reads account state, role memberships, grants and the target in **one SQL statement**, which has one snapshot and one database time. That time is `transaction_timestamp()`, the start of the current transaction, which always precedes the statement's snapshot. Lockout expiry is therefore judged at or before the moment the rows were read. Later clocks are not safe: `clock_timestamp()` advances during execution, and `statement_timestamp()` is reset when the extended-protocol Execute message arrives, after Bind has already taken a SELECT's snapshot. Either could combine a lockout that expired after the snapshot with a grant that was revoked while the account was still locked. A lockout that expires between the transaction start and the snapshot (only `set_config` runs before the facts statement) is conservatively still active. Authentication keeps `clock_timestamp()` because its decisions follow row-lock waits; this statement waits for no lock. That statement is the **linearization point**: a role, grant, account or target change committed before it is fully seen; one committed after it is ordered after the decision. Facts from different moments are never combined. `GET /servers` uses the same single-statement approach.

**Transaction.** `READ COMMITTED`, `lock_timeout` 3 s (as for authentication):

1. the facts statement (above);
2. the pure policy function decides;
3. `INSERT` into `access_requests`;
4. `INSERT` of the `access.request.decided` audit event (last statement; it takes the audit-chain lock, the only lock this transaction can wait for).

The row and its audit event commit together or not at all, and the response is sent only after `COMMIT` is acknowledged. No row locks are taken; the foreign-key checks take `KEY SHARE` on the user and server rows, which does not conflict with authentication's `FOR NO KEY UPDATE`. The established lock order (users rows, issuer role row, audit-chain lock last) is kept. If an error arrives after all statements succeeded, the `COMMIT` outcome is **unknown**: it is never retried, the response is `503`, and `ACCESS DECISION OUTCOME UNKNOWN` is logged with the server-generated request id. An operator can reconcile it: a committed decision has an `access_requests` row with that id and an audit entry whose `details.requestId` is the same. This line is an **allowlisted safe event** (`src/common/safe-log-events.ts`), so the production logger prints it (see **Sanitised logging**); it contains only fixed text, the request and user UUIDs, the error class name and an optional short code. An error before that point is a definite rollback (`ACCESS DECISION NOT RECORDED`, withheld in production like other error text).

**Write admission (connection pool protection).** Every decision transaction ends by appending to the audit chain, which takes one global lock, and while it waits it keeps a connection from the shared Prisma pool (10 connections). At most **4** decision transactions per process may be in progress at once (`AccessWriteAdmission`). The slot is taken **before** the transaction opens and released on every path (approved, denied, not recorded, rolled back, unknown `COMMIT`). A request over the limit is refused **at once** with the generic `503` and `Retry-After: 1`. There is no queue, so refused requests never wait and never hold a connection. Four writers leave at least 6 connections for the token guard, listings, lookups and authentication; more concurrent writers would not add throughput because the audit-chain lock serializes their last statement anyway. The limit is per process: several processes are bounded by the database's own connection limit, not by this counter.

**Request admission for `POST /access/requests` and `POST /certificates/:id/revoke` (account lookup included).** Both write routes use the same guard and **one shared set of permits** (`AccessRequestAdmission`, provided once by `CertificatesModule`), so a mix of the two is bounded together. The access token guard re-reads the account from the database before the controller runs, so the decision ceiling alone does not bound a burst of POSTs: each one would still take a pooled connection for its account lookup. POST therefore uses its own guard (`AccessRequestAdmissionGuard`), in this order:

1. the bearer token is checked **locally** (signature, issuer, audience, purpose, lifetime; no database). A missing or invalid token is `401` and takes no permit, so overload never hides an authentication failure;
2. one **permit** is taken (`AccessRequestAdmission`, at most **4** per process, no queue). Over the limit: the generic `503` with `Retry-After: 1` at once, **before any database access**;
3. the shared, unchanged `AccessTokenGuard` runs: it re-reads the current account state and roles from the database. Token claims never replace this check.

The permit covers the account lookup **and** the decision transaction. A POST holds at most one pooled connection at a time (the lookup returns its connection before the transaction asks for one), so POSTs use at most 4 of the 10 connections in both stages together, and at least 6 stay for other routes. The limit equals the decision ceiling, which is kept unchanged as a second bound: a POST that passes its lookup always finds a decision slot. The permit is released when the guard fails (`401`, `503`), and otherwise by the handler in `finally`, after its database work has settled (`201`, `400`, `404`, rollback, unknown `COMMIT`). If the client disconnects, the permit is **not** released while the lookup or the transaction is still running; only a permit with no database work in flight and no handler yet is released when the connection closes, and that handler then does no database work. Under overload, a valid token for an account that is no longer usable gets `503` rather than `401`, because the account is not read. `GET` routes and authentication routes are unchanged and not subject to this admission. The shared `AccessTokenGuard` was **not** modified.

**An approval is a historical record, not a credential.** A role or grant revoked after the decision does not change the stored row. The decision opens no session. A certificate is issued only in the same `POST`, for the public key sent with it, after a **second, fresh check** on current data (see [SSH certificates and revocation](#ssh-certificates-and-revocation)). There is no endpoint that signs for an existing request, so a stored `APPROVED` row is never enough to sign a certificate.

**Source address.** The TCP peer address of the connection, normalised (IPv4-mapped IPv6 becomes IPv4) and validated as a single IPv4/IPv6 host before it is stored as `INET`. `X-Forwarded-For`, `X-Real-IP` and `Forwarded` are never read. The address is the TCP peer, or the validated address from `X-GW-Client-IP` when (and only when) the request carries the valid proxy token ([Trusted reverse proxy](#trusted-reverse-proxy)). An address that cannot be stored safely fails closed (`503`).

### API contract

All routes need `Authorization: Bearer <access token>`. The guard runs first, so any request without a valid access token is `401` whatever its body. Responses carry `Cache-Control: no-store`.

**`GET /api/v1/servers`** → `200`:

```json
{
  "servers": [
    {
      "id": "6f1c…",
      "hostname": "web01",
      "description": "Lab web server",
      "environment": "LAB",
      "ssh": true,
      "maxSessionMinutes": 15
    }
  ]
}
```

Only enabled targets that a current role grants SSH to, sorted by host name. IP addresses and ports are not returned (targets are reached only through the gateway).

**`POST /api/v1/access/requests`** with exactly these fields (`publicKey` is optional):

```json
{
  "serverId": "<canonical lowercase UUID>",
  "reason": "check slow queries",
  "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… [comment]"
}
```

`publicKey`: one OpenSSH **Ed25519** public key line, at most 256 characters, printable ASCII only. The base64 must decode to exactly one Ed25519 key. The optional comment may use only letters, digits and `@._+:-`; it is discarded. RSA, ECDSA, security-key and certificate types, private keys, several keys, line breaks and the CA's own key are refused with `400`, before anything is recorded.

`reason`: 1–500 characters (trimmed; blank refused), one line of printable text: control characters, line/paragraph separators, bidirectional formatting characters and unpaired surrogates are refused. Any other field (user, roles, permissions, decision, method, duration, source address, risk values, ...) is refused with `400`. The reason is untrusted text: it is stored and returned to its owner, never logged and never copied into audit details.

`201` means "decided and recorded". It is **not** an access grant: read `decision`.

```json
{
  "requestId": "9a0e…",
  "serverId": "6f1c…",
  "hostname": "web01",
  "reason": "check slow queries",
  "decision": "APPROVED",
  "decisionMethod": "RBAC",
  "decisionReason": "ssh_grant",
  "maxSessionMinutes": 15,
  "riskScore": null,
  "factorScores": null,
  "requestedAt": "2026-12-06T12:00:00.000Z",
  "decidedAt": "2026-12-06T12:00:00.004Z",
  "certificate": null
}
```

A denied request has `"decision": "DENIED"`, `"decisionReason": "no_ssh_grant"` or `"server_disabled"` and `"maxSessionMinutes": null`. `riskScore` and `factorScores` are SQL `NULL` (the risk engine is a later feature; no scores are invented). `certificate` is `null` for a denied request and for a request without `publicKey`; for an approved request with a key it is the issued certificate (see [SSH certificates and revocation](#ssh-certificates-and-revocation)).

**`GET /api/v1/access/requests/:id`** → `200` with the same fields except `certificate`, only for the caller's own request. Another user's request (including for `senior`) and a non-existent id give the identical `404`; the ownership check is part of the SQL query.

**Errors** (fixed bodies, nothing submitted is echoed):

| Status | Body `message`                       | When                                                                                                                                                                                                                                                           |
| ------ | ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | `Invalid request`                    | malformed JSON body, non-JSON content type, extra or missing field, malformed UUID or reason                                                                                                                                                                   |
| 401    | `Authentication required`            | missing, invalid, expired or enrollment token; account locked, temporarily locked, MFA off or gone (at the guard or at decision time)                                                                                                                          |
| 403    | `Certificate not issued`             | approved, but the fresh issuance check refused (see the certificates section); the request stays recorded, without a certificate                                                                                                                               |
| 404    | `Not found`                          | unknown `serverId`; request id that does not exist or belongs to someone else                                                                                                                                                                                  |
| 503    | `Authentication service unavailable` | the guard cannot read the account (database down)                                                                                                                                                                                                              |
| 503    | `Service unavailable`                | decision, audit or lookup failure, inconsistent authorization data, unknown `COMMIT` outcome, request or decision capacity reached (with `Retry-After: 1`); certificates not configured (request with `publicKey`), signing or certificate persistence failure |

Every `503` logs a sanitized `ACCESS UNAVAILABLE` alert (error class and code only); a capacity refusal logs the fixed warning `ACCESS OVERLOADED` instead. In production, `SafeConsoleLogger` withholds error-level text, as for authentication, except the allowlisted `ACCESS DECISION OUTCOME UNKNOWN` event.

**Stored row** (`access_requests`): server-generated `id`, `requested_at` and `decided_at` (both the transaction start, which is the decision's time cutoff), authenticated `user_id`, trusted `server_id`, validated `source_ip`, `decision`, `decision_method = RBAC`, server-generated `decision_reason`, `decided_by = NULL` (automated), `max_session_minutes` only when approved, `risk_score` and `factor_scores` SQL `NULL`. No `PENDING` rows, manual approvals or sessions are created. The public key is not stored on this row; the certificate row stores its fingerprint.

**Audit event** `access.request.decided`: actor = the user, target `access_request:<id>`, details `{requestId, serverId, hostname, decision, decisionMethod, decisionReason, maxSessionMinutes, source}`.

**Limits.** Requests are not rate-limited per user yet (an authenticated user can create many recorded requests). Unknown-target probes are not audited (only `404`). No schema, migration or grant change was needed: the runtime role already has `SELECT, INSERT` on `access_requests` and `INSERT` on `audit_log`.

## SSH certificates and revocation

The API issues short-lived OpenSSH **user** certificates for the **client → Gateway** hop. The Gateway `sshd` trusts the CA and forces the gateway shell (`ForceCommand /opt/gw/bin/gw-shell`, reference section 11.1). The Gateway → target hop is separate: in the reference, `gw-shell` uses its own temporary key and certificate (`source-address=10.10.10.20`), which is a later feature. The existing Ansible maintenance principal `sna12-test` on the targets is not used by application certificates.

**CA custody (approved design).** The SSH user CA private key stays **passphrase protected** and is never read by the API. On the Gateway, an operator starts a dedicated `ssh-agent` whose socket only the API service user can open, and unlocks the CA into it once with `ssh-add`. The API signs with `ssh-keygen -s <CA public key> -U` through that socket (`SSH_CA_AGENT_SOCKET`). KRLs need only the CA public key. Restarting the agent (or a reboot) means an operator must unlock the CA again; until then, issuance fails closed (`503`). Anyone who can open the agent socket can sign certificates, so the socket's directory and file must belong to the API service user (mode `0700`/`0600`). **Not deployed:** applying this to the live CA on the Gateway is a separate, approved operation. All tests use temporary test CAs only.

**Issuance flow** (`POST /api/v1/access/requests` with `publicKey`):

1. The body is validated, including the key (`400` for any bad key, nothing recorded). If certificates are not configured, `503` before anything is recorded.
2. The RBAC decision is recorded exactly as before (its own transaction, unchanged). `DENIED` → `201` with `certificate: null`.
3. `APPROVED` → a **second transaction** in the same HTTP call (`READ COMMITTED`, `lock_timeout` 3 s, never retried):
   1. the request row is locked (`FOR NO KEY UPDATE`), owner-only;
   2. one facts statement (one snapshot, time = transaction start): account `ACTIVE` + MFA + not temporarily locked, the username and whether it is unique, the target and the **current** SSH grants, and how many certificates the request already has;
   3. refused (`403 Certificate not issued`) if: not `APPROVED`; decided more than **60 s** ago; a certificate already exists (**single use**); the RBAC policy no longer approves (role or grant removed, target disabled); the principal is not allowed; no validity time is left. An account that is no longer usable is `401`;
   4. the certificate row is inserted (a serial collision fails here, before signing), the key is signed through the agent, the result is decoded and checked completely (below), and the `certificate.issued` audit event is appended **last**;
   5. `COMMIT`. Only after `COMMIT` is acknowledged is the certificate returned. A signing, database or audit failure rolls everything back: `503`, no certificate row, no audit event, and the signed certificate never leaves the process. An unknown `COMMIT` outcome is never retried: `503`, the certificate is withheld, and the allowlisted event `CERTIFICATE ISSUANCE OUTCOME UNKNOWN` is logged with the request and user ids. If such a row did commit, an operator can revoke it.

   If issuance is refused or fails, the request stays recorded as approved without a certificate, and it can never get one later. The client makes a new request.

**Certificate profile** (all chosen by the server; the client chooses nothing):

| Field     | Value                                                                                                                                                                                                |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Type      | user certificate, Ed25519 CA, Ed25519 subject key (exactly the submitted key)                                                                                                                        |
| Key ID    | the access request UUID (reference: `-I <request-id>`); `gw-shell` will look up the grant with it                                                                                                    |
| Principal | the account's username: lowercase POSIX login name (`^[a-z_][a-z0-9_.-]{0,31}$`), unique among accounts, never `root` or `sna12-test`                                                                |
| Serial    | random 63-bit, never 0 (fits PostgreSQL `BIGINT`); unique per CA (database constraint)                                                                                                               |
| Options   | `-O clear` (no port, agent or X11 forwarding, no user `rc`), then only `permit-pty`; critical option `force-command=/opt/gw/bin/gw-shell`                                                            |
| Validity  | starts 30 s in the past (clock skew); the **whole window is at most 15 minutes** and never passes the current session limit or the approved request's own limit (`decided_at + max_session_minutes`) |

**Verification of every issued certificate.** `ssh-keygen` output is not trusted. The certificate is decoded field by field (type, subject key, serial, user type, key ID, principals, validity, critical options, extensions, reserved field, signing CA), every value must equal what was requested, and the CA's Ed25519 signature is verified with Node.js `crypto`. Any difference → `503`, rolled back.

**Subprocess rules.** `spawn()` with an argument array, no shell, an absolute executable path, stdin closed, a 5-second timeout (`SIGKILL`), output capped at 64 KiB. Every argument is a fixed flag or a server-generated, pattern-checked value. The client key reaches `ssh-keygen` only as a file holding the canonical validated key line. The child gets a minimal environment (`SSH_AUTH_SOCK`, `LC_ALL=C`, `TZ=UTC`, a fixed `PATH`), never the API's own secrets. Inputs and outputs use a private `mkdtemp` directory (`0700`, files `0600`, created exclusively), removed on every path. The CA public key given to `ssh-keygen` is written from the validated configuration. `ssh-keygen` messages are never logged or returned.

**Response** (`certificate` field of the `201` body):

```json
{
  "id": "4b1d…",
  "serial": "5106791163370052357",
  "keyId": "9a0e…",
  "principals": ["alice"],
  "caFingerprint": "SHA256:…",
  "publicKeyFingerprint": "SHA256:…",
  "validFrom": "2026-12-06T11:59:30.000Z",
  "validUntil": "2026-12-06T12:14:30.000Z",
  "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA…"
}
```

`serial` is a string (no JSON number precision loss). The client saves `certificate` as `<key>-cert.pub` next to its private key.

**Stored row** (`certificates`, existing table, no migration): `request_id`, `ca_fingerprint`, `serial`, `key_id`, `public_key_fingerprint`, `principals`, `valid_from`, `valid_until`, `revoked = false`. The certificate text is not stored. **Audit event** `certificate.issued`: actor = the user, target `certificate:<id>`, details `{certificateId, requestId, serverId, caFingerprint, serial, keyId, publicKeyFingerprint, principals, validFrom, validUntil}`.

**Revocation** — **`POST /api/v1/certificates/:id/revoke`** with exactly `{"reason": "user_request" | "key_compromise" | "access_withdrawn"}` → `200`:

```json
{
  "certificateId": "4b1d…",
  "serial": "5106791163370052357",
  "caFingerprint": "SHA256:…",
  "revoked": true,
  "revokedAt": "2026-12-06T12:03:10.512Z",
  "revocationReason": "key_compromise"
}
```

Allowed for the certificate's **owner** or a **current holder of the `senior` role** (the reference gives session termination with certificate revocation to `senior`; the same role issues MFA activations). Both are checked again in the revocation transaction on current data; the guard's role list is not used. Anyone else gets the same `404` as for a missing certificate. The route uses the same request admission as `POST /access/requests` (one shared set of permits, see **Request admission**).

**Commit first, then publish (never retried automatically).** The committed row (`revoked = true`) together with its `certificate.revoked` audit event is the **durable revocation intent**. The KRL is derived from it: it must list every revoked serial of the CA, and publication only ever **adds** entries, so an effective revocation is never undone.

1. One transaction (`READ COMMITTED`, database work only): the certificate row is locked; one facts statement reads the actor's eligibility and role, the owner, CA, serial and state; `401` (actor no longer usable) or `404`; then `revoked = true`, `revoked_at` = transaction time, `revocation_reason` = the code; all revoked serials of this CA are read; the `certificate.revoked` audit event is appended last (details `{certificateId, requestId, ownerId, caFingerprint, serial, reason, revokedAt, byRevokerRole}`); `COMMIT`. If any statement fails, the audit included, everything rolls back **before the KRL is touched**: nothing is revoked anywhere and the answer is `503`.
2. After `COMMIT`: the KRL is published with **all** revoked serials of this CA (below) → `200`. If publication fails, the revocation **stays committed**, the allowlisted operator event `CERTIFICATE REVOCATION KRL NOT PUBLISHED` (certificate and actor ids, error class only) is logged, and the answer is `503`. Until the KRL is repaired, `sshd` may still accept the certificate until it expires (at most 15 minutes).
3. **Repeated revocation** of an already revoked certificate: no new row or audit event; the KRL is verified and **repaired** (every revoked serial of the CA is put back if missing), then `409 Certificate already revoked`, or `503` if the KRL cannot be verified or repaired. Repeating the request is the repair path after a failed publication, a stale (restored) KRL or an unknown `COMMIT`.
4. **Unknown `COMMIT`** (statements done, acknowledgement lost): the serials are still published (fail safe: adding to the KRL only refuses the certificate), then the allowlisted event `CERTIFICATE REVOCATION OUTCOME UNKNOWN` is logged with `krl=listed` or `krl=not_listed`, and the answer is `503`. The operator reconciles the row by certificate id and repeats the revocation. If the transaction did not commit, the KRL entry stays (it is never removed) and a retry records the revocation.

A certificate signed by a different CA cannot be revoked with this KRL: `503`.

**KRL publication** (OpenSSH Key Revocation List, `ssh-keygen -k`). A database flag alone does not stop SSH; the KRL does. The certificate is identified by its signing CA and serial (`serial:` lines under that CA key). Every step runs while the API holds the **Gateway-local KRL lock**: an exclusive kernel `flock(2)` on `<SSH_KRL_FILE>.lock`. The API opens that file itself and `/usr/bin/flock --exclusive --wait 5 3` takes the lock on the inherited descriptor, so the lock belongs to the API process (not to a database connection) until the API closes it after the directory `fsync`. If the process dies, the kernel releases it and the unfinished publication dies with the process. Two writers therefore never interleave, and each reads the KRL that the previous one published, so a slow writer cannot overwrite (undo) a newer revocation. Waiting longer than 5 seconds fails closed (`503`).

1. read the current KRL. It must exist and be a valid KRL: missing, unreadable or corrupt → fail closed. It is **never** replaced with a new or empty KRL;
2. copy it to a new temporary file in the same directory and list it (`ssh-keygen -Q -l`). If every serial is already listed under this CA, nothing is written (the KRL and its directory are still `fsync`ed);
3. otherwise `ssh-keygen -k -u -f <copy> -s <CA public key> <spec>` **merges** the missing serials into the copy, so every entry already in the KRL is kept, including entries added outside the API;
4. `ssh-keygen -Q -l -f <copy>` lists the copy again; every serial must be listed, or nothing is published;
5. `fsync`, atomic `rename` over the KRL, `fsync` of the directory. `sshd` sees either the old or the new file, never a partial one. A failed directory `fsync` is reported as a publication failure (not ignored); the repeated revocation verifies the KRL again.

**Consuming the KRL (deployment, not done in this gate).** On the Gateway (reference section 11.1):

```text
# Inside "Match Group gw-users" (../gw-shell/examples/sshd_config.d-gw.conf)
TrustedUserCAKeys /etc/gw/ca/user_ca.pub
RevokedKeys /etc/gw/krl/revoked_keys
```

`sshd` reads `RevokedKeys` at each authentication, so a published revocation applies to the **next** login without a reload. If the file is missing or unreadable, `sshd` refuses all public-key logins for the accounts that the directive applies to.

**Initialization (once, only on a system that never had a KRL).** The file is `/etc/gw/krl/revoked_keys`, in a directory the API service user (`gwapi`) can write. **On the existing Gateway it already exists: do not run this.** [`../gw-shell/tools/init-krl`](../gw-shell/tools/init-krl) runs entirely as `gwapi` (it refuses root and any other user before touching a file), prepares an empty KRL under a temporary name and publishes it with an atomic hard link, which never replaces a file: whatever is at the destination, even if it appeared during preparation, stays.

```sh
sudo -u gwapi /bin/sh /opt/gw/tools/init-krl /etc/gw/krl/revoked_keys /etc/gw/ca/user_ca.pub
```

If an existing KRL is lost, stale or damaged, do not initialize a new one: follow **KRL recovery** below.

The API service user must be able to replace that file (it writes a temporary file in the same directory and renames it) and to create and open the lock file `<SSH_KRL_FILE>.lock` (mode `0600`, never removed). Only the API writes the KRL; an operator who must change it by hand takes the same lock (`flock <SSH_KRL_FILE>.lock …`). `/usr/bin/flock` (util-linux) is required on the Gateway. Copying the KRL to the targets is needed only for certificates that targets accept, which belongs with the gateway-to-target hop.

**KRL recovery (manual procedure).** On the Gateway `<SSH_KRL_FILE>` below is `/etc/gw/krl/revoked_keys` (lock file `/etc/gw/krl/revoked_keys.lock`). A stale KRL (for example an older copy restored from a backup or a system snapshot) can be missing revocations that were already acknowledged with `200`. Use the operator command `npm run krl:recover -- …` (compiled `dist/certificates/krl-recovery-cli.js`; settings `SSH_*` as for the API and, for `reconcile`, `DB_*`, from the environment or `ZT_ENV_FILE`). Both steps take the same KRL `flock` as the API. **The order is mandatory:**

1. **Isolate user SSH access (required)**, before anything else, with a control that does **not** depend on the KRL. For example, a temporary rule that allows Gateway TCP/22 only from the maintenance source; the exact control is part of the approved operation and recovery plan. Keep maintenance access (the maintenance login or the VM console) available. This isolation stays in place **throughout** recovery, including when any step, `fsync` or put-back fails. It is lifted only in step 8.
2. **Stop the API service (required).** No certificate is issued or revoked during recovery.
3. **Disable user certificate authentication (required), BEFORE any stale KRL is restored:** `npm run krl:recover -- lockdown [--base <trusted-krl>]`. It installs the base (default: the current KRL) with the **user CA public key itself listed as revoked**, so OpenSSH refuses **every** certificate of this CA. Every serial of this CA that the current KRL still lists is kept. Check that `ssh-keygen -Q -f <SSH_KRL_FILE> <CA public key>` reports `REVOKED`. **Never copy an older KRL over `SSH_KRL_FILE`.** The stale content enters only through `--base`, and it is installed already locked down, in one atomic rename. Use `--base` here only if the current KRL is missing or corrupt: lockdown of a corrupt file fails and changes nothing, and `sshd` already refuses all public-key logins in that state. If a whole-system restore has already put an older KRL in place, apply step 1 first, then run this step from the VM console or the maintenance login.
4. **Maintenance access is preserved.** The lockdown entry names only the user CA key. Plain keys and other CAs are not affected:
   - the Gateway maintenance login (`mohamad@gateway` with its own key) keeps working;
   - the Ansible target hop keeps working, because its certificate is checked by the target `sshd`, which does not read this KRL.

   Never copy a locked-down KRL to the targets.

5. **Reconcile:** `npm run krl:recover -- reconcile --base <trusted-krl> [--include <krl>]… [--unknown-commit <certificate-id>]… [--unknown-commits-complete]`. It runs only while the lockdown is active. Under the lock it merges into a copy of the trusted base (which must not itself be locked down):
   - every serial of this CA in the current (locked-down) KRL and in each `--include` KRL;
   - every **committed** revocation in the database;
   - the certificates named by **`CERTIFICATE REVOCATION OUTCOME UNKNOWN`** events (`--unknown-commit`). After an unknown `COMMIT` the API publishes the serial even if the database rolled back, so that revocation may exist only in the lost KRL.

   It verifies that every serial is listed, then installs in two steps:

   1. The **complete KRL still locked down**: `fsync`, rename, directory `fsync`. If anything fails here, certificates stay refused.
   2. The **complete KRL without the lock**: `fsync`, rename, directory `fsync`. Certificates are accepted again only when this last directory `fsync` has succeeded. If it fails after the rename, the complete locked-down KRL is **put back at once** and reconcile reports the failure, so certificate authentication stays disabled.

   If even that put-back fails, the command says so: user SSH stays isolated (step 1); run lockdown, then reconcile again.

6. **Fail closed.** Without `--unknown-commits-complete` (the operator's statement that every unknown-`COMMIT` event since the base KRL was written is supplied), reconcile is **refused** while any certificate of this CA that is neither revoked nor listed is still valid. It names the time at which they have all expired (at most 15 minutes after issuance); run it again after that time. Any refusal or failure leaves the lockdown and the user SSH isolation in place (unreadable, corrupt or locked-down base; unknown certificate id; database or `ssh-keygen` error; lock timeout; `fsync` failure).
7. **Restore the manual revocations**, while user SSH is still isolated and the API still stopped. Reconcile rebuilds from the base, the `--include` KRLs and the database. A revocation made **outside** the API after the base was written (a key, a key ID or a serial added by hand) may be in none of them, and reconcile's message "certificate authentication is allowed again" does not account for it. Write all such entries into a [KRL specification](https://man.openbsd.org/ssh-keygen#KEY_REVOCATION_LISTS) file readable by `gwapi` (`serial:`, `id:`, `key:`, `sha256:` lines) and add them under the KRL lock:

   ```sh
   krl=/etc/gw/krl/revoked_keys
   ca=/etc/gw/ca/user_ca.pub
   spec=/etc/gw/manual-revocations.krlspec
   sudo -u gwapi flock --exclusive --wait 5 "$krl.lock" sh -ec '
     cp -p -- "$1" "$1.manual"
     ssh-keygen -k -u -f "$1.manual" -s "$2" "$3"
     sync -- "$1.manual"
     mv -- "$1.manual" "$1"
     sync -- "$(dirname -- "$1")"' sh "$krl" "$ca" "$spec"
   sudo -u gwapi ssh-keygen -Q -l -f "$krl"
   ```

   **Verify every entry**: it appears in the listing, and where the revoked key or certificate file is available, `ssh-keygen -Q -f <SSH_KRL_FILE> <file>` reports `REVOKED`. If there were no manual revocations, record that. If they cannot be established or one does not verify, **keep user SSH isolated**.

8. **Re-enable user SSH only after successful reconciliation and verification:**
   1. reconcile reported success;
   2. `ssh-keygen -Q -f <SSH_KRL_FILE> <CA public key>` reports `ok` (lockdown removed);
   3. revoked certificates report `REVOKED`, for example the serials named in the recovery;
   4. every manual revocation of step 7 is verified.

   Only then start the API again and lift the step 1 isolation.

Residual: between the last rename and its failed directory `fsync`, `sshd` can read the complete reconciled KRL for a moment before the locked-down one is put back. That KRL already lists every revocation. Because user SSH is isolated independently (step 1), users cannot connect during that moment. After a power loss during recovery, either complete file may be on disk: keep the isolation, run lockdown and reconcile again.

Verified on `zt_test` with the real command (`test/db/certificates/krl-recovery.db-spec.ts`): the stale KRL lacked two acknowledged revocations and one KRL-only revocation. During lockdown all four certificates were refused and a maintenance key was not; reconcile was refused without the unknown-`COMMIT` id and succeeded with it; afterwards the three revoked certificates are `REVOKED` and an unrelated certificate is `ok`. These are `ssh-keygen -Q` checks; **real `sshd` enforcement must be verified at Gate G integration** before normal Gateway SSH is enabled.

**What revocation does not do.** It does **not** end an SSH session that is already open: `sshd` checks certificates only when a connection authenticates. Ending live sessions is the later session-termination feature (`POST /sessions/:id/terminate`, which kills the `gw-shell` process and revokes the certificate). An unrevoked certificate also simply expires after at most 15 minutes.

**Integration contracts for the next features.**

- **CLI (`gw connect`):** create a new Ed25519 key pair per request, send the public key line as `publicKey`, save `certificate` as `<key>-cert.pub`, connect with `ssh -i <key> -o CertificateFile=<key>-cert.pub -t <username>@<gateway> <target>`. Exit codes per the reference.
- **Gateway `sshd` and `gw-shell`:** trust only this CA, read the KRL above, map the login account to the principal (username), and run `gw-shell` (the certificate's `force-command` enforces the same command). `gw-shell` reads the key ID (= access request id) from the authenticated certificate (for example with `ExposeAuthInfo`) and asks the API whether the grant is still valid (`/internal/grants/check`, later feature) before opening the target connection.
- **Sessions:** a later session row links `request_id` and `certificate_id` (existing composite foreign key).

**Database rights.** No migration, grant or dependency was added: the runtime role already has `SELECT, INSERT, UPDATE` on `certificates` and `access_requests` (the row locks need `UPDATE`) and `INSERT` on `audit_log`. Advisory lock functions are available to every role.

## Gateway shell and sessions

The forced command `gw-shell` (code in `src/gw-shell/`, launchers and examples in [`../gw-shell/`](../gw-shell/README.md)) gives an authenticated user an interactive session on one approved target through a **second SSH connection**. The API decides; the shell relays.

**Flow.** `sshd` verifies the certificate and starts `gw-shell` (front stage, the user's account). The front stage accepts exactly one server name, reads the certificate `sshd` authenticated (`SSH_USER_AUTH`) and starts the session stage as the service account through `sudo`. Because the user can call that `sudo` rule directly, the session stage first requires the certificate to equal the one in the root-owned record that a PAM session hook of `sshd` wrote for its own kernel audit session ([authentication provenance](../gw-shell/README.md#authentication-provenance)). Then it makes a throw-away Ed25519 key and calls `POST /internal/grants/check` on loopback. The API verifies the certificate's CA signature, then in one transaction (certificate row locked) checks the serial, request binding, owner, validity, revocation, account status, MFA, current RBAC grant and target, inserts the `LIVE` session and appends `session.started`. It signs a distinct second-hop certificate (`hop2:<username>`, key ID = session UUID, `source-address` = Gateway address, `permit-pty`, at most 120 s) for the throw-away key and returns the target address from the trusted inventory. The shell runs `ssh -tt` with strict host-key checking and relays until the target exits, the user disconnects, a signal arrives or the deadline passes, then calls `POST /internal/sessions/:id/end` and removes the key.

**Endpoints** (loopback peer and `Authorization: Bearer <token>` only; JSON bodies with exactly the listed keys; `Cache-Control: no-store`):

- `POST /internal/grants/check` with `certificate`, `username`, `target`, `publicKey`. `200 {"allowed":false,"reason":<code>}` for a denial (`invalid_certificate`, `unknown_certificate`, `certificate_mismatch`, `revoked`, `not_yet_valid`, `expired`, `wrong_user`, `account_ineligible`, `not_approved`, `wrong_target`, `no_longer_authorized`, `principal_not_allowed`, `already_claimed`; each is audited as `session.denied`), or `200 {"allowed":true,"sessionId",...,"certificate"}` for a claim. `400` invalid body, `401` wrong peer or token, `503` not configured or the outcome is unknown.
- `POST /internal/sessions/:id/end` with `reason` (`target_exit`, `client_disconnect`, `deadline`, `terminated`, `target_connect_failed`, `internal_error`), `bytesIn`, `bytesOut`. Moves a `LIVE` session to `ENDED` (`KILLED` for `terminated`) and appends `session.ended`.

**Security properties.** The OS identity comes from sudo (`SUDO_USER`), never from the client. A copied certificate cannot be claimed from another login session; the binding is to the login session, not to a single process. The API stores only a digest of the service token and compares in constant time. A certificate opens at most one session (claim under a row lock; concurrent checks give exactly one). The target is the inventory row, not user text; reserved names (`internal-sftp`, `scp`, ...) are refused. The second-hop profile and principal cannot be signed as a first-hop certificate and the other way round; the CA stays in the agent and the Ansible principal is not used. No `ProxyJump`, no agent or key forwarding, host keys verified from `/etc/gw/known_hosts`.

**Limitations.** The shell has not run against a real `sshd`; only the PAM and audit-session behaviour was checked on the Gateway. SSH login, the sudo environment, the provenance refusals, host-key mismatch and `source-address` enforcement are Gate G checks. Revoking a certificate does not end an open session. A `SIGKILL` of the session stage leaves a `LIVE` row and a key on disk (the target certificate expires within two minutes); there is no reaper. The open ssh connection is ended at the deadline plus 5 s by `timeout`, which wraps ssh and outlives the session stage (compiled-code test: `npm run test:e2e`, `test/gw-shell-orphan.e2e-spec.ts`). A certificate opens one session. No terminal resize on the second hop. Phase 3 adds recording, termination and reconciliation.

## Session recording and termination (Phase 3)

Design and trade-offs: ADR-020. All routes are under `/api/v1`, answer `Cache-Control: no-store`, and need an access token; the role is re-read from the database on every request. `403 {"statusCode":403,"message":"Forbidden"}` for any other role. Unknown query parameters, malformed ids or bodies: `400 Invalid request` (never echoed).

| Method and path                                                 | Roles           | Answer                                                                                                                                                                                                                                                                                                                                                |
| --------------------------------------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /sessions?status=live\|ended\|killed&limit=1..100&cursor=` | senior, auditor | `{ sessions: SessionView[], nextCursor }`, newest first                                                                                                                                                                                                                                                                                               |
| `GET /sessions/:id`                                             | senior, auditor | `SessionView`, `404` unknown                                                                                                                                                                                                                                                                                                                          |
| `GET /sessions/:id/commands?limit=1..200&cursor=`               | senior, auditor | `{ sessionId, evidence: "unavailable", commands: [], commandsDropped: 0, nextCursor: null }`                                                                                                                                                                                                                                                          |
| `GET /sessions/:id/recording`                                   | senior, auditor | `{ sessionId, format: "asciicast-v2-output", integrity: "verified", sha256, width, height, durationMs, frames: [{ t, data }], truncatedForPlayback, truncatedAtSource }`; at most 10 000 frames and about 2 MiB of text; `409 Recording not available` or `409 Recording integrity check failed`. Every view is audited (`session.recording_viewed`). |
| `POST /sessions/:id/terminate` `{ "reason": "1..200 chars" }`   | senior          | `200` receipt `{ sessionId, status: "KILLED", requestedAt, requestedBy, reason, endedAt, endReason, certificateRevoked: true, confirmation }`; `409 Session already ended`; `503 Termination not confirmed yet` (safe to repeat)                                                                                                                      |
| `GET /audit/logs?limit=1..100&cursor=`                          | senior, auditor | `{ events: [{ id, timestamp, actor: { id, username } \| null, action, target, sessionId }], nextCursor }`, newest first, fixed fields only (no `details`)                                                                                                                                                                                             |
| `GET /audit/log/verify`                                         | senior, auditor | `{ valid, checkedEntries, firstInvalidId }`                                                                                                                                                                                                                                                                                                           |

`SessionView`: `id, status, user { id, username }, server { id, hostname }, startedAt, expiresAt, endedAt, endReason, lastHeartbeatAt, heartbeatStale, terminateRequested, recording { available, sha256, bytes, truncated }, commandAuditing, commandCount, commandsDropped, bytesIn, bytesOut, canTerminate`. `canTerminate` is a display hint; the server decides. Cursors are opaque strings.

Recording `data` is raw terminal output (escape sequences included): render it in a terminal emulator as text, never as HTML.

The session shell confirms termination only after SSH closes and reports end reason `termination_acknowledged`. Deadline reconciliation records `ENDED` and returns `409` to a pending termination caller. A legacy recording without a verified size stays unavailable for playback.

**Internal routes use the loopback service guard.** `POST /internal/sessions/:id/heartbeat` accepts `{}` and returns `{ terminate }` for a live session. `POST /internal/sessions/:id/commands` returns `503`. `/end` accepts optional `recording { sha256, bytes, events, truncated }` and accepts the existing three-key Phase 2 body.

**Settings:** `GW_RECORDING_DIR` (API, default `/var/lib/gw/recordings`) must equal `recordingDir` in `/etc/gw/gw-shell.json`. Directory `2750 gwshell:gwapi` (see `gw-shell/examples/tmpfiles-gw-shell.conf`).

**Limitations.** Command auditing is unavailable until a trusted source exists. Playback can contain secrets displayed by the target itself. The dashboard has no live streaming or terminal resize. Early termination requires a responsive shell. Real SSH and target verification is pending.

The guarded `npm run test:db:sessions` suite passed 51 tests across three suites on PostgreSQL 16.16. It exercised a populated Phase 2 upgrade, the real API and database, and the gateway relay with fake SSH.

### Dashboard integration requirements

1. Use same-origin `/api/v1` requests with `Authorization: Bearer <access token>`. The API disables CORS. Allow senior and auditor roles to see sessions, playback and audit views. Use `canTerminate` to enable the terminate action. The API checks the current role again on each request. Handle `401` by returning to sign-in and `403` by removing access to the view or action. Keep response bodies out of persistent browser caches.
2. Fetch the session list with optional `status` and `limit` from 1 to 100. When filtering, send one of `live`, `ended` or `killed`. Pass the opaque `nextCursor` unchanged and stop at `null`. Restart pagination when the filter changes. Display session detail using `GET /sessions/:id`. Show `heartbeatStale` as stale telemetry and `terminateRequested` as a pending request when the session is still live. Use the reported `status` and `endReason` to display the outcome.
3. Submit a JSON body with a trimmed `reason` of 1 to 200 characters to `POST /sessions/:id/terminate`. Use the `200` receipt with `status: "KILLED"`, `certificateRevoked: true` and `confirmation: "gateway_shell_reported_end"` as confirmation. A `409` means the session ended without a receipt for this request. Refresh the session detail. A `503` or client timeout leaves the outcome unconfirmed. Refresh the detail and offer a retry against the same ID. Preserve the original reason and display the reason returned by the API. Allow for up to 15 seconds of confirmation polling after certificate revocation, plus revocation and transport time.
4. Fetch `GET /sessions/:id/recording` when the operator opens playback and `recording.available` is true. Schedule `frames[].data` using millisecond offsets `frames[].t` and render it through a terminal text API. Treat terminal output as untrusted, including escape sequences. Keep clipboard and automatic navigation actions disabled. Show `truncatedAtSource` and `truncatedForPlayback` separately. Handle `409` with the API's unavailable or integrity-failure message and clear the player. Each successful playback request creates an audit entry.
5. Show command auditing as unavailable when `commandAuditing` or `evidence` equals `unavailable`. The commands endpoint returns an empty array and a null cursor in this release. Show the availability state instead of reporting that the session ran zero commands.
6. Fetch `GET /audit/logs` newest first with an optional `limit` from 1 to 100 and its own opaque cursor. Treat event IDs as strings and support null actor, target and session ID. Trigger `GET /audit/log/verify` on demand and display `valid`, `checkedEntries` and the nullable string `firstInvalidId`. The session and audit views use HTTP requests and do not require WebSockets.

## Security controls

- **Loopback-only binding** (`127.0.0.1`), enforced by configuration validation.
- **Strict `PORT` validation.** Invalid configuration stops startup with exit code 1.
- **No `X-Powered-By` header.**
- **No CORS headers.** Cross-origin browser access is not enabled.
- **Generic request-body errors.** Invalid request bodies get a fixed message with the correct status, and the parser's own message and the submitted content are never returned:

  | Problem                                  | Status |
  | ---------------------------------------- | ------ |
  | Malformed JSON or form data              | 400    |
  | Body larger than the 100 kB parser limit | 413    |
  | Too many form parameters                 | 413    |
  | Unsupported charset or encoding          | 415    |

  Example: `{"statusCode":400,"message":"Request body could not be parsed","error":"Bad Request"}`.

- **Other error responses** use the NestJS defaults: no stack traces, file paths or versions. Unexpected errors return a generic 500.
- **Sanitised logging.** Every log call, including NestJS's own startup and request error logging, goes through `SafeConsoleLogger`:
  - Error and fatal entries print a fixed "Internal error (details withheld)" text with the logger context only.
  - Error messages, error objects and stack traces are dropped.
  - One narrow exception: an error-level message that **exactly** matches an event in `src/common/safe-log-events.ts` is printed as given, but only when the call carries nothing else except a valid context name (no error object, no stack). Today the allowlist has three events: `ACCESS DECISION OUTCOME UNKNOWN`, `CERTIFICATE ISSUANCE OUTCOME UNKNOWN` and `CERTIFICATE REVOCATION OUTCOME UNKNOWN` (each: fixed text, two UUIDs, an error class name, an optional code of at most 16 characters; at most 400 characters). Anything that differs, even by one character, is withheld. Fatal entries are always withheld. Existing authentication error logs (for example `FAILURE OUTCOME UNKNOWN`) are not on the list and remain withheld, unchanged.
  - Startup failures are reported by `describeStartupError()`. It prints only fixed text: an allowlisted configuration message, an allowlisted system error (`EADDRINUSE`, `EACCES`, `EADDRNOTAVAIL`), or a generic fallback.
- **Graceful shutdown** on SIGTERM/SIGINT (`enableShutdownHooks`).
- **No credentials in the code.** Authentication secrets come only from the environment and are never logged.
- **Dependency hygiene.** Dependencies are pinned to exact versions, and install scripts are disabled.

## Tests

- **Unit** (`npm test`):
  - `HealthService` and `HealthController` (with an injected mock);
  - configuration validation;
  - startup error allowlisting, including hostile error objects;
  - the sanitising logger, including NestJS's own initialisation failure logging, the exact-match event allowlist (near misses, extra parameters, stacks and fatal level withheld; existing authentication error logs still withheld);
  - the request-body error handler.
- **E2E** (`npm run test:e2e`):
  - `test/app.e2e-spec.ts` builds the app with the shared `createApp()` and listens on `127.0.0.1` with a random port. It checks routes, 404s, headers, CORS and generic request-body errors, using synthetic sentinel values.
  - `test/startup.e2e-spec.ts` runs the real compiled `dist/main.js` as a child process. It checks:
    - real HTTP;
    - the kernel listen address (`/proc/net/tcp`);
    - refusal on a non-loopback address;
    - SIGTERM/SIGINT shutdown;
    - exit code 1 for invalid configuration and a busy port, with sanitised logs;
    - absence of submitted values from the server log;
    - the `npm start` command with a temporary `.env` file in a temporary working directory. Any existing local `.env` file is never read or changed.
  - `test/trusted-proxy.e2e-spec.ts`: the trusted reverse proxy boundary over real HTTP: independent throttle buckets per real client behind one loopback peer, spoofed forwarding headers and forged `X-GW-Client-IP` from a direct caller having no effect, wrong, duplicated and malformed proxy headers refused with generic bodies, the internal route refusing proxied requests, the direct caller with the service token still accepted, no proxy credential or client address in the logs, and every header ignored without `GW_PROXY_TOKEN_SHA256`. `test/startup.e2e-spec.ts` adds startup refusal of a malformed digest and the compiled `main.js` applying a valid one.
  - `test/auth.e2e-spec.ts`: authentication routes without a database or directory: strict body validation, generic errors, `503` when LDAP or PostgreSQL is unreachable, token rejection (missing, malformed, tampered, wrong algorithm, issuer, audience, purpose, expired), the source throttle ignoring `X-Forwarded-For`, no secrets in logs, and startup refusal of `ldap://`, missing or weak keys.
  - `test/ldaps-tls.e2e-spec.ts`: the **real** `ldapts` client against local TLS listeners with a throwaway CA: a trusted certificate completes the handshake; an untrusted issuer, a wrong host name, a plain-TCP server, a silent server and a closed port all fail closed, and no LDAP data or password is sent to them. This is a transport test, not a FreeIPA test.
  - `test/access-admission.e2e-spec.ts`: write-route admission without a database (`POST /access/requests` and, mixed with it, `POST /certificates/:id/revoke`: one shared set of permits, excess requests on either route refused before any account lookup, revoke permits released on every outcome). The real application runs; only the guard's account lookup and the Prisma client are in-memory fakes that the test can hold open (test-only coordination, no production hook). Over the limit, valid requests get `503` with `Retry-After: 1` and never reach the account lookup; invalid or missing tokens stay `401`; `GET /servers` and `GET /me` still answer; permits are held through the decision transaction; every outcome (`201`, `400`, `401`, `404`, lookup failure `503`, rollback, unknown `COMMIT`) releases the permit; a client that disconnects during the account lookup or the decision transaction does not release the permit until that work has settled.
  - `test/access.e2e-spec.ts`: RBAC and access-request routes without a database: every route refuses missing, malformed, expired, wrong-audience, tampered and enrollment tokens (`401`) and fails closed with a valid token while the database is down (`503`); with the account and access repositories replaced by in-memory fakes, strict body validation (including client-supplied user, roles, decision, duration, source address and risk fields), JSON-only bodies, `201` for both `APPROVED` and `DENIED`, forwarding headers ignored for the source address, `401`/`404`/`503` bodies, no-store headers, owner-scoped lookups, and no reason or token in the logs. These fakes do not test the SQL policy. A third part keeps the **real** `AccessRepository` and the production `SafeConsoleLogger` and replaces only the Prisma client: an unknown `COMMIT` gives the generic `503` after exactly one transaction attempt, and the emitted log (after filtering) contains the exact event with the server-generated request id and no reason, token or database text; with a write limit of 1 and one decision held open, a second decision gets `503` with `Retry-After: 1` without opening a transaction, `GET /servers` still answers `200`, and capacity returns after release.
  - E2E tests that start the application get synthetic settings (random keys, a throwaway CA, an unresolvable `.invalid` LDAP host, a closed database port) from `test/support/auth-test-env.ts`.
- **Unit tests for authentication** (`src/auth/**/*.spec.ts`): configuration validation, the MFA envelope (round trip, tampering of each part, wrong key, wrong key id, wrong user), TOTP (RFC 6238 vectors, step boundaries, malformed codes), tokens, request parsing (including LDAP filter and DN characters), the LDAP session with a fake client (empty password, ambiguity, identity checks, unbind on every path), the throttle, the error filter and the login service decisions.
- **Directory search transport tests** (`test/ldap-search.e2e-spec.ts`): the **real** `ldapts` client over TLS against a scripted local LDAP server (`test/support/fake-ldap-server.ts`). They show the `sizeLimit` truncation behaviour of the pinned client, and that a truncated result, a search reference, a non-success status or a result that needs a second page is refused. They count the search requests on the wire (one for a complete result; never more than two, even against a server that keeps sending cookies), show that the pinned client sends the paging control as non-critical, and that refused identities cause no user bind on the wire. This is not a FreeIPA test.
- **Real-database authentication tests** (`npm run test:db:auth`, `test/db/auth/`): the full HTTP application against `zt_test`, with a **fake** directory in place of FreeIPA. They cover login, lockout across the window and a restart, concurrent logins with one code (exactly one token), 20 concurrent wrong passwords (one check at a time; counter and audit match the checks actually made), a success racing a newer lockout, activation issuance rules, the full enroll/verify/login flow, code reuse and expiry, 8 concurrent enrollments with one code (exactly one succeeds), the owner-only bootstrap, `GET /me` re-checks after role, status and MFA changes, and audit chain validity. They also cover, with two independent application instances on one database (`admission.db-spec.ts`): waves of 20 concurrent wrong passwords run one check at a time and exactly 5 in total; the same for wrong TOTP codes, enrollment passwords and MFA confirmation; one confirmed failure while four more attempts arrive starts no lockout; four confirmed failures and a pending valid login: no premature lockout, the login succeeds; the 5th confirmed failure (passwords and codes mixed) starts exactly one lockout; a failure confirmed after its window expired starts a new window; a delayed success cannot clear a lockout, an administrative lock or a newer failure; a duplicate or stale result cannot change newer counters; a lock held by another OS process refuses attempts until that process is killed; audit failure at the threshold (`503`, no token, lockout still recorded). Lock ownership loss (`lock-ownership.db-spec.ts`): the original attempt's lock session is ended while it is in progress, a replacement is admitted on the other instance before the original finishes, then the original continues; it cannot count a failure, issue a token, start or confirm enrollment, or reset the newer lockout. Each fence case runs twice: with normal loss detection, and with the in-memory ownership flag forced to "held", so only the database fence stops it. Also: a bind in flight is cancelled on socket loss at the 5-failure threshold (exactly one lockout); the hold limit aborts an attempt during a slow bind. Mutation checks: running the result writes on an ordinary pool connection instead of the lock session makes these tests fail. Audit outbox (`audit-outbox.db-spec.ts`):
  - the 5th failure commits one increment, one lockout and one outbox event, and every event is delivered exactly once with its id and time;
  - an outbox `INSERT` failure, or a duplicate event id, rolls back the increment and the lockout;
  - audit-chain contention leaves a durable pending event and returns `503`, and the pending count is exact before and after recovery;
  - recovery appends exactly one chained entry, and repeating it changes nothing;
  - a rolled-back delivery keeps the event pending;
  - a lost delivery acknowledgement causes no duplicate;
  - concurrent recovery workers and runtime deliveries cause no duplicate, including a deterministic overlap that waits on the row lock;
  - `COMMIT` acknowledgements lost before the real commit (`08007`, `40003`) and after it (`40003`) are classified unknown, sent once, and reconciled correctly from committed evidence;
  - success entries carry the `attemptId`;
  - the runtime cannot read, change or delete outbox rows or run recovery, and function ownership, `PUBLIC` and `search_path` are checked;
  - a hostile caller `search_path` cannot redirect the delivery (with a control showing that the hostile objects would otherwise be used);
  - the row guards and checks hold even for the owner;
  - a complete database outage fails closed with sanitized alerts.

  Mutation checks on the delivery function (without the row lock, or without the "already delivered" check) make these tests fail. The attempt lock itself (`attempt-lock.db-spec.ts`) is tested with independent pools, a killed process, a terminated session, the hold limit, the server idle timeout and pool exhaustion. With real row locks held by a separate transaction: issuer role removal, issuer `LOCKED` and issuer lockout during issuance and consumption; an activation code that expires while its request waits for a lock; concurrent cross-account operations without deadlock. Audit-append failures are real: a separate transaction holds the audit-chain lock, so the application's append times out and PostgreSQL rolls the transaction back (no token, code or secret is returned; nothing is weakened). A log-hygiene test captures all application output. They use the same guarded `zt_test` reset as `test:db`, in a separate Jest configuration because they add users to the shared fixture.

- **Real-database RBAC and access-request tests** (`npm run test:db:access`, `test/db/access/`): the full HTTP application against `zt_test` (same guarded reset, separate Jest configuration). They cover every seed role on every target (`POST` and `GET /servers`), no roles, multiple roles with the minimum granting duration, a `can_ssh = false` row that neither denies nor shortens, disabled targets (including `senior`, and enable/disable toggling), grant revocation, deletion and duration changes, role removal after token issuance, a role removed and an account locked/MFA-disabled/temporarily locked **between the guard and the decision** (the stale guard role list is not trusted; an ineligible account gets `401` and nothing is recorded), locked/MFA-off accounts on every route, missing/tampered/expired/enrollment/unknown-user tokens, 30 decisions plus 10 listings (10 concurrent waves of 3 + 1, below the write limit) while the user's two granting roles are swapped atomically (every answer and row matches exactly one committed state), malformed and client-supplied fields (nothing recorded), forwarding-header spoofing (`source_ip` stays the peer), unknown targets (`404`, no row, no audit), stored row fields (SQL `NULL` risk data, `decided_by` `NULL`, `decided_at >= requested_at`, trimmed reason), exact audit events and chain validity, audit-chain contention rolling the decision back (`503`, no row, no audit, sanitized logs), **write admission under audit-lock contention** (the audit-chain lock is held; 12 concurrent decisions: 4 admitted and waiting, 8 refused at once with `503` and `Retry-After: 1`; meanwhile `GET /servers`, `GET /me` and a lookup answer in under 1.5 s; after release 4 rows, 4 audit events, valid chain), **account-lookup-stage pressure** (the audit-chain lock is held, two POSTs wait in their decision transactions and two are held in the account lookup by a test-only spy on `findCurrentUser`; 20 more valid POSTs are refused at once with `503` and `Retry-After: 1` and none reaches the account lookup; an invalid token is still `401`; `GET /servers`, `GET /me` and a lookup answer meanwhile; after release 4 rows, 4 audit events, valid chain, all permits free), a **deterministic lockout boundary** (the decision transaction is paused by the test after its first statement, a lockout ending 1 ms after the transaction start is committed and allowed to expire by the database clock before the facts snapshot: still `401`, nothing recorded; a lockout ending 1 ms before the start is approved), owner-only lookups (another user and `senior` get the same `404` as a random id), and no certificate or session rows. Mutation checks: ignoring `can_ssh` in the policy SQL, dropping the owner condition from the lookup, using `statement_timestamp()` or `clock_timestamp()` as the cutoff, removing the write admission limit (protected reads then took about 2.7 s, waiting for pooled connections, instead of a few milliseconds), or removing the POST request admission limit (extra POSTs then reach the account lookup) makes these tests fail. The lockout boundary for `GET /servers` cannot be paused the same way (its single statement runs in an implicit transaction with no step to intercept without a production test hook); it uses the same `transaction_timestamp()` cutoff, which the unit SQL test checks.

- **Certificate unit tests** (`src/certificates/**/*.spec.ts`, part of `npm test`): strict Ed25519 key parsing (other key types, certificates, private keys, line injection, unsafe comments, oversized input, malformed blobs); the certificate verifier against certificates built and signed in process (each wrong field, extra principal, forwarding extensions, missing `force-command`, another CA, a bad signature, trailing bytes); the profile (principal rules, serial range, validity caps); configuration (all-or-none, paths, non-Ed25519 CA file, values never echoed); the repository with a fake Prisma and CA (statement order, every refusal, signing/audit failure, unknown `COMMIT` withholds the certificate and logs the allowlisted event; revocation commits before the KRL is published, an audit failure rolls back before the KRL is touched, a KRL failure after `COMMIT` keeps the revocation and logs `KRL NOT PUBLISHED`, a repeated revocation republishes all revoked serials, an unknown `COMMIT` still publishes and logs `krl=listed`/`krl=not_listed`); the service's HTTP mapping. `src/certificates/ssh-keygen.spec.ts` uses the **real** `ssh-keygen` and a **real** `ssh-agent` with a temporary passphrase-protected CA (`test/support/ssh-test-ca.ts`): `ssh-keygen -L` shows exactly the server profile and the submitted key's fingerprint; unsafe arguments are refused before running; an agent without the CA key, or no agent, fails; KRL queries (`ssh-keygen -Q`) report revoked serials and keep earlier ones; a missing, corrupt or empty KRL fails and is never replaced; a KRL that already lists every serial is not rewritten (same inode); a stale (restored) KRL is repaired; **two concurrent writers** wait while another process holds the KRL lock, change nothing meanwhile, and afterwards keep an entry that the lock holder added (no lost update); a writer that cannot get the lock in time fails closed; a failed directory `fsync` is reported (`ssh-keygen.fsync.spec.ts`); the child does not receive the API's environment; a hung process is killed at the timeout; output is capped; no temporary files remain. `src/certificates/krl-recovery.spec.ts`: the reconcile rules (committed and unknown-`COMMIT` serials, refusal while an unrevoked unlisted certificate is still valid, bad certificate ids) and, with real `ssh-keygen`, lockdown from a stale base keeping current serials, API publication during lockdown, reconcile refused unless locked down, failures leaving the lockdown byte for byte, and the shared lock. These need `/usr/bin/ssh-keygen`, `ssh-agent` and `ssh-add` (OpenSSH client).
- **Real-database session tests** (`npm run test:db:sessions`, `test/db/sessions/`): the full HTTP application against `zt_test` with a temporary agent-held CA. Grant check: the allowed flow (session row, audit, second-hop certificate read back with `ssh-keygen -L`), every denial code, target substitution, a certificate of another user, revoked/expired/not-yet-valid, a removed role or disabled target or account, a maintenance or second-hop certificate presented as first-hop, wrong token, non-loopback peer and unconfigured service; concurrent checks for one certificate give exactly one session; session end and its audit event. A COMMIT that PostgreSQL itself refuses (a deferred constraint trigger on `zt_test`) gives `503`, no certificate, no session row and an unused claim. The relay itself is tested with fake `ssh` scripts (`src/gw-shell/*.spec.ts`), not a real `sshd`.
- **Real-database certificate tests** (`npm run test:db:certificates`, `test/db/certificates/`): the full HTTP application against `zt_test` (same guarded reset, separate Jest configuration) with real OpenSSH and a temporary agent-held CA. Issuance: the full flow (certificate bound to the submitted key, `ssh-keygen -L` profile, row and audit match); denied and disabled targets get no certificate; invalid keys and the CA key are `400` with nothing recorded; a signing failure is `503` with the approval recorded and no certificate row or issuance audit; an audit-lock timeout after signing rolls back and returns nothing; another user's request cannot be used; between approval and issuance a removed role, a disabled target, a locked/temporarily locked/MFA-off account, a stale approval, a duplicate or reserved username all refuse; a reduced grant shortens the validity; two concurrent issuances for one request give exactly one certificate. Revocation (checked with `ssh-keygen -Q`): the owner revokes (row, audit, KRL `REVOKED`, other certificates `ok`, second call `409`); another user gets the same `404` as a missing id; `senior` revokes another user's certificate and loses that right when the role is removed; earlier KRL entries, including one added outside the API, are kept; an audit failure (audit-chain lock held) rolls back before the KRL is touched; a corrupt KRL gives `503`, keeps the committed revocation and its audit event, is not replaced, logs `KRL NOT PUBLISHED`, and a repeated revocation repairs the KRL (`409`); a missing KRL gives `503` and no new KRL is created; a stale (restored) KRL is repaired by a repeated or any later revocation; unknown `COMMIT` (acknowledgement lost after a real commit, and after a real rollback): `503`, the KRL lists the serial, the event says `krl=listed`, a retry answers `409` or records the revocation; bad reason, id, content type and missing token. The audit chain stays valid. KRL recovery (`krl-recovery.db-spec.ts`, runs the **compiled** command, so this script builds first): the stale-KRL procedure described in **KRL recovery**, and a corrupt KRL locked down from a trusted backup. These are KRL query tests, **not SSH login tests**: no `sshd` runs.

## Database

PostgreSQL 16 through Prisma 7.10.1 (`prisma-client` generator, `@prisma/adapter-pg` over `pg`). All tables live in the `gateway` schema.

**Roles.**

- **Migration role** (`sna12_migrator`) owns the schema and its objects. Only the Prisma CLI uses it. The local test database has its own migration role (`sna12_test_migrator`).
- **Runtime role** (`sna12_app`) is the only role the API uses. It has table-specific rights only:
  - no DDL, TRUNCATE, database `CREATE`/`TEMP` or sequence rights;
  - `DELETE` only on `user_roles` and `role_permissions`;
  - only `SELECT` and `INSERT` on `audit_log`.

**Session time zone must be UTC (required).** `@prisma/adapter-pg` sends a JavaScript `Date` as UTC wall-clock text **without** an offset, and reads `timestamptz` values by replacing the server's offset with `+00:00`. Both are correct only when the database session `TimeZone` is `UTC`. With another zone (for example `Asia/Beirut`, +02:00 in winter) every database time the API reads (`now()`, `decided_at`, `clock_timestamp()`) is shifted by the zone offset (two hours late for +02:00), and the API signs SSH certificates whose validity window is shifted by the same amount (for +02:00 it starts two hours in the future). The required setting is stored in the database, on the runtime role for this database, so it survives restarts:

```sql
-- as a database administrator, once (verify before and after; no other role or database is changed)
ALTER ROLE sna12_app IN DATABASE sna12_gateway SET TimeZone = 'UTC';
-- verify (expected: TimeZone=UTC)
SELECT array_to_string(s.setconfig, ',') FROM pg_db_role_setting s
  JOIN pg_roles r ON r.oid = s.setrole JOIN pg_database d ON d.oid = s.setdatabase
 WHERE r.rolname = 'sna12_app' AND d.datname = 'sna12_gateway';
```

It takes effect for new connections only, so restart `gw-api` after changing it. It is not created by Ansible: a rebuilt database or a recreated role must set it again. Time logic that runs inside SQL (lockout, MFA activation expiry, session expiry, KRL recovery) uses database time directly and is not affected by the session zone; certificate validity is computed in the API from database time and is affected.

**Transport.** Both paths require TLS, trust only the configured CA file and verify the host name:

- the runtime `pg` connection uses TLS 1.3, and its `ca` option replaces Node's default roots;
- the Prisma CLI uses `sslmode=require`, `sslcert` and `sslaccept=strict`.

**CLI trust pin.** The Prisma schema engine (`tokio-postgres` with `native-tls` on the system OpenSSL) adds `sslcert` to OpenSSL's default trust store. A certificate from any system root would therefore also be accepted; this was verified with the pinned engine. `prisma.config.ts` therefore points `SSL_CERT_FILE` at the approved CA, and `SSL_CERT_DIR` at a new private (mode 0700) empty directory that is removed when the CLI exits. `SSL_CERT_DIR` is a colon-separated list, so it is never derived from the CA path, and the CLI refuses to start if the temporary directory path contains `:`. This applies only to the CLI process and its engine; system trust is not changed. Tests cover the bypass with a fake server whose `localhost` certificate comes from an alternate root.

There is no setting to disable TLS.

**Schema.** Ten tables: `users`, `roles`, `user_roles`, `servers`, `role_permissions`, `access_requests`, `certificates`, `sessions`, `audit_log` and `audit_outbox` (added by the fourth migration, see **Audit outbox**). The migration (`prisma/migrations/`) adds reviewed SQL that Prisma cannot express:

- CHECK constraints: formats, ranges, a 60-minute maximum session, decision lifecycle, no self-decision, certificate and revocation consistency;
- the composite foreign key that keeps a session's certificate on the same request;
- the audit chain;
- the runtime grants.

The `users` table already holds fields for the authentication feature:

- persistent login-failure and temporary lockout state (finite timestamps only);
- a single-use MFA activation credential, stored as a SHA-256 hash only, valid for at most 15 minutes, with finite timestamps. It must name the issuing user. A credential without an issuer is reserved for operator bootstrap: only the table owner (the migration role, never the runtime role) may write one, and the database records one `mfa.activation.bootstrap_issued` audit event in the same transaction. The authorization check runs in a BEFORE trigger; the event is written by an AFTER row trigger, so a row skipped by `ON CONFLICT DO NOTHING` or rejected by a constraint records no event.

Migrations are forward-only: `20261205190000_initial_schema`, then `20261205230000_audit_hash_v2_and_mfa_limits`, then `20261205233000_mfa_bootstrap_audit_after_trigger`, then `20261206120000_audit_outbox`. Applied migrations are never edited. The fourth migration is one explicit transaction (`BEGIN` … `COMMIT`): its table, triggers, functions, the `PUBLIC` revocations and the final grants become visible to other sessions together, or not at all, so there is never a moment when a new function still has PostgreSQL's default `PUBLIC EXECUTE`. It has been applied only to the disposable `zt_test`; it is **not yet applied** to `zt_dev` or to the lab IDP database.

**Audit outbox** (`gateway.audit_outbox`, fourth migration):

- Columns: `event_id` (UUID primary key, the attempt id), `created_at` (set by the database), `action`, `reason`, `actor_id`, `target`, `details` and nullable `delivered_at`.
- Checks: the action must be `auth.login.failed` or `mfa.enrollment.failed`, and the reason `invalid_password` or `invalid_totp`. The target must be the actor's own `user:<id>`. `details` is an object of at most 512 bytes with only `source` (a string of at most 64 characters), `failedCount` (a number) and `lockoutStarted` (a boolean). Times must be finite.
- Rows are kept: triggers reject `DELETE` and `TRUNCATE`, and allow only one change, setting `delivered_at` once with every other column unchanged. This applies to the owner too.
- **Runtime role (`sna12_app`):** column-level `INSERT` on `event_id, action, reason, actor_id, target, details` only, and `EXECUTE` on `audit_outbox_deliver(uuid)`. It cannot read, update, delete or truncate outbox rows, set `created_at`/`delivered_at`, use `RETURNING`, or mark a row delivered except through the function.
- **`audit_outbox_deliver(uuid)`:** `SECURITY DEFINER`, owned by the schema owner (the same trusted non-superuser definer as the audit-chain trigger), fixed SQL, every object schema-qualified, `search_path = pg_catalog, pg_temp`. `PUBLIC` has no `EXECUTE`. It returns `delivered`, `already_delivered` or `not_found`. Lock order: the outbox row, then the audit-chain lock.
- **Operator functions** (owner only, `SECURITY INVOKER`, no `PUBLIC` or runtime `EXECUTE`): `audit_outbox_pending_count()`, `audit_outbox_pending(limit)` (ids and fixed fields only) and `audit_event_evidence(id)` (outbox state and the number of audit entries carrying the id as `eventId` or `attemptId`).

**Audit outbox recovery** (operator; connect as the schema owner with verified TLS, by setting `DB_USER`/`DB_PASSWORD` to that role, never the runtime role, which the database refuses):

```bash
npm run build
npm run audit:outbox -- status                 # pending=<n>
npm run audit:outbox -- list [limit]           # pending events, oldest first
npm run audit:outbox -- deliver [limit]        # deliver pending events, one transaction each
npm run audit:outbox -- inspect <id> [backend-pid]
```

- `AUDIT EVENT PENDING` in the log: run `deliver`, then check that `status` reports `pending=0`. Delivery is idempotent and safe to repeat or run concurrently: each event gets exactly one chained entry.
- `FAILURE OUTCOME UNKNOWN` or `OUTCOME UNKNOWN` in the log: take the event or attempt id and the `backend=` process id from that line, then run `inspect <id> <backend-pid>` on the **primary**. `inspect` first checks whether that backend has exited, and only **then** reads the committed evidence in a new statement. So a transaction that commits while you check can never be reported as "no evidence".
  - `conclusion=committed`: the transaction committed. This answer is definitive whenever it appears. For a failure, a `pending` outbox state means you should run `deliver`.
  - `conclusion=unresolved_session_alive`: the original backend still existed when checked, so absent evidence is only provisional. Wait, then run `inspect` again.
  - `conclusion=unresolved_no_backend_id`: no backend pid was given, so absent evidence is only provisional. Find the `backend=` value in the log line and run `inspect` again with it. Never treat this answer as "not committed".
  - `conclusion=no_committed_evidence`: the original backend had exited **before** the evidence was read, and nothing durable exists for that id. It did not commit, or it never reached durable storage, and it cannot be reconstructed: record the incident and keep the log line.
  - Run `inspect` from a fresh session, not inside an open transaction (the CLI always does this).
- Never edit `audit_log` or outbox rows by hand.

**Audit log.** Append-only and hash-chained:

- A `BEFORE INSERT` trigger takes a transaction lock. It then assigns the id, timestamp, `prev_hash`, `hash_version` and `hash` (SHA-256 over a canonical JSON encoding), so values supplied by the application are replaced.
- **Hash version 2** encodes the timestamp as signed microseconds since the Unix epoch, so every instant has exactly one encoding. Version 1 printed the year without its era (AD and BC matched) and printed both infinities the same way. Timestamps must be finite.
- Entries written before the version-2 migration keep their stored hashes (`hash_version` 1) and are still verified. A version-1 entry is accepted only before the first version-2 entry and only with an AD timestamp.
- Appends require `READ COMMITTED`.
- Triggers reject `UPDATE`, `DELETE` and `TRUNCATE`, even for the table owner.
- `gateway.audit_log_verify()` recomputes the chain.
- Limits: the runtime role can append false events; the owner can disable triggers or drop the table; deleting the newest entries is detectable only against an externally stored chain head.

**Seed** (`npm run db:seed`, runtime role). It creates:

- the roles `junior`, `operator`, `dba`, `senior` and `auditor`;
- the lab targets `web01`, `db01` and `files01`;
- the approved SSH grants: junior web01 15 min; operator web01/files01 30 min; dba db01 30 min; senior all 60 min; auditor none. File transfer and sudo flags are false.

It creates no users. Existing rows are never changed, and a role's grants are created only in the run that creates the role, so a re-run never restores a revoked or deleted grant. Every created row is audited.

### Local development database

`scripts/dev-db.sh` (repository root, run on the host) creates an isolated PostgreSQL 16 container:

- the image is pinned by digest and published on `127.0.0.1:55432` only;
- TLS 1.3 and SCRAM-SHA-256 are required; non-TLS and remote superuser logins are rejected;
- a throwaway CA signs a `localhost`-only certificate, and its private key is deleted after signing.

It writes `dev.env` and `test.env` (mode 0600) to `~/.local/share/zt-gateway-dev/`. This database is separate from the lab database on the IDP VM.

- **`zt_dev`** uses `sna12_migrator`.
- **`zt_test`** uses its own `sna12_test_migrator`, with separate credentials. `pg_hba.conf` and database privileges keep each migration role out of the other database.
- **Fixture marker.** `zt_test` contains `zt_fixture.identity`, owned by the superuser. The test migration role can read it but not change it. It names the database, the role and a random fixture id that is also in `test.env`.
- **Upgrading an older container.** A container created before this split is upgraded in place with `scripts/dev-db.sh isolate-test`. This is idempotent and drops nothing:
  - it first stops if `sna12_migrator` owns a database, tablespace or other shared object, because `REASSIGN OWNED` would transfer those too;
  - it reassigns the `zt_test` objects to the test role;
  - it adds the marker, installs the new `pg_hba.conf` and reloads the server configuration;
  - it adds two admin-owned probe copies of the marker, on which the test role has a column-level `INSERT` or `UPDATE` privilege; tests use them to prove the reset refuses such a marker;
  - it rewrites `test.env`.

```bash
scripts/dev-db.sh up                     # host terminal, repository root
cd api
export ZT_ENV_FILE=~/.local/share/zt-gateway-dev/dev.env
npm run db:migrate:deploy                # migration role
npm run build && npm run db:seed         # runtime role
ZT_ENV_FILE=~/.local/share/zt-gateway-dev/test.env npm run test:db   # resets zt_test
```

- **Safety guard.** `npm run test:db` checks two things before it empties the `zt_test` schema:
  - **Settings:** `test.env` must name `localhost`, `zt_test`, the test migration role and a fixture id.
  - **Server:** the server must report the same database and role, with no `SET ROLE` and no superuser, and the marker must match them. It must also be admin-owned and read-only for that role, with no table-level or column-level write privilege. This check runs on the same connection and in the same transaction as the `DROP` statements.
- **Default settings file.** Without `ZT_ENV_FILE`, the tests read `test.env` from `$XDG_DATA_HOME/zt-gateway-dev/`, or `~/.local/share/zt-gateway-dev/` when `XDG_DATA_HOME` is unset. Sandboxed editors (for example the VS Code Flatpak) set their own `XDG_DATA_HOME`, so set `ZT_ENV_FILE` there.
- **Jest flag.** All test scripts start Jest with `--experimental-vm-modules`. Prisma Client loads its WASM query compiler with a dynamic `import()`, and `otplib` loads the ESM-only `@scure/base` package; Jest's sandbox only allows both with this flag. The built application does not need it.
- **CI.** CI only validates the schema and generates the client. It does not run the database tests.

## Dependency audit policy

- **Production dependencies:** **any** advisory fails CI (`npm audit --omit=dev --audit-level=low`).
- **All dependencies:** **high or critical** fails CI (`npm audit --audit-level=high`).
- **Moderate advisories in development-only tooling** are reported and reviewed by hand.
- **Current state (checked 2026-12-05):** 18 moderate findings in the development tree, all from three `glob` and two `minimatch` advisories reached through Jest 30.5.2.
  - Patched `glob`/`minimatch` versions exist, but they are outside the ranges Jest and `test-exclude` accept, and no newer Jest release exists.
  - npm's suggested "fix" is a downgrade.
  - The affected code only runs during tests, with the project's own fixed file patterns, and is not part of the production build.
  - Re-check when Jest is updated.
- **`effect` override:** `prisma@7.10.1` pins `effect@3.20.0` through `@prisma/config`. The advisory is GHSA-7589-6fvf-x4pw, a ReDoS in `Schema.TemplateLiteral` affecting versions up to 3.22.0, fixed in 3.22.1.
  - Severity: GitHub rates it High. The CVSS v4.0 score is 8.7, with an availability impact only. There is no CVSS v3 score, which `npm audit` shows as 0. Checked 2026-12-05.
  - npm counts it as a production dependency because `@prisma/client` declares `prisma` as an optional peer.
  - Without the override, both CI audit gates fail. `package.json` `overrides` sets `effect` to 3.22.6 (same major version); the audit gates are unchanged.
  - Prisma validate, generate, `migrate deploy`, `migrate status` and `migrate diff` were run with it against the local PostgreSQL 16 database.
  - Remove the override when Prisma ships a fixed pin.

## Limitations

- Liveness only; no database or LDAP status yet.
- No migration has been applied to the lab database on the IDP VM. That needs the migration role, ownership changes and grants there, which are a separate approved operation.
- **Authentication is not verified against live FreeIPA.** LDAP behaviour was tested with a fake directory and the TLS transport with local test listeners. Still to verify on the lab: the LDAPS certificate chain and host name of the IdP, that the service account can read `ipaUniqueID` and `nsAccountLock`, the bind DN format, and real lockout/password-policy interaction with FreeIPA.
- **Lockout denial of service.** Anyone who knows a username can lock that account for 15 minutes with five wrong passwords. This is the required policy; the source throttle slows it but does not stop a distributed attempt.
- **Single-process source throttle.** The per-source counter is in memory: it resets on restart and is not shared between processes. Behind the reverse proxy the throttle is keyed by the client address from the trusted proxy header; if the proxy token is missing (misconfiguration) every client shares the `127.0.0.1` bucket. The persistent per-account lockout does not have these limits.
- **Timing.** Refusals without a password bind (unknown, unprovisioned, locked) are padded to at least 300 ms, but a refusal that needs a slow bind can still take longer. Timing is narrowed, not made identical.
- **One attempt per account at a time.** A second concurrent login, enrollment or confirmation for the same account is refused (`401`, not counted) even if its credentials are right; the user retries. A busy account holds one connection of the per-process lock pool (4); when that pool is exhausted, new attempts get `503`. If an attempt lock is lost (its database session ends during a check), a replacement attempt may start while the old directory bind is still being processed by the server: the old result is never used or written, but FreeIPA may still have counted that bind, and the API does not count it (at most one uncounted check per lock-loss event; such an event needs a database connection failure or the 60-second hold limit).
- **An unrecorded check.** If the database cannot record a result (the lock was lost, the enqueue rolled back, or the outcome of `COMMIT` is unknown and it did not commit), the check happened but is not counted. The response is then always `503`, whatever the result was, so it reveals nothing, and the case is logged (`FAILURE NOT RECORDED` or `FAILURE OUTCOME UNKNOWN`).
- **Audit outbox limits.** A counted failure whose delivery failed is durable but **pending**: it is in the chain only after the operator runs `deliver`. Pending events are found by `status`/`list`; there is no background worker or automatic alert beyond the application log. During a complete database outage nothing can be written, so the only signal is the application log (`AUTH UNAVAILABLE`, `FAILURE NOT RECORDED`, `FAILURE OUTCOME UNKNOWN`); an independent external journal is outside this gate. **Accepted least-privilege limitation:** the delivery function's `SECURITY DEFINER` owner is the trusted non-superuser schema owner (existing role architecture, the same as the audit-chain trigger), which holds more privileges than the function needs. What the function can do is limited by its fixed, schema-qualified SQL, the pinned `search_path` and its `EXECUTE` grants, not by the definer's privileges. A dedicated narrower definer role was considered and not adopted (it would need a new cluster role). `inspect` scans `audit_log` details without an index (acceptable at the current size).
- **Access request admission: two open review findings (accepted, not fixed).** The last independent Codex review returned **CHANGES REQUIRED**. The owner accepted both findings as limitations for the isolated, single-process university MVP (details and future fixes in ADR-016):
  - **High:** if starting the decision transaction times out (`maxWait`) while `BEGIN` is still running on a connection, the permits are released before that connection is returned. A stalled start can then let POSTs use more than 4 of the 10 pooled connections and slow or fail other protected requests. Future fix: keep the permits until the connection is returned or discarded.
  - **Medium:** an account lookup that hangs in the database keeps its POST permit. Four hanging lookups make every later POST get `503` until they finish. Future fix: a query deadline that cancels the lookup before the permit is released.
- **Issuer revocation ordering (accepted).** A `senior` membership removal that overlaps an issuance or enrollment already past its authorization decision point is ordered after it (see **Issuer authorization point**). This is the accepted Gate B design; no `user_roles` trigger or extra grant is planned for it.
- **LDAP-only disablement.** Disabling an account only in FreeIPA (`nsAccountLock`) stops new logins, but an access token that was already issued stays valid until it expires (at most 30 minutes): the per-request check reads the local account, not the directory. To revoke access at once, also set the local account to `LOCKED`.
- **Directory search size is not bounded by the client** (non-critical paging control in the pinned `ldapts`). Verified paging and a service-account size limit on FreeIPA are a mandatory deployment prerequisite (see **Directory search bound**).
- **Live FreeIPA verification still needed:** that the server honours the paged results control for the service account and returns the first page with an empty cookie for a single match (otherwise every lookup is refused as incomplete: fail closed), the service-account size limits, and how FreeIPA's own password-failure counter and lockout interact with this API's counter (no user bind is made for refused identities, but every admitted wrong password does reach FreeIPA).
- **No token revocation list.** A token stays valid until it expires, but each request re-checks the account in the database, so locking the account, removing MFA or changing roles takes effect immediately.
- **No step-up MFA** on `/auth/mfa/verify` and no MFA reset for lost devices yet.
- The Prisma CLI downloads its schema engine on first use (`ignore-scripts` skips the install script). It checks a SHA-256 checksum fetched over HTTPS from the same Prisma host; that is an integrity check, not an independent signature.
- Configuration comes from environment variables only; a configuration file (`gateway.yaml`) is planned.
- Logging uses the sanitising console logger. Structured JSON logging, and a redaction policy that allows safe diagnostic detail, are planned. Until then, error details (including those of unexpected 500 errors) are not logged.
- Unknown routes return NestJS's default 404 body, which repeats the requested path and query string (`Cannot GET /path?query`) back to the caller.
- No TLS in the API process; TLS is planned at the reverse proxy.
- NestJS prints "Nest application successfully started" before the port is bound. Use the `Listening on ...` line as the ready signal.
- `@nestjs/cli` and `nest-cli.json` are not used; `tsc` builds the app. The CLI 11.x adds about 200 packages and moderate advisories with no 11.x fix.
- Not yet packaged for deployment (no systemd unit).
- **Gateway shell is not deployed and not tested against a real `sshd`.** See the limitations in [Gateway shell and sessions](#gateway-shell-and-sessions) and `gw-shell/README.md`. Gate G must verify SSH login, `SSH_USER_AUTH`, the sudo environment, host-key mismatch refusal and `source-address` enforcement.
- **SSH certificates are not deployed.** The live CA custody (dedicated agent, socket permissions, operator unlock after restart), the Gateway `sshd` configuration (`TrustedUserCAKeys`, `RevokedKeys`, `ForceCommand`, principals mapping) and the initial KRL are separate, approved operations. No SSH login with an issued certificate has been tested yet (no disposable `sshd` was available); revocation was checked with OpenSSH KRL queries.
- **Certificate limits.** No `source-address` restriction on the client → Gateway certificate (the recorded source is the client address supplied by the trusted proxy, or the TCP peer for a direct caller). No per-user limit on how many approved requests (and certificates) a user can create. A refused or failed issuance leaves an approved request without a certificate and is not audited separately (only logged). Revocation does not end open sessions. The KRL keeps every revoked serial (it is not pruned after expiry). The certificate text is not stored, so a lost certificate cannot be re-downloaded (a new request is needed).
