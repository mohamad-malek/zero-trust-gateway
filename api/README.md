# Zero-Trust Gateway API

The REST API of the Zero-Trust Gateway. It is a NestJS **modular monolith**: one deployable application, split into feature modules. Each feature module (authentication, access requests, certificates and so on) will live in its own folder under `src/`.

Currently implemented: the application foundation, a liveness endpoint and the database foundation (Prisma schema, migration, seed and a database module that no feature uses yet). LDAP, authentication, authorization and SSH certificate features are not implemented yet.

## Runtime versions

| Item         | Version                                                           | Where it is set                                              |
| ------------ | ----------------------------------------------------------------- | ------------------------------------------------------------ |
| Node.js      | 24.23.0                                                           | `.nvmrc` (exact), `package.json` `engines` (`>=24.23.0 <25`) |
| npm          | 11.21.3 (bundled with Node.js 24.23.0)                            | `engines` requires `>=11.0.0`                                |
| NestJS       | 11.2.12 (`@nestjs/common`, `core`, `platform-express`, `testing`) | `package.json` (exact pins)                                  |
| TypeScript   | 5.9.3                                                             | `package.json`                                               |
| HTTP adapter | Express 5.2.1 (through `@nestjs/platform-express`)                | transitive                                                   |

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
│   ├── common/
│   │   ├── body-parser-errors.ts  # Generic responses for invalid request bodies
│   │   ├── safe-console-logger.ts # Logger that withholds error details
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

The API binds only to IPv4 loopback. In the planned deployment, a TLS reverse proxy (nginx on port 443) on the Gateway host forwards requests to it. That proxy is not part of this package.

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
npm run test:cov        # Unit tests with coverage (written to coverage/, ignored by Git)
npm audit --omit=dev    # Production dependency audit
npm audit               # Full dependency audit
```

`npm run lint:fix` and `npm run format` _do_ change files; use them only while developing.

## Endpoint

| Method | Path             | Response              |
| ------ | ---------------- | --------------------- |
| GET    | `/api/v1/health` | `200 {"status":"ok"}` |

Every other path returns 404, including `/`, `/health` and `/api/v1`.

This is a **liveness** check: it only shows that the process is running and serving HTTP. It does **not** check PostgreSQL, LDAP, the SSH CA or any other dependency, and must not be used as a readiness signal. Dependency status reporting is planned.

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
  - Startup failures are reported by `describeStartupError()`. It prints only fixed text: an allowlisted configuration message, an allowlisted system error (`EADDRINUSE`, `EACCES`, `EADDRNOTAVAIL`), or a generic fallback.
- **Graceful shutdown** on SIGTERM/SIGINT (`enableShutdownHooks`).
- **No credentials** or authentication placeholders in the code.
- **Dependency hygiene.** Dependencies are pinned to exact versions, and install scripts are disabled.

## Tests

- **Unit** (`npm test`):
  - `HealthService` and `HealthController` (with an injected mock);
  - configuration validation;
  - startup error allowlisting, including hostile error objects;
  - the sanitising logger, including NestJS's own initialisation failure logging;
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

## Database

PostgreSQL 16 through Prisma 7.10.1 (`prisma-client` generator, `@prisma/adapter-pg` over `pg`). All tables live in the `gateway` schema.

**Roles.**

- **Migration role** (`sna12_migrator`) owns the schema and its objects. Only the Prisma CLI uses it. The local test database has its own migration role (`sna12_test_migrator`).
- **Runtime role** (`sna12_app`) is the only role the API uses. It has table-specific rights only:
  - no DDL, TRUNCATE, database `CREATE`/`TEMP` or sequence rights;
  - `DELETE` only on `user_roles` and `role_permissions`;
  - only `SELECT` and `INSERT` on `audit_log`.

**Transport.** Both paths require TLS, trust only the configured CA file and verify the host name:

- the runtime `pg` connection uses TLS 1.3, and its `ca` option replaces Node's default roots;
- the Prisma CLI uses `sslmode=require`, `sslcert` and `sslaccept=strict`.

**CLI trust pin.** The Prisma schema engine (`tokio-postgres` with `native-tls` on the system OpenSSL) adds `sslcert` to OpenSSL's default trust store. A certificate from any system root would therefore also be accepted; this was verified with the pinned engine. `prisma.config.ts` therefore points `SSL_CERT_FILE` at the approved CA, and `SSL_CERT_DIR` at a new private (mode 0700) empty directory that is removed when the CLI exits. `SSL_CERT_DIR` is a colon-separated list, so it is never derived from the CA path, and the CLI refuses to start if the temporary directory path contains `:`. This applies only to the CLI process and its engine; system trust is not changed. Tests cover the bypass with a fake server whose `localhost` certificate comes from an alternate root.

There is no setting to disable TLS.

**Schema.** Nine tables: `users`, `roles`, `user_roles`, `servers`, `role_permissions`, `access_requests`, `certificates`, `sessions` and `audit_log`. The migration (`prisma/migrations/`) adds reviewed SQL that Prisma cannot express:

- CHECK constraints: formats, ranges, a 60-minute maximum session, decision lifecycle, no self-decision, certificate and revocation consistency;
- the composite foreign key that keeps a session's certificate on the same request;
- the audit chain;
- the runtime grants.

The `users` table already holds fields for the authentication feature:

- persistent login-failure and temporary lockout state (finite timestamps only);
- a single-use MFA activation credential, stored as a SHA-256 hash only, valid for at most 15 minutes, with finite timestamps. It must name the issuing user. A credential without an issuer is reserved for operator bootstrap: only the table owner (the migration role, never the runtime role) may write one, and the database records one `mfa.activation.bootstrap_issued` audit event in the same transaction. The authorization check runs in a BEFORE trigger; the event is written by an AFTER row trigger, so a row skipped by `ON CONFLICT DO NOTHING` or rejected by a constraint records no event.

Migrations are forward-only: `20261205190000_initial_schema`, then `20261205230000_audit_hash_v2_and_mfa_limits`, then `20261205233000_mfa_bootstrap_audit_after_trigger`. Applied migrations are never edited.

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
- **Jest flag.** The script starts Jest with `--experimental-vm-modules`. Prisma Client loads its WASM query compiler with a dynamic `import()`, which Jest's sandbox only allows with this flag. The built application does not need it.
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
- The database module is not imported by the application yet; authentication will be its first user. No migration has been applied to the lab database on the IDP VM. That needs the migration role, ownership changes and grants there, which are a separate approved operation.
- The Prisma CLI downloads its schema engine on first use (`ignore-scripts` skips the install script). It checks a SHA-256 checksum fetched over HTTPS from the same Prisma host; that is an integrity check, not an independent signature.
- Configuration comes from environment variables only; a configuration file (`gateway.yaml`) is planned.
- Logging uses the sanitising console logger. Structured JSON logging, and a redaction policy that allows safe diagnostic detail, are planned. Until then, error details (including those of unexpected 500 errors) are not logged.
- Unknown routes return NestJS's default 404 body, which repeats the requested path and query string (`Cannot GET /path?query`) back to the caller.
- No TLS in the API process; TLS is planned at the reverse proxy.
- NestJS prints "Nest application successfully started" before the port is bound. Use the `Listening on ...` line as the ready signal.
- `@nestjs/cli` and `nest-cli.json` are not used; `tsc` builds the app. The CLI 11.x adds about 200 packages and moderate advisories with no 11.x fix.
- Not yet packaged for deployment (no systemd unit).
