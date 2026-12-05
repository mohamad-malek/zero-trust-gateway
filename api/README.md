# Zero-Trust Gateway API

The REST API of the Zero-Trust Gateway. It is a NestJS **modular monolith**: one deployable application, split into feature modules. Each feature module (authentication, access requests, certificates and so on) will live in its own folder under `src/`.

Currently implemented: the application foundation and a liveness endpoint. Database, LDAP, authentication, authorization and SSH certificate features are not implemented yet.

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

## Dependency audit policy

- **Production dependencies:** **any** advisory fails CI (`npm audit --omit=dev --audit-level=low`).
- **All dependencies:** **high or critical** fails CI (`npm audit --audit-level=high`).
- **Moderate advisories in development-only tooling** are reported and reviewed by hand.
- **Current state (checked 2026-12-05):** 18 moderate findings in the development tree, all from three `glob` and two `minimatch` advisories reached through Jest 30.5.2.
  - Patched `glob`/`minimatch` versions exist, but they are outside the ranges Jest and `test-exclude` accept, and no newer Jest release exists.
  - npm's suggested "fix" is a downgrade.
  - The affected code only runs during tests, with the project's own fixed file patterns, and is not part of the production build.
  - Re-check when Jest is updated.

## Limitations

- Liveness only; no database or LDAP status yet.
- Configuration comes from environment variables only; a configuration file (`gateway.yaml`) is planned.
- Logging uses the sanitising console logger. Structured JSON logging, and a redaction policy that allows safe diagnostic detail, are planned. Until then, error details (including those of unexpected 500 errors) are not logged.
- Unknown routes return NestJS's default 404 body, which repeats the requested path and query string (`Cannot GET /path?query`) back to the caller.
- No TLS in the API process; TLS is planned at the reverse proxy.
- NestJS prints "Nest application successfully started" before the port is bound. Use the `Listening on ...` line as the ready signal.
- `@nestjs/cli` and `nest-cli.json` are not used; `tsc` builds the app. The CLI 11.x adds about 200 packages and moderate advisories with no 11.x fix.
- Not yet packaged for deployment (no systemd unit).
