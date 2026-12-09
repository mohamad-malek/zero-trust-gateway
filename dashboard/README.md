# SNA-12 Dashboard

The Dashboard is integrated on `feature/dashboard-mvp`. The original implementation was restored from the saved source-review patch for base `beb0bd85c6c6c51b4a2aecb9fe1446124be5c66d`. React 18, TypeScript and Vite provide directory login with TOTP, the account and API liveness overview, active sessions, termination, audit logs and verification, and recording replay.

## Changed files

| File | Purpose |
| --- | --- |
| `.nvmrc` | Pins the dashboard to Node.js 24.23.0. |
| `README.md` | Review package, preview instructions, API handoff and deployment plan. |
| `index.html` | HTML entry point, browser content policy and referrer policy. |
| `package.json` | Frontend dependencies and scripts. |
| `package-lock.json` | Reproducible dependency installation. |
| `tsconfig.json` | Strict TypeScript settings for the app and contract tests. |
| `vite.config.ts` | `/dashboard/` base, separate loopback ports and optional verified HTTPS proxy. |
| `src/main.tsx` | React entry point. |
| `src/app.tsx` | Login, account and liveness overview, role-aware navigation and session lifecycle. |
| `src/api.ts` | Same-origin request client and verified Phase 3 response contracts. |
| `src/contracts.ts` | TypeScript request and response contracts. |
| `src/operations.tsx` | Sessions, audit, replay and termination views. |
| `src/styles.css` | Responsive dashboard layout. |
| `test/api.test.ts` | API request and response contract tests with stubbed fetch. |

## Preview locally

Use the Node.js 24.23.0 version from `.nvmrc`. In a shell with nvm loaded, run the following commands.

~~~sh
cd /path/to/dashboard-worktree/dashboard
nvm use
npm ci --ignore-scripts
npm run build
npm run preview
~~~

Open [the production preview](http://127.0.0.1:4175/dashboard/). Vite listens on loopback. The sign-in page loads with the default command, and sign-in reports the API as unavailable when it has no upstream. For source development, `npm run dev` uses [port 4174](http://127.0.0.1:4174/dashboard/).

When live API testing is approved, stop the first preview and start it with the following environment. Replace the CA path with the approved public CA file. Omit `NODE_EXTRA_CA_CERTS` if Node already trusts that CA.

~~~sh
DASHBOARD_API_ORIGIN=https://gateway.example.test \
NODE_EXTRA_CA_CERTS=/absolute/path/to/approved-gateway-ca.pem \
npm run preview
~~~

The setting accepts an HTTPS origin without credentials, path, query or fragment. The browser uses loopback for this preview and Vite validates the upstream HTTPS certificate and hostname.

## Authentication and JWT security

1. `POST /api/v1/auth/login` sends exactly `{username, password, totp}` as JSON. All three values are strings. TOTP has six digits and preserves leading zeros. The form clears the password and TOTP after submission and permits one in-flight login attempt. The account must be provisioned and enrolled in MFA.
2. The existing API verifies the directory password over LDAPS and the TOTP against the enrolled account. The API enforces login throttling, account lockout and TOTP replay protection. It issues `{accessToken, tokenType: "Bearer", expiresIn: 1800, expiresAt}` on success.
3. The browser sends `Authorization: Bearer <access token>` to `GET /api/v1/me`. The response contains `id`, `username`, `fullName`, `email`, `status`, `mfaEnabled` and `roles`. The UI opens only after it validates an active, MFA-enabled profile. `GET /api/v1/health` is a public process-liveness check and receives no bearer token.
4. The existing server guard verifies HS256, issuer `zero-trust-gateway`, audience `zero-trust-gateway-api`, purpose `access`, the exact claim set and the 30-minute expiry. MFA enrollment JWTs have a separate derived key, audience and purpose. The access JWT contains no roles. On each protected request the server reloads the account, lockout, MFA state and roles from PostgreSQL, then enforces the route and resource permissions.
5. The browser holds the access token in memory. It clears the signed-in state on reload, local sign-out, expiry or a protected `401`. The client uses the earlier of the reported expiration timestamp and reported lifetime. Requests stay on the same origin, omit cookies and referrers, and reject redirects. Protected responses are marked `Cache-Control: no-store` and the client bypasses the fetch cache.
6. The browser uses roles from `/me` for navigation and action visibility. The API decides permission again on each request. There is no refresh token or sign-out revocation call. A copied access token can remain valid until expiry while the account remains eligible.

See the [authentication decision record](../docs/architecture-decisions.md#adr-015-authentication-ldaps-totp-mfa-short-lived-tokens), the [API documentation](../api/README.md#authentication) and the [browser client](src/api.ts).

## Phase 3 API contract

These paths are relative to `/api/v1`. The browser sends the access token in the Authorization header. Senior and auditor accounts can review sessions, recordings and audit logs. Only senior accounts can terminate. PostgreSQL account state and server-side permissions govern every protected request. Cursors are opaque. Pass them to the same route, with the same filter, until `nextCursor` is null.

| Route | Integration |
| --- | --- |
| `GET /sessions?status=live&limit=50` | Reads `{ sessions, nextCursor }`. Uses `user.username` and `server.hostname`. Displays stale heartbeat and pending termination indicators. |
| `GET /sessions/:id` | Refreshes the selected session before a termination retry and checks `recording.available` before playback. |
| `POST /sessions/:id/terminate` | Sends `{ reason }`. A successful receipt includes the session ID, original request time, operator, reason and end time, with `KILLED`, `termination_acknowledged`, `certificateRevoked: true` and `gateway_shell_reported_end`. A conflict shows the ended state. An unavailable or interrupted call stays unconfirmed until an authorized retry returns a receipt. |
| `GET /audit/logs?limit=50` | Reads `{ events, nextCursor }`. Event IDs stay strings. The actor object, target and session ID can be null. |
| `GET /audit/log/verify` | Runs when the operator requests verification. Displays `valid`, `checkedEntries` and any `firstInvalidId`. |
| `GET /sessions/:id/recording` | Reads verified output frames as `{ t, data }` with millisecond offsets. The player renders inert React text and displays the source and playback truncation flags separately. A missing recording or failed digest clears playback. |
| Command auditing | Uses the Phase 3 unavailable state. The application does not request raw terminal input. |

Successful protected responses are JSON with `Cache-Control: no-store`. A `401` clears sign-in. A `403` removes access to the affected data or action. The 65-second request deadline allows for certificate revocation and server-side termination confirmation. Retries require an operator action. An ordinary deadline reconciliation is shown as an end without a termination receipt.

See the [actual frontend contracts](src/contracts.ts) and the [backend contract](../api/README.md#dashboard-integration-requirements) when the Phase 3 changes are present alongside the frontend.

## Verification

- `npm ci --ignore-scripts` restored the pinned dependencies.
- `npm test` passed 10/10 fetch-fixture contract tests.
- `npm run build` passed TypeScript and produced the Vite static release.
- Headless Chrome against the built frontend and synthetic HTTP responses passed five groups, covering sign-in and memory-only JWT handling, pagination and termination retry, audit verification, inert recording playback, and role and `401` handling.
- Headless Chrome against the compiled Phase 3 API and guarded PostgreSQL 16.16 passed five groups. This run used the real HTTP controllers, account and role checks, TOTP verification, session and audit queries, recording digest checks, and certificate revocation. It used a fake directory and a simulated SSH relay acknowledgment. Tests covered refused and accepted TOTP login, overview, active session pagination, command audit availability, confirmed termination, auditor denial, audit chain verification, recording playback and rejection, and memory-only reload behavior.
- The local Chrome executable could only launch with its OS sandbox disabled in the test environment. The browser used a throwaway profile and loopback endpoints. The built dashboard policy and API security settings were unchanged.
- Live FreeIPA, real SSH disconnection and the Gateway HTTPS reverse proxy remain release checks.

## Integration and deployment sequence

### Phase 2 acceptance

Both feature branches start at `beb0bd85c6c6c51b4a2aecb9fe1446124be5c66d`, which includes the trusted proxy and SSH authentication provenance. The local Phase 2 checkout also has pending changes to `cli/src/ssh.ts`, `cli/test/gw.test.mjs`, `api/README.md` and `docs/PROJECT-CHECKPOINT.md`. Carry the accepted Phase 2 commit forward as the integration base. It must contain the OpenSSH `<key>-cert.pub` pairing fix with its CLI regression, the PostgreSQL `sna12_app` database-specific UTC setting requirement, and the final Gate G evidence.

Use the owner-approved P09–P13 evidence outside Git. The working P09–P13 runner contains the stricter P13 evidence check, but its SHA-256 prefix `93eff33ca5f7` differs from the manifest pin `af6bed6443d6`. The older pinned copy lacks the stricter check. Resolve the run and pin before accepting P13. Confirm the Phase 2 acceptance record covers real two-hop SSH, target source-address enforcement, KRL enforcement and recovery, orphan handling, and the final SSH isolation policy.

### Local integration

1. After acceptance, record the accepted Phase 2 SHA. Create a separate integration worktree from that SHA. Compare it to `beb0bd8` and review overlap in `api/README.md`. Keep both the accepted UTC requirement and the Phase 3 API contract. Preserve all Phase 2 CLI and checkpoint updates.
2. Cherry-pick the Phase 3 commit first, then the Dashboard commit. From this combined checkout, stage the supported Node.js artifacts. Validate the guarded local migration and the existing session, frontend and browser checks before approving a live rollout. If Phase 2 adds database migrations, verify the full migration order against a populated disposable Phase 2 snapshot.

### Live migration and Phase 3 cutover

1. During an approved maintenance window, retain verified maintenance access and independent user-SSH isolation. Drain existing user sessions. Back up the database, current API and shell releases, runtime configuration and Nginx configuration. Record checksums and retain the active KRL separately for evidence. Keep certificate authority custody and PAM/sshd policy as accepted in Phase 2.
2. On the accepted database, confirm the runtime role’s setting with `SHOW TimeZone` on a fresh `sna12_app` connection. The result must be `UTC`. If this setting is missing, the approved database administrator applies `ALTER ROLE sna12_app IN DATABASE sna12_gateway SET TimeZone = 'UTC'` and verifies a new connection. From the integrated `api/` directory, using the approved migration-role environment and CA, run `npm run db:migrate:status`, `npm run db:migrate:deploy`, then `npm run db:migrate:status`. Confirm `20261209120000_session_recording_commands` is applied and the migration chain is current.
3. Install the approved tmpfiles rule from `gw-shell/examples/tmpfiles-gw-shell.conf`. Confirm `/var/lib/gw/recordings` has mode `2750`, owner `gwshell`, and group `gwapi`. Match `recordingDir` in `/etc/gw/gw-shell.json` and `GW_RECORDING_DIR` in the API environment. Confirm the shell can create files and the API service can read them. Stage the compiled API and its matching 18-file shell closure from `api/dist/`, preserving the established root-owned layout. Use the file list in `api/test/gw-shell-deploy.e2e-spec.ts`. Activate the matching API and shell releases together and restart `gw-api` through the accepted service procedure.
4. Confirm loopback API health, trusted Gateway HTTPS, authenticated client-IP forwarding, and public rejection of `/api/v1/internal/*`. Keep rollback readiness and use the accepted temporary test-user access window for the live smoke below.

### Real SSH smoke before releasing the Dashboard

1. From the approved workstation with the accepted CLI and pinned Gateway and target host keys, use `gw login` with a provisioned, enrolled test account. Run `gw connect web01 --reason "P3 recording smoke"` or use another Phase 2-accepted target. Verify the target identity, display a harmless unique text marker, and leave the connection open. An authorized viewer should see the correct user and target with fresh heartbeat telemetry. Confirm an out-of-scope account cannot start the same test session.
2. As an auditor, verify session access and a `403` on termination. As a senior, submit termination for the exact live session ID. Verify the real SSH connection closes, first-hop certificate revocation is published to the existing KRL, and the API returns `200` with `KILLED`, `termination_acknowledged`, `certificateRevoked: true` and `gateway_shell_reported_end`. Retry the same request and verify the original receipt. Use only the test certificate for a read-only KRL check and a rejected reconnect.
3. Open playback for the ended session as an authorized viewer. Confirm the harmless marker, verified recording digest, audited playback and a valid audit chain. Verify the command auditing unavailable state. For a second connection, let a deliberately short authorized deadline expire and confirm SSH closes and there is no administrative `KILLED` receipt. Apply the normal reconciliation margin to an owner-approved stale fixture if orphan evidence is needed.
4. Close the temporary test window, confirm the accepted user-SSH isolation state, and verify a fresh maintenance login. Record positive and negative outcomes against the exact deployed revisions.

### Dashboard cutover

Build the approved Dashboard revision with Node.js 24.23.0, `npm ci --ignore-scripts` and `npm run build` in `dashboard/`. Stage only `dashboard/dist/` as a versioned, read-only static release. Redirect `/dashboard` to `/dashboard/` and serve the built index and assets in the accepted Gateway HTTPS vhost. Keep `/api/v1/` same-origin through the existing loopback proxy, preserve bearer forwarding and authenticated proxy headers, and serve `frame-ancestors 'none'` for Dashboard pages. Run `nginx -t` before the approved reload. From the approved workstation, verify CA trust, login, overview, paginated live sessions, senior and auditor controls, playback, audit verification and sign-out or reload.

### Rollback

1. If the Dashboard fails, restore the prior static release pointer and Nginx configuration. Run `nginx -t`, reload under the recovery plan, and verify the existing HTTPS API.
2. If Phase 3 fails, retain or restore independent SSH isolation, then restore the previous API artifact, its matching shell closure and configuration. Restart through the accepted service procedure. Verify maintenance SSH and HTTPS health before reopening approved user access.
3. Keep the additive migration, recording evidence, accepted runtime UTC setting and current KRL. The previous API ignores the new schema fields. Database restoration or KRL recovery follows a separate owner-approved recovery plan.
