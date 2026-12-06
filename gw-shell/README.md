# Gateway shell

The forced command of every Gateway user: it relays an interactive session
to one approved target over a **second, separate SSH connection**. The code
is TypeScript in [`api/src/gw-shell/`](../api/src/gw-shell/) (compiled with
the API, Node standard library only). This directory holds the launchers and
deployment examples. **Nothing here is deployed, and no real `sshd`
integration has been run** (Gate G).

## Two stages (privilege separation)

```
client ssh ──cert──▶ sshd ──ForceCommand──▶ /opt/gw/bin/gw-shell      (FRONT, user)
                                              │  validates SSH_ORIGINAL_COMMAND
                                              │  reads sshd's SSH_USER_AUTH file
                                              ▼  sudo -n -u gwshell
                                           /opt/gw/libexec/gw-session  (SESSION, gwshell)
                                              │  holds the service token
                                              │  makes a throw-away Ed25519 key
                                              ▼  POST /internal/grants/check  (loopback)
                                           API: verify + claim + sign hop-2 cert
                                              │
                                              ▼  ssh -tt (strict host key, cert only)
                                           target
```

- **Front** (the user's account): no secret, no network. It accepts exactly
  one server name as the command (no scp, sftp or arbitrary command), reads the
  certificate that `sshd` itself authenticated, and starts the session stage.
- **Session** (service account `gwshell`): the only holder of the internal
  service token and of the throw-away private key. The user cannot read either.
  It never touches the CA key or the CA agent; the API signs.

## Prerequisites (Gate G, not done)

| Item        | Detail                                                                                                                                                                                                                                                                                                                                                    |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Account     | `gwshell`: system user, no login shell, home `/var/empty`                                                                                                                                                                                                                                                                                                 |
| Files       | `/opt/gw/bin/gw-shell`, `/opt/gw/libexec/gw-session` (launchers here); the compiled files (standard library only, no `node_modules`) under `/opt/gw/lib/`, keeping the relative layout: `gw-shell/*.js`, `certificates/{certificate-profile,ssh-certificate,ssh-keygen,ssh-public-key}.js`, `sessions/{session-config,target-name}.js` (from `api/dist/`) |
| Config      | `/etc/gw/gw-shell.json` (root-owned, not group/other writable; defaults are in [`examples/`](examples/gw-shell.json))                                                                                                                                                                                                                                     |
| Token       | `/etc/gw/internal-token`: random secret, owned by `gwshell`, mode `0400`. The API gets only its SHA-256 as `GW_INTERNAL_TOKEN_SHA256` (hash the token **without** the trailing newline)                                                                                                                                                                   |
| API env     | `GW_INTERNAL_TOKEN_SHA256`, `GW_SESSION_SOURCE_ADDRESS=10.10.10.20` (the Gateway's address on the target network)                                                                                                                                                                                                                                         |
| sshd        | [`examples/sshd_config.d-gw.conf`](examples/sshd_config.d-gw.conf): `ExposeAuthInfo yes`, forced command and no forwarding **only for group `gw-users`**                                                                                                                                                                                                  |
| sudo        | [`examples/sudoers-gw-shell`](examples/sudoers-gw-shell): exactly one command, no arguments, three kept variables                                                                                                                                                                                                                                         |
| Host keys   | `/etc/gw/known_hosts` (root-owned): one line per target, key name = server name (`web01 ssh-ed25519 AAAA...`), collected over a trusted channel, never with a blind `ssh-keyscan`                                                                                                                                                                         |
| Targets     | local account `<user>` and `/etc/ssh/auth_principals/<user>` containing `hop2:<user>`. The Ansible principal `sna12-test` / account `snaadmin` is unchanged and unused here                                                                                                                                                                               |
| Runtime dir | `/run/gw-shell`, mode `0700`, owner `gwshell`                                                                                                                                                                                                                                                                                                             |
| Node        | `/usr/bin/node` (Node.js 24 LTS) on the Gateway                                                                                                                                                                                                                                                                                                           |
| Tools       | `/usr/bin/ssh`, `/usr/bin/ssh-keygen`, `/usr/bin/timeout` (coreutils): fixed paths, no `PATH` lookup. `/opt/gw` must be root-owned and not writable by the users (the sudo rule runs code from there as `gwshell`)                                                                                                                                        |

## Things to verify with the real `sshd` at Gate G

- `SSH_USER_AUTH` exists, is created by `sshd` as the user (mode 0600) at the
  path pattern accepted in `auth-info.ts`, and holds one `publickey` line with
  the **certificate** (not only the key). Otherwise the shell refuses (fail closed).
- `ForceCommand` and the certificate's `force-command` both start `gw-shell`.
- `sudo` keeps only `GW_TARGET`, `GW_USER_CERT`, `TERM` and sets `SUDO_USER`.
- A revoked or expired certificate never reaches the shell; scp, sftp and
  forwarding requests are refused; the Ansible maintenance path still works.
- Real second hop: host-key mismatch is refused, `source-address` is enforced
  by the target, `hop2:<user>` maps to the right account.
- Orphans on the real stack: kill the session stage (and, separately, the front
  stage) with `SIGKILL` during a live session and confirm that the ssh process
  to the target ends at the deadline plus the backstop; confirm that an
  `sshd` disconnect (`SIGHUP`) ends the whole chain (front stage, `sudo`,
  session stage, ssh) at once.
- `sudo` restrictions: a gateway user cannot run any other command or add
  arguments as `gwshell`, cannot read `/etc/gw/internal-token`, and a direct run
  of `/opt/gw/libexec/gw-session` as the user (forged `SUDO_USER`, forged
  `GW_USER_CERT`) cannot reach the API. With `use_pty` the relay still works.

## Known limitations

- No terminal resize on the second hop (needs a pty library: new dependency,
  decide together with session recording).
- No recording or command auditing yet.
- A revoked certificate does not end an already open session.
- If the session stage is killed with `SIGKILL` (not `SIGHUP`/`SIGTERM`), the
  session row stays `LIVE` and the throw-away key stays on disk; its
  certificate expires within two minutes and works only from the Gateway.
  The open ssh connection is ended by `timeout` at the authorized deadline
  plus 5 s (certificate expiry alone does not end an open connection), not
  immediately. There is no reaper for stale `LIVE` sessions yet.
- A certificate opens **one** session, ever. After a dropped connection the
  user requests access again.
