# Gateway shell

The forced command of every Gateway user: it relays an interactive session
to one approved target over a **second, separate SSH connection**. The code
is TypeScript in [`api/src/gw-shell/`](../api/src/gw-shell/) (compiled with
the API, Node standard library only). This directory holds the launchers and
deployment examples. **Nothing here is deployed** (Gate G). One real-`sshd`
check was run on the Gateway before the session record was written (see
[Authentication provenance](#authentication-provenance)); the shell itself
has not run against it.

## Two stages (privilege separation)

```
client ssh ──cert──▶ sshd ──PAM session hook (root)──▶ /run/gw-auth/<audit session id>
                       │
                       └────ForceCommand──▶ /opt/gw/bin/gw-shell      (FRONT, user)
                                              │  validates SSH_ORIGINAL_COMMAND
                                              │  reads sshd's SSH_USER_AUTH file
                                              ▼  sudo -n -u gwshell
                                           /opt/gw/libexec/gw-session  (SESSION, gwshell)
                                              │  checks the certificate against the record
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
  certificate from `sshd`'s `SSH_USER_AUTH` file, and starts the session stage.
  Nothing it passes on is trusted as proof.
- **Session** (service account `gwshell`): the only holder of the internal
  service token and of the throw-away private key. The user cannot read either.
  It never touches the CA key or the CA agent; the API signs.

## Authentication provenance

The account may run `gw-session` through `sudo` itself, with any
`GW_USER_CERT`, and a certificate is public. `SSH_USER_AUTH` is a file of the
same account. Neither proves possession of the private key. So:

1. `sshd` verifies the certificate and the key, then opens the PAM session.
2. The hook `gw-auth-record` (root, gateway users only) writes
   `/run/gw-auth/<audit session id>`: the session ID, login UID, account and
   the certificate from `sshd`'s `SSH_AUTH_INFO_0`. Mode `0440 root:gwshell`.
3. `gw-session` reads **its own** `/proc/self/sessionid` and `loginuid` (set
   by the kernel at login, inherited through `sudo`, not changeable by the
   user) and requires a record that matches them, `SUDO_USER`, `SUDO_UID` and
   `GW_USER_CERT` exactly. Otherwise it stops before reading the token, calling
   the API or starting `ssh`.

Record rules: created atomically, never overwritten; identical repeated hook
calls keep the first record; a different or unusable call rejects the session
until it is closed; removed at PAM session close; accepted for at most 60 s
after it was written (so a record whose close was missed does not stay
usable, and a second channel on a connection older than that is refused).
Wrong owner or mode, a link, a non-file or an unsafe directory are refused.

**Trust boundary.** The record binds to the **login session**, not to one
process. Any process in an authenticated gateway session can use that
session's certificate (only that one, within 60 s, for one gateway session,
and for the target its grant allows). `ForceCommand` is what limits which
processes exist there. A process of the same account in another session
(another SSH login, cron, a user service, `su`) has a different or no record.
The design trusts root, `sshd`, the PAM stack, the kernel audit IDs and the
files under `/opt/gw`. It depends on:

- `/etc/ssh/sshd_config` with `UsePAM yes` and `ExposeAuthInfo yes` for `gw-users`;
- an sshd PAM stack that passes `tools/check-sshd-pam`: no user environment
  file (`user_readenv=0`), trusted `pam_env` sources, and the hook line
  directly after `pam_loginuid.so`
  ([Deploying the PAM change](#deploying-the-pam-change));
- gateway accounts whose home directory they **cannot write** (no
  `~/.pam_environment`, no `~/.ssh`);
- membership of `gw-users` for every account that has the `sudo` rule.

**Evidence so far** (owner-run spike on the Gateway, temporary account,
rolled back): with and without a terminal, the PAM hook (root), the forced
command and `sudo` saw the same audit session ID, the certificate in
`SSH_AUTH_INFO_0` matched the `SSH_USER_AUTH` file, and the hook ran twice per
session with identical data. **Still to verify on the real stack:** the login
UID, the hook position after `pam_loginuid`, removal at logout, the PAM
environment of the hook, and every refusal below.

## Deploying the PAM change

**Risk.** `pam_exec` starts the hook as root with the PAM environment, and the
shell (with the dynamic loader) reads it before `env -i` runs, at
`open_session` and at `close_session`. The launcher runs for **every** SSH
account, not only gateway users. So nothing a user controls may ever be in
that environment while a hook line exists.

**[`tools/check-sshd-pam`](tools/check-sshd-pam)** (read-only) is written for
this Gateway (Ubuntu 24.04), not for PAM in general. It accepts only plain
lines with reviewed modules in `sshd` and the four `common-*` files, no
`/etc/pam.d/other` fallback, `pam_env` only in `sshd` with `user_readenv=0`
and no other sources than `/etc/security/pam_env.conf` (no active entry),
`/etc/environment` and `/etc/default/locale` (PATH and locale only), all
root-owned and not writable by others. In those paths only a file name may be
a symbolic link, never a directory. Anything else fails. A failure means
the configuration must be reviewed, not that the check should be loosened.

**[`tools/gw-pam`](tools/gw-pam)** makes the change as one transaction:

- one root-owned lock serializes `activate`, `commit`, `rollback` and the
  timer; `/var/lib/gw-pam/state` records where it is;
- only `/etc/pam.d/sshd` changes, by **one rename**: `user_readenv=0` and the
  hook line arrive together and leave together;
- `activate` checks the prepared file under the lock, arms the 10-minute
  rollback, installs, and checks what is installed;
- the old settings are never restored while any hook line would remain; a
  failed restore leaves the safe version (state `failed`).

**Existing connections.** Linux-PAM reads a service's configuration once per
connection. A connection opened before `activate` has no hook. One opened
while the change was active keeps the hook and `user_readenv=0` for its whole
life, also after a rollback. No connection mixes the two. This holds for every
account and is one of the live checks below.

Each step needs approval. Install both tools root-owned in `/opt/gw/tools`
(`0755`), and the launchers first. Keep the VM console and a second root shell
open. `DenyGroups gw-users` stays in place.

1. **Preflight (read-only):** `/opt/gw/tools/check-sshd-pam`. On the stock
   stack only the `pam_env` lines may fail; anything else stops here. Confirm
   that no maintenance login depends on a `~/.pam_environment`.
2. `sudo /opt/gw/tools/gw-pam activate`
3. Open a **new** maintenance login. Then, within 10 minutes:
   `sudo /opt/gw/tools/gw-pam commit`.
4. Undo at any time: `sudo /opt/gw/tools/gw-pam rollback`. Without a commit the
   timer does it. The timer does not survive a reboot: after one, run `commit`
   or `rollback` (the installed state is the safe one meanwhile).

PAM reads its files at each new login, so `sshd` needs no reload.

**If a rollback fails** (state `failed`), nothing unsafe was restored. Use the
VM console, whose login does not use the sshd PAM stack. First
`sudo grep -R gw-auth-record /etc/pam.d`: remove any line in another file.
Then run `gw-pam rollback` again. Last resort, restoring the saved file by one
rename (it has no hook line):

```sh
sudo cp /var/lib/gw-pam/sshd.orig /etc/pam.d/sshd.gw-new &&
  sudo chmod 644 /etc/pam.d/sshd.gw-new &&
  sudo mv -T /etc/pam.d/sshd.gw-new /etc/pam.d/sshd
```

Run the check again after package upgrades that touch PAM.

## Prerequisites (Gate G, not done)

| Item         | Detail                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Accounts     | `gwshell`: system user, no login shell, home `/var/empty`. Gateway users: members of `gw-users`, shell `/bin/sh` (a forced command needs one), locked password, home they cannot write (`/var/empty`)                                                                                                                                                                                                           |
| Files        | `/opt/gw/bin/gw-shell`, `/opt/gw/libexec/gw-session`, `/opt/gw/libexec/gw-auth-record` (launchers here, root-owned, `0755`); the compiled files (standard library only, no `node_modules`) under `/opt/gw/lib/`, keeping the relative layout: `gw-shell/*.js`, `certificates/{certificate-profile,ssh-certificate,ssh-keygen,ssh-public-key}.js`, `sessions/{session-config,target-name}.js` (from `api/dist/`) |
| Config       | `/etc/gw/gw-shell.json` (root-owned, not group/other writable; defaults are in [`examples/`](examples/gw-shell.json))                                                                                                                                                                                                                                                                                           |
| Token        | `/etc/gw/internal-token`: random secret, owned by `gwshell`, mode `0400`. The API gets only its SHA-256 as `GW_INTERNAL_TOKEN_SHA256` (hash the token **without** the trailing newline)                                                                                                                                                                                                                         |
| API env      | `GW_INTERNAL_TOKEN_SHA256`, `GW_SESSION_SOURCE_ADDRESS=10.10.10.20` (the Gateway's address on the target network)                                                                                                                                                                                                                                                                                               |
| sshd         | [`examples/sshd_config.d-gw.conf`](examples/sshd_config.d-gw.conf): CA, KRL, `ExposeAuthInfo yes`, forced command and no forwarding, all **only for group `gw-users`**                                                                                                                                                                                                                                          |
| KRL          | `/etc/gw/krl/revoked_keys`, writable by the API service user, named by both `SSH_KRL_FILE` and `RevokedKeys`. It already exists on the Gateway: do **not** create, replace or reset it                                                                                                                                                                                                                          |
| PAM          | one change to `/etc/pam.d/sshd`, made with `tools/gw-pam` and verified by `tools/check-sshd-pam`, both installed root-owned in `/opt/gw/tools` ([steps](#deploying-the-pam-change); example line in [`examples/pam-sshd-gw.conf`](examples/pam-sshd-gw.conf))                                                                                                                                                   |
| sudo         | [`examples/sudoers-gw-shell`](examples/sudoers-gw-shell): exactly one command, no arguments, three kept variables                                                                                                                                                                                                                                                                                               |
| Host keys    | `/etc/gw/known_hosts` (root-owned): one line per target, key name = server name (`web01 ssh-ed25519 AAAA...`), collected over a trusted channel, never with a blind `ssh-keyscan`                                                                                                                                                                                                                               |
| Targets      | local account `<user>` and `/etc/ssh/auth_principals/<user>` containing `hop2:<user>`. The Ansible principal `sna12-test` / account `snaadmin` is unchanged and unused here                                                                                                                                                                                                                                     |
| Runtime dirs | [`examples/tmpfiles-gw-shell.conf`](examples/tmpfiles-gw-shell.conf): `/run/gw-shell` `0700 gwshell`; `/run/gw-auth` `2750 root:gwshell`                                                                                                                                                                                                                                                                        |
| Node         | `/opt/gw/node/bin/node` (Node.js 24 LTS), root-owned                                                                                                                                                                                                                                                                                                                                                            |
| Tools        | `/usr/bin/ssh`, `/usr/bin/ssh-keygen`, `/usr/bin/timeout` (coreutils), `/usr/bin/id`: fixed paths. `/opt/gw` must be root-owned and not writable by the users (`sudo` and PAM run code from there)                                                                                                                                                                                                              |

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
  of `/opt/gw/libexec/gw-session` without `sudo` cannot reach the API. With
  `use_pty` the relay still works.
- Provenance: `sudo -u gwshell /opt/gw/libexec/gw-session` outside the user's
  own SSH login, with a **real, unused certificate**, is refused and the API
  logs no grant check; the same with a certificate other than the session's;
  a forged `SSH_USER_AUTH`; the record exists during a login and is gone after
  logout; users cannot list, read or write `/run/gw-auth`; a maintenance
  login creates no record and still works with the hook broken.
- PAM environment: with a throw-away account that has a `~/.pam_environment`
  marker variable, and a temporary logging `pam_exec` line recording only
  variable **names**, the marker is absent at `open_session` and
  `close_session`; a client-sent `LC_*` variable is absent too.
- PAM transaction: the timer rolls back without a commit; a connection opened
  before `activate` runs no hook; one opened while active still runs it safely
  at logout after a rollback.

### Result of this list on the real stack (lab acceptance, 2026-12-09)

Details, run ids and the recorded limitations are in
[the project checkpoint](../docs/PROJECT-CHECKPOINT.md) (section
"Gate G final result").

- Verified live: certificate login with the forced command; provenance records
  (refused without a record, with another certificate, with a forged
  `SSH_USER_AUTH`, stale or conflicting records); scp, sftp, forwarding and
  arbitrary commands refused; revoked certificates refused by `sshd`; the second
  hop (host-key mismatch refused, `source-address` enforced by the target,
  `hop2:<user>` mapping, one session per certificate, wrong target refused);
  disconnect handling (the whole chain ended at once on a client disconnect, and
  the `ssh` to the target ended within the deadline after the front stage or
  the session stage was killed with `SIGKILL`).
- Verified only in part: the orphan tests did not run a long command on the
  target (`sleep`) because the test script ended each session before it could be
  typed; the Gateway-side process chain and its bounds were proven.
- Not exercised live: the KRL recovery case with an unknown `COMMIT` (covered by
  the database tests only).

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
