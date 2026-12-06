# Zero-Trust Gateway CLI

The Linux client needs Node.js 24 (see `.nvmrc`), `/usr/bin/ssh`, and `/usr/bin/ssh-keygen`. The local tests also need `openssl` and `script` (for a pseudo-terminal).

From `cli/`:

```sh
npm ci
npm run build
node dist/gw.js --help
```

The npm package exposes the executable as `gw` when installed. To use that name in your current shell after building, run `alias gw="node '$(pwd)/dist/gw.js'"` from `cli/`.

## Configure the client

Create `~/.config/gw` with mode `0700`. Create `~/.config/gw/config.yaml` with the HTTPS API origin, the Gateway SSH address, and absolute paths to the trust files. The HTTPS certificate must match the hostname in `apiUrl`. Obtain the HTTPS CA and the Gateway SSH host key from the lab owner over a trusted channel. The known-hosts entry must use the configured SSH hostname (or `[hostname]:port` for a non-default port). Keep all three files protected from modification by other users.

```yaml
apiUrl: https://gateway.example.test
caFile: /home/example/.config/gw/https-ca.pem
gatewayHost: gateway.example.test
gatewayPort: 22
knownHostsFile: /home/example/.config/gw/known_hosts
```

## Sign in and connect

```sh
gw login
gw connect db01 --reason "check slow queries"
```

`gw login` prompts on a terminal and hides the LDAP password and TOTP code. It stores the short-lived JWT, its expiry, and its API origin in `~/.config/gw/token` with mode `0600`. Configure MFA for the account before signing in.

`gw connect` looks up the target in the caller's authorized inventory and sends the reason and a new Ed25519 public key in one access request. After approval, it checks the returned certificate against the request ID, generated public key and first-hop certificate profile, then opens SSH to the Gateway. The Gateway verifies trust in the SSH user CA and opens the separate target connection. Client keys exist only in a private directory under `/tmp` and are removed on exit, errors and handled signals. A forced kill or power loss can leave that directory behind until temporary-file cleanup. Each attempt uses a new key.

| Exit | Meaning |
| --- | --- |
| 0 | Login saved, or the SSH session exited successfully |
| 2 | Login or access refused, the target is unavailable, or a usable login is required |
| 3 | The API reported pending approval |
| 4 | Input, configuration, network, certificate or SSH failure |

The current backend makes immediate RBAC decisions. Approval polling, step-up MFA, `servers`, `scp`, `request-sudo`, `requests`, `status`, `logout` and administration commands are tracked for later phases.

Run `npm test` for local checks using HTTPS fixtures, temporary OpenSSH user certificates and a simulated session. The live workstation-to-Gateway-to-target path is verified separately at Gate G.
