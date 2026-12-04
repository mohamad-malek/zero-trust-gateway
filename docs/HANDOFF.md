# Step 75B handoff — shared project context and documentation update

**Date:** 4 December 2026
**Prepared by:** Claude Code (implementation agent)
**Repository baseline:** `57f930c` on `main` (local `main` and the local `origin/main` ref match)
**Status of this step:** Eight documentation files are staged for owner review. They are **not committed or pushed**.

No credentials, private keys, passphrases or personal contact details are included in this report.

## 1. Scope of this step

- Merge the documentation and agent instruction files from the setup archive into the repository.
- Keep existing user changes.
- Put private reference material outside Git.
- Check the documentation against the real repository code and the recorded test evidence.
- Apply the corrections requested after the owner and ChatGPT reviewed the first handoff (section 5).

The following were **not** done: no application code or infrastructure changes, no VM connections, no SSH, firewall or database changes, no package installation, and no commit or push.

## 2. Project understanding

SNA-12 is a Zero-Trust Administrative Access Gateway. Administrators should not have direct, permanent SSH access to Linux servers. Instead, they log in to a central Gateway with their identity and MFA. The Gateway then checks their role and the risk of the request, and issues a short-lived SSH certificate. All sessions should be recorded and audited.

**Lab:** six VirtualBox VMs on `vboxnet1` (`10.10.10.0/24`), controlled from a Zorin OS host with Ansible.

| Node | IP | Role |
|---|---|---|
| admin-ws | 10.10.10.10 | Administrator workstation |
| gateway | 10.10.10.20 | OpenSSH user CA, management transit, future API/gw-shell/dashboard |
| idp | 10.10.10.30 | FreeIPA (LDAP, Kerberos, DNS, X.509 CA) and PostgreSQL 16 |
| web01 / db01 / files01 | .101 / .102 / .103 | Protected targets |

**Agreed stack:**

- NestJS/TypeScript and Prisma/PostgreSQL.
- FreeIPA/LDAP, with TOTP + JWT.
- OpenSSH certificates.
- React/Vite for the dashboard.
- Python/FastAPI for the risk engine.
- CLI: Go + Cobra (reference primary choice). Node + Commander is an allowed alternative; the final choice is reviewed before CLI work.
- Automation: Ansible, Bash, Vagrant and GitHub Actions.

**Key security decisions (ADR-001 to ADR-012):**

- There are two separate CAs. The passphrase-protected Ed25519 SSH user CA on Gateway signs SSH certificates. The FreeIPA X.509 CA signs the PostgreSQL TLS certificate.
- Targets accept new TCP/22 connections only from Gateway (nftables). SSH login uses certificates only.
- Ansible manages the targets with a short-lived certificate through a Gateway ProxyCommand. IDP keeps a separate management key path.
- PostgreSQL uses TLS with `verify-full`, SCRAM-SHA-256 and a restricted `sna12_app` role. Only Gateway can reach TCP/5432.
- Certmonger reloads PostgreSQL after a certificate renewal. SELinux stays Enforcing; a narrow local CIL rule allows only this reload.

**Phase plan (original reference, 8 phases):** 1 Infrastructure (operational baseline verified), 2 Core Access Flow (next), 3 Recording & Auditing, 4 Dashboard, 5 Risk Engine & remaining features, 6 Research & Experiments, 7 Fault Injection, 8 Testing & Final Delivery (requires a clean `make lab && make deploy` rebuild).

**Phase 2 target (reference p. 33):**

- NestJS, Prisma schema and seed.
- LDAP login with TOTP and JWT.
- RBAC-only `POST /access/requests`.
- Certificate signing and revocation.
- A simple gw-shell without recording.
- CLI `login`/`connect`.
- Milestone: an allowed `gw connect db01`, plus tests for denied access.

**Team workflow:**

- ChatGPT writes specifications, reviews pushed code and tracks progress.
- Claude Code implements and tests approved tasks.
- Codex reviews sensitive code independently.
- The project owner approves decisions, commits and pushes.

## 3. Files staged for review

| File | Change |
|---|---|
| `README.md` | Replaced with the updated overview; CLI row added to the stack table |
| `docs/ip-plan.md` | Replaced; current verified ports separated from planned final ports (reference section 4.2) |
| `docs/architecture-decisions.md` | ADR-003 updated, ADR-006 to ADR-012 added, CLI technology added to open Phase 2 decisions |
| `AGENTS.md` | New shared AI agent rules; CLI technology note added |
| `CLAUDE.md` | New (`@AGENTS.md` import) |
| `docs/PROJECT-CHECKPOINT.md` | New concise repository checkpoint, updated for Step 75B |
| `docs/phase1-status.md` | New acceptance evidence and remaining work; tracked reference requirements added |
| `docs/HANDOFF.md` | New (this report) |

**Outside Git:** `~/sna12-project-reference/` (mode 0700) holds:

- the original project reference PDF;
- the cumulative checkpoint;
- the Phase 1 Technical Study Report;
- six professor requirement screenshots.

All 9 files passed a SHA-256 check against the archive. The folder did not exist before, so no files were overwritten.

## 4. Backup location

`~/sna12-backups/step75b-docs-20261204-115617/` contains:

- the pre-merge `README.md`, `docs/architecture-decisions.md` and `docs/ip-plan.md`;
- `uncommitted-changes.diff`, the earlier local ADR edit;
- `HEAD-commit.txt`.

## 5. Corrections after review (second pass)

1. **Accidental character:** the standalone Arabic character in `docs/architecture-decisions.md` and the extra blank line it left were removed. Before the CLI note was added, the file was byte-identical to the archive version.
2. **Port requirements:** `docs/ip-plan.md` now has two separate tables:
   - **Current verified configuration:** target TCP/22 from Gateway, IDP 5432 from Gateway, and DNS 53 from the lab network.
   - **Planned final port requirements (reference section 4.2):**
     - Gateway TCP/22 and TCP/443, from the administrator network only.
     - IDP LDAP 389/636, from Gateway.
     - Emergency TCP/2222, from admin-ws only.
   - A list of points to review before the final policy is applied.
3. **CLI technology:** Go + Cobra is documented as the reference primary choice, and Node + Commander as an allowed alternative. The final choice will be reviewed before CLI implementation. This is recorded in README, AGENTS.md and the ADR open decisions.
4. **Tracked requirements:** `docs/phase1-status.md` now has a table of reference items that are not implemented yet:
   - target services (nginx, MariaDB, Samba or NFS);
   - the `gateway`, `target` and `workstation` roles;
   - `site.yml` and `teardown.yml`;
   - the `Makefile`;
   - Ansible Vault;
   - `block`/`rescue` error handling.

   A repository check found none of these files in Git.
5. **Checkpoint and handoff:** both were updated to show the actual Step 75B state.

## 6. Verification results (actual, this session)

**Archive safety:**

- 16 entries, all regular files under `repo/` or `reference/`.
- No absolute paths, no `..`, no symlinks, and the CRC check passed.
- The archive was extracted into an isolated staging folder first.

**Documentation checked against the repository code** (all matched):

- 10 playbooks exist.
- `targets-nftables.yml` has input/forward policy drop and allows TCP/22 only from `10.10.10.20` on `enp0s8`.
- `targets-ssh-hardening.yml` manages `00-sna12-cert-only.conf`, uses `serial: 1` and `any_errors_fatal`, and checks the effective `sshd -T` settings.
- The principal `sna12-test` is mapped to `snaadmin`.
- `group_vars/targets.yml` uses a ProxyCommand through Gateway, a CertificateFile and disabled multiplexing.
- PostgreSQL role:
  - RPM version guard;
  - TLS paths under `/etc/pki/tls/`;
  - `listen_addresses`;
  - the `hostssl … 10.10.10.20/32 scram-sha-256` HBA line;
  - the Gateway-only firewalld rule on 5432.
- `tls-lifecycle.yml` contains 7 tasks, and the CIL rule matches ADR-011.
- The IDP role allows DNS from `10.10.10.0/24`.
- The CI workflow runs a syntax check of every playbook and validates the CA public key.
- `scripts/renew-ansible-cert.sh` has Git mode 100755.
- The Vagrantfile is a six-node blueprint with autostart controlled by `SNA12_CREATE_VMS=1`.
- The SSH CA public key fingerprint matches the documented value.
- No repository file references ports 443, 389, 636 or 2222, which matches the "planned" status in the IP plan.

**Local checks:**

- `bash -n scripts/renew-ansible-cert.sh`: passed.
- A secret-pattern scan of the eight Markdown files found nothing.
- All relative Markdown links point to existing files.
- `git diff --cached --check` reported no whitespace errors.

**Not re-run in this session:**

- `ansible-playbook --syntax-check`, `ruby -c Vagrantfile` and a YAML parse could not run, because those tools are not available inside the editor sandbox and installation was not allowed.
- The code has not changed since `57f930c`. The historical evidence still stands: Step 69 syntax checks, and CI #3 green according to the user's screenshot (not re-checked here; no network calls were made).

**Historical evidence (not re-tested here):** runtime claims (SSH, firewall, TLS, Certmonger, Ansible convergence) come from the recorded Step 41–74 evidence. No VM was contacted.

**Reference reading:**

- The PDF could not be rendered because `poppler-utils` is missing, so its text was extracted with a read-only standard-library script.
- English tables, code, schema, API, port and plan sections are readable. Some Arabic prose came out scrambled.
- All 40 pages were reviewed.

## 7. Remaining concerns

1. **Administrator network:** the exact source range for the "administrator network" in the final port policy is not defined.
2. **IDP management access:** the final IDP port list does not include SSH. A safe management and recovery path must be agreed before IDP access is restricted.
3. **Gateway firewall:** Gateway has no firewall policy configured or verified by the repository automation.
4. **Kerberos ports:** they are not listed in reference section 4.2. Review them if the application needs Kerberos.
5. **Ansible checks:** syntax checks were not re-run in this environment (see section 6).
6. **Professor's mandatory requirements:** these remain for later phases:
   - CLI, web dashboard, REST API, structured logging, configuration files, automated tests, and install/uninstall procedures;
   - Linux command and Bash feature coverage;
   - a research component with at least two baselines;
   - at least five failure scenarios.
7. **Deadline:** the private checkpoint records a discussed deadline of 10 December 2026. Phase 2 has not started.

## 8. Current project status

- **Phase 1:** the operational lab baseline is verified (commit `57f930c`). The following are not complete:
  - fresh provisioning;
  - initial FreeIPA and database bootstrap automation;
  - safe changed-state SSH and firewall automation with rollback;
  - TLS lifecycle edge cases;
  - the tracked reference items in `docs/phase1-status.md`.
- **Phase 2:** not started. No application code exists in the repository.
- **This step:** eight documentation files are staged. They are not committed.

## 9. Proposed next actions (need approval)

1. The owner reviews the staged diff (`git diff --cached`), then commits and pushes. Then check CI for the new commit.
2. Review the original architecture and DB schema with the owner before the first Phase 2 task. Include:
   - Prisma migration ownership versus the restricted `sna12_app` role;
   - the final CLI technology.
