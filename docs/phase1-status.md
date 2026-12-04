# Phase 1 — Verified status and remaining work

**Date:** 3 December 2026. **Infrastructure baseline:** `57f930c7a478e208ee34c86ef5591f5935f9d215` on main. **Status:** Operational baseline ready for Phase 2; full automated provisioning is not complete.

## Acceptance evidence

| Area | Evidence | Scope |
|---|---|---|
| Lab | Six installed nodes, static IP plan, network tests | Existing lab |
| Vagrant | Six-node blueprint, Ruby syntax checked historically | CLI absent at Step 67; no `vagrant validate` or clean build proven |
| FreeIPA | Installation, Kerberos tickets, DNS tests | Manual bootstrap; IDP prep/package/DNS check mode ok=6 changed=0 at Step 69 |
| PostgreSQL | Live TLS/HBA/ACL/firewall, SCRAM, app role login | Existing IDP |
| SSH CA | Manual signing, explicit certificate accepted | All three targets; app issuance not implemented |
| SSH enforcement | Certificate accepted, raw key refused, password method unavailable; after reboot | All three targets |
| Firewall | Gateway-only TCP/22, direct access rejected, reboot persistence | All three targets; representative ss/tcpdump on web01 |
| Certmonger | Controlled reissue serial 0D, automatic reload, unchanged main PID/start time, Enforcing | Live served cert and TLS 1.3 SQL login verified |
| Ansible SSH hardening | Step 47 check mode and Step 48 real: ok=7 changed=0 failed=0 per target | Existing-state convergence only |
| Ansible PostgreSQL | Step 62B check mode and Step 63 real: ok=16 changed=0 failed=0 skipped=3 | Existing-state convergence; no mutation branch executed |
| Common/audit/firewall | Step 66 real: ok=10 changed=0 failed=0 per target; IDP common ok=4 changed=0 | Existing-state convergence; no live firewall apply |
| Git and CI | Exact pushed commit, CI #3 green in 40s; all ten playbooks and renewal script syntax checked locally | Syntax/public CA validation, not deployment |

## Outstanding work before final delivery

- Install/validate Vagrant and prove a clean build with no IP conflicts; complete `make lab && make deploy` as required in the reference.
- Automate initial FreeIPA realm, database/role and TLS certificate provisioning safely; handle fresh management access before hardening and secrets using the required design.
- Implement and verify safe changed-state SSH policy application and automatic rollback; db01/files01 baseline restore rehearsals are not a timer-triggered recovery test after a changed policy.
- Implement and test live firewall apply and rollback paths; current playbook stages config and optionally enables it at boot.
- Verify lifecycle role mutation paths, installed SELinux module content drift, backup restoration, scheduled expiry-triggered renewal and continuity of already-open connections during reload.
- Complete application access controls, recording, auditing, research and final validation in the remaining phases; review patch status and relevant network exposure.
- Apply the final port policy from the original reference section 4.2 (Gateway TCP/22 and TCP/443 from the administrator network, IDP LDAP 389/636 from Gateway, emergency TCP/2222 from admin-ws). See [IP plan](ip-plan.md) for current and planned state.

### Tracked reference requirements not yet implemented

These items come from the original reference (sections 4.1, 13 and 13.1). They are tracked here and are not implemented. A repository check on 4 December 2026 found none of them in Git; the current roles are `common`, `idp` and `postgresql`.

| Requirement | Reference | Current state |
|---|---|---|
| Target services: nginx on web01, MariaDB on db01, Samba or NFS on files01 | Sections 4.1, 13.1 | Not automated in the repository and not verified |
| Ansible `gateway` role (Node.js, Python, Redis, nginx + TLS, CA, sshd, systemd services) | Section 13.1 | Not present |
| Ansible `target` role (CA trust, principals, auditd, rsyslog, nftables, break-glass account) | Section 13.1 | Not present as a role; parts exist as separate target playbooks |
| Ansible `workstation` role (gw CLI build/install, trusted CA certificate) | Section 13.1 | Not present |
| `ansible/site.yml` with ordered orchestration (idp, gateway, targets, workstation) and `teardown.yml` | Sections 6, 13 | Not present |
| `Makefile` with `make lab`, `make deploy`, `make test`, `make experiments` | Sections 6, 13, 16 | Not present |
| Ansible Vault for LDAP and PostgreSQL secrets | Section 13 | Not used; secrets are entered interactively and kept out of Git |
| Ansible error handling with `block`/`rescue`/`always` | Section 13 | Not present |

The original reference p.33 lists the initial lab milestones; p.34 requires a fresh build in final delivery. Carrying gaps forward is a scheduling decision, not a waiver. Do not report a clean-room deployment, full rollback or end-to-end application access as complete.

## Next development gate

Review original architecture and DB schema, including migration privileges and runtime-role separation. Then implement Phase 2 in small verified features. The final Phase 2 target is an allowed `gw connect db01` flow and corresponding denied-access tests, not the later risk engine or session recording.
