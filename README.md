# SNA-12 — Zero-Trust Administrative Access Gateway

A security-focused Linux administrative access gateway for identity verification, role-based authorization, temporary SSH access and auditable sessions.

**Status (5 December 2026):** Phase 1 operational laboratory baseline verified. Application development has started: the API foundation (liveness endpoint, configuration validation, tests and API CI) is implemented and under review; it is not yet merged or verified in CI. The full Zero-Trust application and clean automated deployment are not yet complete.

## Project objectives

The intended system centralizes administrative access and provides LDAP authentication, TOTP MFA, RBAC, short-lived SSH certificates, contextual risk assessment, session recording, command auditing, controlled file transfers, temporary privilege elevation, approvals, emergency access and session termination. Infrastructure automation and security testing support these capabilities.

## Laboratory architecture

The Zorin OS host runs VirtualBox and acts as the Ansible controller. Six virtual machines share a static host-only network (`vboxnet1`, `10.10.10.0/24`); a separate NAT adapter provides outbound package access. Host-only networking is not a security boundary by itself.

| Machine | IP | OS | Purpose |
|---|---|---|---|
| admin-ws | 10.10.10.10 | Ubuntu Desktop 24.04 | Administrator workstation |
| gateway | 10.10.10.20 | Ubuntu Server 24.04 | Gateway and OpenSSH user CA; future application runtime |
| idp | 10.10.10.30 | Rocky Linux 9.9 | FreeIPA, integrated DNS, Kerberos, PostgreSQL 16 |
| web01 | 10.10.10.101 | Ubuntu Server 24.04 | Web target |
| db01 | 10.10.10.102 | Ubuntu Server 24.04 | Database target (not the gateway application database) |
| files01 | 10.10.10.103 | Ubuntu Server 24.04 | File target |

```text
Intended application flow (Phase 2 onward):
  admin-ws --> Gateway API / gw-shell --> protected targets
                    |--> IDP (FreeIPA + PostgreSQL)
Verified infrastructure management path (Phase 1):
  Zorin / Ansible --> Gateway --> targets (SSH certificates)
  Zorin / Ansible --> IDP (separate management SSH key)
```

The Gateway-only network restriction and certificate-only target SSH policy are already enforced in the current lab. The application authentication and authorization flow is still planned.

## Technology stack

| Layer | Technologies | Status |
|---|---|---|
| Infrastructure | VirtualBox, Ubuntu, Rocky Linux | Operational |
| Automation | Ansible, Bash, Vagrant, GitHub Actions | Existing lab tested; fresh provisioning incomplete |
| Identity | FreeIPA, LDAP, Kerberos, DNS | Infrastructure verified; app integration pending |
| Database | PostgreSQL 16, Prisma | PostgreSQL TLS verified; Prisma schema pending |
| Backend | NestJS 11, TypeScript, Node.js 24 LTS; JWT, TOTP MFA | API foundation implemented (under review); authentication planned |
| Security | OpenSSH CA, nftables, firewalld, auditd, SELinux | Baseline verified; application-level controls pending |
| Frontend | React, Vite | Planned |
| CLI (`gw`) | Go + Cobra (reference primary choice); Node + Commander is an allowed alternative | Planned; final choice reviewed before CLI implementation |
| Risk engine | Python, FastAPI | Planned |

## Verified Phase 1 baseline

- Six VMs, static IPs and internal connectivity.
- FreeIPA realm `AEGIS.TEST`, domain `aegis.test`, DNS and Kerberos tests.
- PostgreSQL 16 on IDP: gateway-only remote TLS access, SCRAM-SHA-256, restricted application login `sna12_app`, database `sna12_gateway`.
- Separate OpenSSH user CA on Gateway; short-lived certificates and certificate-only authentication on all three targets.
- Gateway-only target TCP/22 firewall, positive/negative SSH tests and reboot persistence; representative `ss` and `tcpdump` evidence on web01.
- Certmonger controlled TLS reissuance and automatic PostgreSQL reload after a narrow SELinux policy fix, verified using the served certificate and a TLS 1.3 database login.
- Ansible existing-state convergence on targets and IDP (see detailed status for exact scope); all ten playbooks passed syntax checks.
- Infrastructure baseline commit `57f930c` pushed to main; GitHub Actions `Phase 1 - Ansible CI #3` succeeded.

See [Phase 1 status and limitations](docs/phase1-status.md) for test scope and outstanding work.

## Working with the existing lab

These examples are for the already provisioned lab, not a fresh installation. Run from the Zorin host in the repository root, with the relevant VMs running. No new VM creation is needed.

```bash
# Inspect local playbook syntax (no remote connection).
ansible-playbook ansible/playbooks/targets-ssh-hardening.yml --syntax-check

# Renew the existing short-lived management certificate when expired.
# Requires the existing Gateway management key, sudo password and CA passphrase.
./scripts/renew-ansible-cert.sh

# Test Ansible connectivity over the established certificate path.
ansible targets -m ansible.builtin.ping
```

For a per-host dry run, use `ansible-playbook ansible/playbooks/common.yml --limit web01 -K --check --diff`. Targets have different sudo passwords; use individual host limits. IDP has its own direct management path. Do not put passwords or private keys in Git. Do not apply changed-state SSH/firewall configurations without a recovery plan. Do not run `vagrant up` alongside the existing same-IP VMs. Vagrant CLI was absent at the last check.

## Repository structure

```text
zt-gateway/
  .github/workflows/phase1-ansible.yml
  .github/workflows/api-ci.yml
  api/                  # NestJS REST API (see api/README.md)
  ansible.cfg
  ansible/
    inventory.ini
    group_vars/targets.yml
    files/
    playbooks/
    roles/
  scripts/renew-ansible-cert.sh
  docs/
  Vagrantfile
  README.md
  AGENTS.md
  CLAUDE.md
```

Application directories will be added as the relevant phases are implemented. The original project reference governs their design.

## Roadmap

| Phase | Scope | State |
|---|---|---|
| 1 | Infrastructure & Foundation | Operational baseline verified; automation gaps retained |
| 2 | Core Access Flow | In progress: API foundation under review |
| 3 | Recording & Auditing | Planned |
| 4 | Dashboard | Planned |
| 5 | Risk Engine & Remaining Features | Planned |
| 6 | Research & Experiments | Planned |
| 7 | Fault Injection | Planned |
| 8 | Testing & Final Delivery | Planned; clean rebuild required |

## Documentation

- [API: commands, tests, security controls and limitations](api/README.md)
- [Architecture decision records](docs/architecture-decisions.md)
- [Lab network and IP plan](docs/ip-plan.md)
- [Phase 1 status and limitations](docs/phase1-status.md)
- [Current project checkpoint](docs/PROJECT-CHECKPOINT.md)
- [Shared AI-assisted development rules](AGENTS.md)

Academic reference: SNA-12 Zero-Trust Administrative Access Gateway — Complete Project Reference. Keep the original requirements and private study materials available locally; do not publish private source transcripts or credentials.
