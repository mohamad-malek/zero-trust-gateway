# SNA-12 — Zero-Trust Administrative Access Gateway

A security-focused Linux administrative access gateway designed to enforce identity verification, role-based authorization, contextual risk assessment, and auditable SSH sessions.

**Project Status:** Under active development — Phase 1 of 8: Infrastructure & Foundation.

## 1. Project Overview

SNA-12 aims to replace unrestricted direct administrative SSH access with a centralized Zero-Trust Administrative Access Gateway.

In the intended architecture, administrators request access through the gateway. The gateway evaluates their identity, permissions, and contextual risk before granting controlled, temporary access to protected servers.

The project is being developed and tested in a virtualized Linux laboratory.

**Important:** The complete Zero-Trust access workflow is not yet implemented. Current work focuses on the laboratory infrastructure, automation, and security foundations.

## 2. Project Objectives

The planned security capabilities include:

- Centralized authentication and multi-factor authentication (MFA)
- Short-lived SSH certificates
- Role-based access control (RBAC)
- Context-aware risk assessment
- Session recording and command auditing
- Controlled file transfers
- Temporary privilege elevation
- Approval workflows
- Emergency access and session termination
- Automated infrastructure deployment and security testing

## 3. Laboratory Architecture

The laboratory runs on a Zorin OS host using Oracle VirtualBox.

Zorin OS serves as the development environment and Ansible Control Node.

### Virtual Machines

| Machine | Internal IP | Operating System | Purpose |
|---|---|---|---|
| `admin-ws` | `10.10.10.10` | Ubuntu Desktop 24.04 | Administrator workstation |
| `gateway` | `10.10.10.20` | Ubuntu Server 24.04 | Zero-Trust administrative access gateway |
| `idp` | `10.10.10.30` | Rocky Linux 9.9 | Identity provider and supporting services |
| `web01` | `10.10.10.101` | Ubuntu Server 24.04 | Web target server |
| `db01` | `10.10.10.102` | Ubuntu Server 24.04 | Database target server |
| `files01` | `10.10.10.103` | Ubuntu Server 24.04 | File target server |

### Planned Administrative Access Path

```text
Administrator
     |
     v
admin-ws (10.10.10.10)
     |
     v
Zero-Trust Gateway (10.10.10.20)
     |
     +----> web01   (10.10.10.101)
     |
     +----> db01    (10.10.10.102)
     |
     +----> files01 (10.10.10.103)
```

The gateway will eventually enforce authentication, authorization, and controlled SSH access.

**Current limitation:** Direct SSH access from the Zorin host to the target servers is temporarily available for Ansible provisioning. Gateway-only SSH enforcement is not yet configured.

## 4. Network Configuration

The laboratory uses two VirtualBox network adapters per virtual machine:

| Adapter | Network | Purpose |
|---|---|---|
| Adapter 1 | NAT | Internet access for updates and package installation |
| Adapter 2 | Host-only (`vboxnet1`) | Internal laboratory communication |

Host-only configuration:

- Internal subnet: `10.10.10.0/24`
- Zorin host address: `10.10.10.1`
- Subnet mask: `255.255.255.0`
- Host-only DHCP: Disabled
- Virtual machine addressing: Static IPv4

The Host-only network provides a dedicated laboratory communication segment but does not independently enforce Zero-Trust restrictions.

Detailed configuration and connectivity results are documented in [Lab Network and IP Addressing Plan](docs/ip-plan.md).

## 5. Technology Stack

| Component | Technologies |
|---|---|
| Infrastructure | VirtualBox, Ubuntu Linux, Rocky Linux, Ansible, Vagrant |
| Backend | NestJS, TypeScript |
| Frontend | React, Vite |
| Database | PostgreSQL, Prisma |
| Identity | FreeIPA/LDAP, TOTP MFA |
| Risk Engine | Python, FastAPI |
| Security | OpenSSH Certificates, nftables, auditd |
| Automation | Bash, GitHub Actions |

These technologies represent the intended project stack. **Not all components have been deployed or configured yet.**

## 6. Current Implementation Progress

The Identity Provider VM runs Rocky Linux 9.9 at
`10.10.10.30`.

Completed and verified:

- SSH key authentication from the Zorin host.
- Ansible connectivity and sudo access.
- FQDN: `idp.aegis.test`.
- Local hostname resolution to `10.10.10.30`.
- Common Ansible role execution on Rocky Linux.
- Chrony time synchronization.
- RAM increased to 4096 MB for FreeIPA deployment.
- FreeIPA packages confirmed available in Rocky Linux repositories.

Planned identity configuration:

- DNS domain: `aegis.test`
- Kerberos realm: `AEGIS.TEST`
- FreeIPA with integrated DNS
- Centralized identity and authentication testing

FreeIPA and integrated DNS have not been installed yet.

### Phase 1/8 — Infrastructure & Foundation

**Status: In Progress**

### Completed and Verified

- [x] Created the GitHub repository and initial project structure.
- [x] Installed and configured all six virtual machines.
- [x] Configured the `vboxnet1` Host-only network.
- [x] Assigned static internal IPv4 addresses.
- [x] Verified internal network connectivity between the gateway and laboratory machines.
- [x] Installed Ansible on the Zorin OS host.
- [x] Created a dedicated Ed25519 SSH key pair for initial Ansible management.
- [x] Configured SSH public-key authentication on `web01`, `db01`, and `files01`.
- [x] Created the initial Ansible inventory.
- [x] Verified Ansible connectivity to all three target servers using `ansible.builtin.ping`.
- [x] Created and executed the first Ansible Playbook for `auditd`.
- [x] Verified that `auditd` is active and enabled on all three targets.
- [x] Tested Playbook idempotency on `files01`.

### Remaining Phase 1 Work

- [ ] Implement reusable Ansible roles for common server configuration.
- [ ] Configure identity provider services, including FreeIPA/LDAP and PostgreSQL.
- [ ] Generate and configure the SSH Certificate Authority.
- [ ] Configure target SSH servers to trust the SSH CA.
- [ ] Apply `nftables` rules restricting administrative SSH access.
- [ ] Validate permitted, denied, and emergency access paths.
- [ ] Complete infrastructure provisioning and automated validation.
- [ ] Expand technical documentation and security test evidence.

The gateway API, MFA workflow, RBAC, risk engine, dashboard, and other advanced features belong to later implementation work.

## 7. Ansible Automation

Ansible is used to configure the Linux target servers from the Zorin OS Control Node.

### Common System Configuration

A reusable Ansible role has been created at:

`ansible/roles/common/`

The role currently manages:

- Common packages: `curl`, `git`, `vim`
- Time synchronization using `chrony`
- System monitoring utilities using `sysstat`
- Hostname configuration based on the Ansible inventory

The role is executed through:

`ansible/playbooks/common.yml`

**Verified targets:**
- `web01` — Passed
- `db01` — Passed
- `files01` — Passed

The packages, time synchronization service, and hostnames
were tested successfully on the three target servers.

The role will be extended to the remaining lab machines
and additional security configuration during Phase 1.


### Inventory

File:

`ansible/inventory.ini`

The current target group contains:

- `web01`
- `db01`
- `files01`

The inventory defines each target's IP address, SSH username, and management private-key path.

The private key itself is stored locally on Zorin and must never be committed to Git.

### Initial Playbook

File:

`ansible/playbooks/targets-audit.yml`

The Playbook ensures:

1. The `auditd` package is installed.
2. The `auditd` service is running.
3. The `auditd` service is enabled at system startup.

### Connectivity Test

Run from a terminal on the Zorin OS host, with the target VMs running:

```bash
ansible -i ansible/inventory.ini targets \
  -m ansible.builtin.ping
```

A successful result includes `ping: pong` for every reachable target.

### Playbook Syntax Check

```bash
ansible-playbook -i ansible/inventory.ini \
  ansible/playbooks/targets-audit.yml \
  --syntax-check
```

### Execute the Playbook

Example — run on `files01` only:

```bash
ansible-playbook -i ansible/inventory.ini \
  ansible/playbooks/targets-audit.yml \
  --limit files01 \
  --ask-become-pass
```

The `--limit` option restricts execution to the specified host.

The `--ask-become-pass` option requests the remote account's `sudo` password when privilege escalation requires it.

**Note:** The target servers use different sudo passwords. During initial provisioning, the Playbook can be executed separately against each target.

### Verified Results

| Target | Ansible Connectivity | auditd Status | Startup Configuration |
|---|---|---|---|
| `web01` | Passed | Active | Enabled |
| `db01` | Passed | Active | Enabled |
| `files01` | Passed | Active | Enabled |

The initial deployment completed successfully with no failed or unreachable hosts.

A second Playbook execution against `files01` reported `changed=0`, demonstrating idempotent behavior for the tested configuration.

These results confirm the initial audit service configuration, not the completion of the project's full auditing requirements.

## 8. Current Security Limitations

The laboratory is still in the infrastructure development stage.

The following security mechanisms are **not yet enforced**:

- Centralized user authentication and MFA
- Gateway-managed short-lived SSH certificates
- Final RBAC and risk-based access decisions
- Target firewall rules requiring gateway-controlled SSH access
- Complete session recording and command-level auditing
- Centralized audit log collection
- Emergency access and approval workflows

The current SSH management keys are temporary infrastructure administration credentials, separate from the planned SSH Certificate Authority.

The future access-control design must also preserve a secure, documented maintenance path for Ansible without bypassing the gateway's security policy.

## 9. Documentation

- [Lab Network and IP Addressing Plan](docs/ip-plan.md)

Additional documentation will cover system architecture, Ansible roles, identity integration, SSH CA configuration, access policies, testing, and security validation.

## 10. Project Status

**Phase 1 of 8 — In Progress**

The base virtual infrastructure and initial Ansible automation are operational.

The full SNA-12 Zero-Trust Gateway remains under active development. Its security capabilities will be considered implemented only after configuration and successful verification.

## 11. Academic Reference

Based on the SNA-12 project requirements and the *SNA-12 Zero-Trust Gateway — Complete Project Reference*.-