# SNA-12 — Lab Network and IP Addressing Plan

## 1. Overview

The SNA-12 Zero-Trust Administrative Access Gateway project uses Oracle VirtualBox on a Zorin OS host to build a controlled administrative access lab.

The lab consists of six virtual machines connected through a dedicated Host-only network. The Zorin OS host also acts as the Ansible Control Node for infrastructure provisioning.

The final architecture will require administrative SSH access to target servers to be controlled through the gateway, using centralized identity, authorization, short-lived SSH certificates, and network access restrictions.

**Current status:** All six virtual machines are installed and have working internal network connectivity. Initial Ansible automation has been implemented on the three target servers. The final Zero-Trust access restrictions are not yet enforced.

## 2. Network Configuration

| Network | Type | Purpose |
|---|---|---|
| NAT | VirtualBox NAT | Temporary Internet access for updates and package installation |
| `vboxnet1` | VirtualBox Host-only | Internal communication between the Zorin host and lab virtual machines |
| `10.10.10.0/24` | IPv4 subnet | Internal lab addressing |

### Host-only Network Settings

- **Network interface:** `vboxnet1`
- **Zorin host IP:** `10.10.10.1`
- **Subnet mask:** `255.255.255.0`
- **CIDR prefix:** `/24`
- **DHCP:** Disabled
- **VM addressing:** Static

### Virtual Machine Adapters

Each virtual machine uses two VirtualBox network adapters:

1. **Adapter 1 — NAT:** Provides access to external package repositories and system updates.
2. **Adapter 2 — Host-only (`vboxnet1`):** Provides communication over the internal `10.10.10.0/24` network.

On the Ubuntu Server VMs, the Host-only interface is `enp0s8`, configured through Netplan.

The NAT adapter is retained for laboratory setup and is not considered a Zero-Trust security boundary.

## 3. IP Addressing Plan

| Hostname | Internal IP | Operating System | Role | Current Status |
|---|---|---|---|---|
| `admin-ws` | `10.10.10.10` | Ubuntu Desktop 24.04 | Administrator workstation | Installed, network tested |
| `gateway` | `10.10.10.20` | Ubuntu Server 24.04 | Zero-Trust administrative access gateway | Installed, network tested |
| `idp` | `10.10.10.30` | Rocky Linux 9.9 | Identity provider and supporting database services | Installed, network tested |
| `web01` | `10.10.10.101` | Ubuntu Server 24.04 | Web target server | Installed, SSH and Ansible tested |
| `db01` | `10.10.10.102` | Ubuntu Server 24.04 | Database target server | Installed, SSH and Ansible tested |
| `files01` | `10.10.10.103` | Ubuntu Server 24.04 | File target server | Installed, SSH and Ansible tested |

**Note:** The operating systems and base networking are installed. The application and security services associated with each VM's final role are not all configured yet.

## 4. Network Interface Configuration

### 4.1 Ubuntu Server VMs

The following machines use Netplan to configure their static Host-only IPv4 addresses:

- `gateway`
- `web01`
- `db01`
- `files01`

Netplan configuration file:

`/etc/netplan/60-sna12-hostonly.yaml`

Example configuration for `web01`:

```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      addresses:
        - 10.10.10.101/24
```

The same configuration pattern is used for the other Ubuntu Server VMs with their respective static IP addresses.

Network configurations were applied using `netplan`, with restrictive permissions on the configuration file.

### 4.2 Administrator Workstation (`admin-ws`)

- **OS:** Ubuntu Desktop 24.04
- **Internal IP:** `10.10.10.10/24`
- **Network configuration:** NetworkManager GUI
- **IPv4 method:** Manual
- **Default gateway on Host-only interface:** Not configured
- **DNS on Host-only interface:** Not configured

The workstation is intended to provide the administrator's browser and CLI environment for the gateway, MFA authentication, and dashboard access.


### Identity Provider Naming Configuration

- Hostname (FQDN): `idp.aegis.test`
- Internal DNS domain: `aegis.test`
- Planned Kerberos realm: `AEGIS.TEST`
- Internal IPv4 address: `10.10.10.30`

Local hostname resolution is configured through
`/etc/hosts`:

`10.10.10.30 idp.aegis.test idp`

Verified:
- `hostname -f` returns `idp.aegis.test`.
- Local resolution returns `10.10.10.30`.
- `chronyd` is active and synchronized.

Integrated DNS is not configured yet.
The VM currently uses VirtualBox NAT DNS for external resolution.

## 5. Connectivity and Management Tests

### 5.1 Internal Network Connectivity

Internal connectivity was tested using ICMP `ping`.

Verified milestones include:

- Connectivity between `gateway` and the Zorin host.
- Connectivity between `gateway` and `web01`.
- Connectivity between `gateway` and `db01`.
- Connectivity between `gateway` and `files01`.
- Connectivity between `gateway` and `admin-ws`.
- Connectivity between `gateway` and `idp`.

The six virtual machines are reachable over the configured Host-only network.

### 5.2 SSH Connectivity

SSH connectivity from the Zorin host was established with the target servers:

- `web01`
- `db01`
- `files01`

A dedicated Ed25519 SSH key pair was generated on Zorin for initial infrastructure management.

The public key was authorized on the target servers for the `snaadmin` account, while the private key remains on Zorin.

**Important:** This SSH key is a bootstrap management credential for Ansible. It is not the project's final SSH Certificate Authority or short-lived certificate-based access mechanism.

### 5.3 Ansible Connectivity and Automation

Ansible is installed on the Zorin host and is used as the infrastructure automation tool.

The inventory currently defines the three target servers:

- `web01` — `10.10.10.101`
- `db01` — `10.10.10.102`
- `files01` — `10.10.10.103`

Ansible connectivity tests completed successfully with `pong` responses from all three targets.

The first implemented Playbook is:

`ansible/playbooks/targets-audit.yml`

It installs the `auditd` package and ensures that the audit service is started and enabled.

### 5.4 Auditing Verification

| Server | Ansible Playbook | Service Status | Boot Status |
|---|---|---|---|
| `web01` | Successful | `active` | `enabled` |
| `db01` | Successful | `active` | `enabled` |
| `files01` | Successful | `active` | `enabled` |

The Playbook was executed successfully on all three target servers.

Idempotency was also tested on `files01`: a second execution completed without additional configuration changes (`changed=0`).

**Limitations:** These checks confirm installation and service operation only. Custom audit rules, centralized log collection, and end-to-end audit verification remain pending.

## 6. Security Design and Current Limitations

The Host-only network separates the laboratory communication segment from the surrounding physical network, but it does not independently enforce Zero-Trust.

The intended security design includes:

- Centralized identity and authentication.
- Multi-factor authentication (MFA).
- Role-based access control (RBAC).
- Short-lived SSH certificates signed by a trusted SSH Certificate Authority.
- Firewall rules restricting SSH access to target servers.
- Session recording and command auditing.
- Centralized security logging and access decisions.

### Current Security State

At the current stage:

- Direct SSH access from Zorin to the target servers is available for initial Ansible provisioning.
- The dedicated Ansible management key is separate from the planned SSH CA.
- Gateway-controlled certificate-based administrative access is not yet implemented.
- Target firewall rules restricting administrative SSH access are not yet enforced.
- The final approach for secure Ansible maintenance after firewall restrictions must be configured and tested.
- NAT connectivity remains available for laboratory provisioning and must be reviewed as part of the network access policy.

**Security objective:** After the gateway and access controls are configured, ordinary administrative SSH access to targets must follow the approved gateway path rather than relying on direct workstation-to-target connectivity.

## 7. Remaining Phase 1 Tasks

The remaining infrastructure foundation work includes:

1. Implement Ansible roles for common system configuration.
2. Configure the identity provider services, including FreeIPA/LDAP and PostgreSQL as required by the project.
3. Configure and test the SSH Certificate Authority.
4. Configure target SSH trust using the appropriate CA public key.
5. Apply and validate `nftables` access restrictions.
6. Test approved, denied, and emergency administrative access paths.
7. Complete the required provisioning, CI, and infrastructure documentation.

Security enforcement will be considered complete only after the relevant positive and negative access tests pass.

## 8. Project Reference

SNA-12 Zero-Trust Administrative Access Gateway — Complete Project Reference, Section 4: Infrastructure and IP Addressing Plan.