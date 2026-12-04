# SNA-12 — Lab Network and IP Addressing Plan

**Baseline:** 3 December 2026, infrastructure commit `57f930c`. The current lab has working network and target access restrictions. Application-level authorization is not implemented yet.

## Network layout

| Component | Value |
|---|---|
| Hypervisor | VirtualBox on Zorin OS |
| Host-only interface | vboxnet1 |
| Lab network | 10.10.10.0/24 |
| Host/controller IP | 10.10.10.1 |
| Netmask | 255.255.255.0 |
| Host-only DHCP | Disabled |
| VM addressing | Static IPv4 |
| Adapter 1 | NAT (outbound package access) |
| Adapter 2 | Host-only (lab traffic) |

Leave the training network `vboxnet0` untouched. NAT and host-only networking are not substitutes for guest access controls. Do not create duplicate same-IP VMs while the current lab is running.

## Addressing

| Host | IPv4 | OS | Role / verified baseline |
|---|---|---|---|
| admin-ws | 10.10.10.10 | Ubuntu Desktop 24.04 | Workstation; network tested |
| gateway | 10.10.10.20 | Ubuntu Server 24.04 | SSH CA and management transit; future backend |
| idp | 10.10.10.30 | Rocky Linux 9.9 | FreeIPA, DNS, Kerberos and PostgreSQL |
| web01 | 10.10.10.101 | Ubuntu Server 24.04 | Certificate-only SSH and firewall verified |
| db01 | 10.10.10.102 | Ubuntu Server 24.04 | Certificate-only SSH and firewall verified |
| files01 | 10.10.10.103 | Ubuntu Server 24.04 | Certificate-only SSH and firewall verified |

The VirtualBox display name `gatway` is a historical spelling difference; do not rename it or change addressing during development without an agreed reason. `db01` is a target; the gateway application database is on IDP.

## Interfaces and naming

On the server VMs, the observed NAT interface is `enp0s3` and the lab interface is `enp0s8`. Ubuntu Server uses `/etc/netplan/60-sna12-hostonly.yaml`; example for web01:

```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      addresses:
        - 10.10.10.101/24
```

Other Ubuntu Server nodes use their assigned addresses. The Ubuntu Desktop workstation uses NetworkManager (manual IPv4, no host-only default route). Rocky Linux uses NetworkManager. A second default route on the lab interface is not required. The original workstation host-only DNS was unset; do not assume all clients are configured to use IPA DNS without checking.

| Identity setting | Value |
|---|---|
| FQDN | idp.aegis.test |
| Domain | aegis.test |
| Kerberos realm | AEGIS.TEST |
| Internal DNS server | 10.10.10.30 |
| Reverse zone | 10.10.10.in-addr.arpa |
| Selected FreeIPA DNS forwarder | 1.1.1.1 |

FreeIPA integrated DNS and Kerberos were installed and tested. The forwarder was changed from the proposed NAT DNS `10.0.2.3` after DNSSEC testing. The IDP hosts entry is `10.10.10.30 idp.aegis.test idp`.

## Access paths and port policy

### Current verified configuration (baseline `57f930c`)

| Source | Destination | Protocol / port | Verified state |
|---|---|---|---|
| Zorin | Gateway | TCP/22 | Management key access |
| Zorin | IDP | TCP/22 | Separate management path |
| Gateway | web01, db01, files01 | TCP/22 | Allowed by target nftables; certificate authentication required |
| Zorin directly | Targets | TCP/22 | Denied; representative packet trace on web01 |
| Other non-Gateway lab sources | Targets | TCP/22 | Denied by displayed target rule for new connections; not an exhaustive source-by-source test |
| Gateway | IDP | TCP/5432 | PostgreSQL TLS + SCRAM; gateway-only remote HBA and firewall rule |
| Lab subnet | IDP | DNS TCP/UDP 53 | Allowed by firewalld DNS rich rule; DNS verified |

This is a summary of relevant verified paths, not an exhaustive firewall/service inventory. The IDP firewalld public zone also displayed existing ssh, cockpit and dhcpv6-client services; review exposure for final delivery. Target nftables input/forward default drop and output accept; loopback, established/related, DHCP and ICMP exceptions are present. Target SSH binds on IPv4 and IPv6; listener availability is not equivalent to access permission. No Gateway host firewall policy has been configured or verified by the repository automation.

### Planned final port requirements (original reference, section 4.2)

These are final requirements from the original project reference. Only the rows marked as verified exist in the current lab. The others are planned and are not configured or tested.

| Destination | Port | Allowed source | Current state |
|---|---|---|---|
| Gateway | TCP/22 (SSH) | Administrator network only | Planned policy. Gateway SSH is reachable from Zorin for management; no Gateway firewall restriction is configured or verified |
| Gateway | TCP/443 (API + dashboard) | Administrator network only | Planned; no application or rule exists |
| IDP | TCP/389, TCP/636 (LDAP) | Gateway only | Planned; FreeIPA is installed, but a Gateway-only LDAP rule is not configured or verified |
| IDP | TCP/5432 (PostgreSQL) | Gateway only | Verified (firewalld rich rule and HBA) |
| IDP | TCP/UDP 53 (DNS) | Lab network | Verified (firewalld rich rule for `10.10.10.0/24`) |
| web01, db01, files01 | TCP/22 | Gateway only (`10.10.10.20`) | Verified (nftables; certificate-only SSH) |
| All lab nodes | TCP/2222 (emergency break-glass) | admin-ws only, locked by the break-glass account | Planned; not configured. Current target nftables would drop it |

Points to review before applying the final policy:

- The exact "administrator network" source range is not defined yet. admin-ws is `10.10.10.10`; the Zorin controller (`10.10.10.1`) also uses Gateway SSH for management.
- The final IDP list does not include SSH or cockpit, but the current IDP management path uses SSH from Zorin. A safe management and recovery path must be agreed before IDP access is restricted.
- Kerberos ports are not listed in reference section 4.2; review them if the Gateway application needs Kerberos.
- Firewall changes need a tested rollback plan. Do not apply them during documentation work.

## Evidence and operations

- Historical ICMP tests covered Gateway connectivity to host, workstation, IDP and targets.
- Direct Zorin-to-target management was only a bootstrap arrangement. Current Ansible target path uses Gateway, explicit certificate and dedicated client key; IDP retains direct SSH management.
- Target SSH positive certificate and negative raw-key/password-method tests passed after reboot on all three nodes.
- Step 70: web01 `ss` confirmed TCP/22 listeners. `tcpdump` on `enp0s8` showed five direct SYNs from `.1` without SYN-ACK (timeout), then a Gateway `.20` SYN and reverse SYN-ACK (successful TCP probe). This is representative reachability evidence, not a full SSH login or all-target capture.
- Gateway PostgreSQL `sslmode=verify-full` test succeeded with FreeIPA CA and TLS 1.3; application DB client address `.20`.
- `auditd` active/enabled on all three targets; full session recording and centralized audit remain pending.

Use [Phase 1 status](phase1-status.md) for limitations and [architecture decisions](architecture-decisions.md) for rationale. The original project reference remains authoritative for final service requirements.
