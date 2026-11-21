# SNA-12 — Lab Network and IP Addressing Plan

## 1. Overview

The SNA-12 Zero-Trust Gateway project uses VirtualBox on Zorin OS to build an isolated administrative access lab.

The lab includes six planned virtual machines. Administrative SSH access to target servers will eventually be controlled through the gateway.

## 2. Network Configuration

| Network | Type | Purpose |
|---|---|---|
| NAT | VirtualBox NAT | Internet access for updates and package installation |
| vboxnet1 | Host-only | Lab communication between the host and virtual machines |
| 10.10.10.0/24 | IPv4 Subnet | Internal lab addressing |

Host-only network settings:

- Host IPv4: `10.10.10.1`
- Subnet Mask: `255.255.255.0`
- DHCP: Disabled
- VM addresses: Static

## 3. IP Addressing Plan

| Hostname | Internal IP | Role | Status |
|---|---|---|---|
| admin-ws | 10.10.10.10 | Administrator workstation | Planned |
| gateway | 10.10.10.20 | Zero-Trust access gateway | Installed, network tested |
| idp | 10.10.10.30 | Identity provider and database | Planned |
| web01 | 10.10.10.101 | Web target server | Installed, network tested |
| db01 | 10.10.10.102 | Database target server | Planned |
| files01 | 10.10.10.103 | File target server | Planned |

## 4. Current Implementation

### gateway

- OS: Ubuntu Server 24.04
- Adapter 1: NAT, DHCP
- Adapter 2: Host-only (`vboxnet1`)
- Internal IP: `10.10.10.20/24`
- Network configuration: Netplan

### web01

- OS: Ubuntu Server 24.04
- Adapter 1: NAT, DHCP
- Adapter 2: Host-only (`vboxnet1`)
- Internal IP: `10.10.10.101/24`
- Network configuration: Netplan

### admin-ws

- OS: Ubuntu Desktop 24.04
- Hypervisor: VirtualBox
- Network: Host-only (vboxnet1)
- Static IP: 10.10.10.10
- Status: Planned
- Purpose: Administrator client for
  gw CLI, MFA and Dashboard access


## 5. Connectivity Tests

| Test | Result |
|---|---|
| gateway → Zorin host (10.10.10.1) | Passed |
| web01 → gateway (10.10.10.20) | Passed |
| gateway → web01 (10.10.10.101) | Passed |

Tests used ICMP ping. SSH connectivity and access-control enforcement have not yet been verified.

## 6. Security Design

The Host-only network provides an isolated lab segment but does not independently enforce Zero-Trust.

Planned security controls include:

- Centralized authentication and MFA
- Role-based authorization
- Short-lived SSH certificates
- Firewall rules limiting SSH access to target servers
- Session recording and command auditing

## 7. Next Steps

Complete the remaining virtual machines, configure required services, implement SSH access controls, and automate the infrastructure using Ansible.

## 8. Reference

SNA-12 Zero-Trust Gateway — Complete Project Reference, Section 4: Infrastructure and IP Addressing Plan.
