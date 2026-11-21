# SNA-12 — Zero-Trust Administrative Access Gateway

A security-focused Linux administrative access gateway designed to enforce identity verification, role-based authorization, contextual risk assessment, and auditable SSH sessions.

## Project Overview

SNA-12 aims to replace unrestricted direct administrative SSH access with a centralized Zero-Trust Gateway.

Administrators request access through the gateway, which evaluates identity, permissions, and contextual risk before granting access to protected servers.

## Objectives

- Centralized authentication and multifactor authentication (MFA)
- Short-lived SSH certificates
- Role-based access control (RBAC)
- Context-aware risk assessment
- Session recording and command auditing
- Controlled file transfers
- Temporary privilege elevation
- Approval workflows
- Emergency access and session termination
- Automated infrastructure deployment and security testing

## Planned Architecture

The lab consists of six virtual machines:

| Machine | IP Address | Purpose |
|---|---|---|
| admin-ws | 10.10.10.10 | Ubuntu Desktop administrator workstation |
| gateway | 10.10.10.20 | Zero-Trust administrative gateway |
| idp | 10.10.10.30 | Identity provider and database |
| web01 | 10.10.10.101 | Web target server |
| db01 | 10.10.10.102 | Database target server |
| files01 | 10.10.10.103 | File target server |

Planned administrative access path:

`admin-ws → gateway → protected servers`

Direct administrative SSH access to protected servers will be restricted after the security controls are implemented.

## Technology Stack

- **Infrastructure:** VirtualBox, Ubuntu Linux, Ansible, Vagrant
- **Backend:** NestJS, TypeScript
- **Frontend:** React, Vite
- **Database:** PostgreSQL, Prisma
- **Identity:** LDAP, TOTP MFA
- **Risk Engine:** Python, FastAPI
- **Security:** OpenSSH Certificates, nftables, auditd
- **Automation:** Bash, GitHub Actions

These technologies represent the planned implementation; not all components are deployed yet.

## Current Progress

**Phase 1/8 — Lab Infrastructure (In Progress)**

Completed and tested:

- Ubuntu Server installation on `gateway` and `web01`
- Host-only network `10.10.10.0/24`
- Static IP configuration using Netplan
- Successful bidirectional ping between `gateway` and `web01`

Remaining infrastructure work includes the other virtual machines, service configuration, access-control setup, and deployment automation.

## Documentation

- [IP Addressing Plan](docs/ip-plan.md)

Additional architecture, deployment, testing, and research documentation will be added as implementation progresses.

## Project Status

Under active development. Security enforcement and the complete Zero-Trust workflow are not yet implemented.

## Academic Reference

Based on the SNA-12 project requirements and the *SNA-12 Zero-Trust Gateway — Complete Project Reference*.
