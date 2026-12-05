# SNA-12 — Architecture Decision Records

## ADR-001: Rocky Linux for FreeIPA

Decision:
Use Rocky Linux 9.9 for the Identity Provider VM.

Reason:
Rocky Linux is compatible with RHEL and supports
FreeIPA server packages through its repositories.

Alternative:
Ubuntu Server with different identity services.

Trade-off:
The lab uses both Ubuntu and Rocky Linux,
increasing system administration complexity.

## ADR-002: FreeIPA for Centralized Identity

Decision:
Use FreeIPA for LDAP, Kerberos, integrated DNS,
and certificate authority services.

Reason:
Centralize user identities, groups, authentication,
and service discovery.

Alternatives:
OpenLDAP with separately configured Kerberos,
or another identity management platform.

Trade-off:
FreeIPA combines several services, requiring more
RAM and careful maintenance.

## ADR-003: PostgreSQL Placement

Decision:
Deploy PostgreSQL on the idp VM alongside FreeIPA.

Status:
Implemented and verified in the existing lab (PostgreSQL 16.15).

Reason:
The lab runs six VMs on a laptop with 16GB RAM.
Sharing the VM reduces resource requirements.

Alternatives:
A separate database VM or PostgreSQL on gateway.

Trade-off:
FreeIPA and PostgreSQL share CPU, RAM, storage,
and a failure domain.

Security:
Restrict PostgreSQL connections to the gateway,
use a dedicated database account, and protect
credentials and backups.

Production recommendation:
Separate the application database from the
Identity Provider when practical.

## ADR-004: Integrated DNS

Decision:
Use FreeIPA integrated DNS for aegis.test.

External DNS forwarder:
1.1.1.1, selected after DNSSEC response testing.

Internal DNS server:
10.10.10.30

Reason:
Enable internal hostname resolution and Kerberos
service discovery.

Security:
DNS access is allowed from 10.10.10.0/24 using
a firewalld rich rule managed by Ansible.

## ADR-005: Infrastructure Automation

Decision:
Use Ansible from the Zorin OS host.

Reason:
Provide repeatable server configuration and
reduce manual configuration errors.

Limitation:
FreeIPA installation packages and the DNS firewall
rule are automated, but initial ipa-server-install
configuration was performed manually.

## Historical verification of FreeIPA

- FreeIPA installation completed successfully.
- FreeIPA services reported RUNNING.
- Kerberos authentication succeeded with kinit.
- Test user zt-test01 was added to zt-operators.
- DNS forward, reverse, and Kerberos SRV tests passed.
- DNS access from Zorin succeeded after the firewall fix.
- Ansible idp playbook returned changed=0, failed=0.

## ADR-006: Dedicated lab network

**Decision:** Use VirtualBox host-only `vboxnet1` with static `10.10.10.0/24` addressing and separate NAT adapters. Leave the training network `vboxnet0` unchanged.

**Reason:** Stable addresses simplify firewall rules, inventory and testing without changing the host's training network.

**Trade-off:** The host-only LAN is shared by the host and guests. It does not provide access control by itself; host-level and guest firewall controls remain important.

**Status:** Implemented and tested in the existing lab.

## ADR-007: Separate SSH user CA and FreeIPA X.509 CA

**Decision:** Use a passphrase-protected Ed25519 OpenSSH user CA on Gateway for SSH certificates and the FreeIPA X.509 CA for PostgreSQL TLS.

**Reason:** The two certificate formats and trust purposes differ. Target servers receive only the public SSH CA key. The SSH client private key remains separate from the CA private key.

**Trade-off:** Two trust systems and separate certificate lifecycles must be maintained. Automated application signing and key custody must be designed before Phase 2 certificate issuance; do not remove the CA passphrase as a shortcut.

**Status:** Manual signing and Ansible renewal script verified. Application issuance/revocation pending.

## ADR-008: Gateway-only target SSH and certificate-only authentication

**Decision:** Target nftables permits new TCP/22 on the lab interface only from `10.10.10.20`. Target sshd trusts the SSH CA, maps `sna12-test` to the `snaadmin` lab account, disables passwords and keyboard-interactive login, and disables raw authorized-key files. Keep publickey authentication enabled for certificates.

**Reason:** Network reachability and credential checks provide separate controls. A valid signed certificate and proof of private-key possession are required under the tested configuration.

**Trade-off:** Direct management SSH from Zorin is no longer available for targets. Recovery must be planned; a Gateway failure can block routine access.

**Status:** Manual enforcement, positive/negative authentication, direct SSH rejection and reboot persistence verified on all three targets. Representative packet capture on web01. Safe automated change/rollback remains untested.

## ADR-009: Certificate-based Ansible maintenance

**Decision:** Use a dedicated Ansible SSH key and short-lived signed certificate via a Gateway ProxyCommand. Keep the IDP management path separate. Disable SSH multiplexing for target management to require fresh connections.

**Reason:** Preserve management access without reopening direct SSH or raw-key login on targets.

**Trade-off:** Certificate expiry and interactive sudo/CA passphrase prompts affect automation. Fresh bootstrap needs its own safe provisioning approach.

**Status:** `ansible/group_vars/targets.yml` and `scripts/renew-ansible-cert.sh` verified; all three target pings passed without temporary extra variables. The lab script is not a production CA service.

## ADR-010: PostgreSQL transport security and least privilege

**Decision:** Use TLS with FreeIPA CA and hostname verification, SCRAM-SHA-256, a dedicated non-superuser application role, and gateway-only TCP/5432. Database `sna12_gateway` remains owned by `postgres`; `sna12_app` has CONNECT but not database CREATE or TEMP privileges.

**Reason:** Separate transport security, network access, authentication and database permissions.

**Trade-off:** Prisma migrations need a deliberately scoped migration/ownership design. Do not grant the runtime role broad privileges to resolve migration errors.

**Status:** TLS, live HBA and firewall, role flags, and database ACL verified. Schema/table privileges and migration design remain open.

## ADR-011: TLS lifecycle with SELinux enforcing

**Decision:** Use Certmonger to track the IPA PostgreSQL certificate and execute a post-save PostgreSQL reload. Keep SELinux Enforcing; install the local narrow CIL allow rule `(allow certmonger_t postgresql_unit_file_t (service (reload)))`.

**Reason:** A verified SELinux denial blocked the original automatic reload; the narrow rule avoids disabling mandatory access control or granting unrelated service permissions.

**Trade-off:** This is a local policy, not a vendor fix, and applies to services sharing the indicated SELinux type. Installed-content drift and automatic recovery need further testing.

**Status:** Controlled renewal and automatic reload verified end to end; disk and served certificate serial 0D, unchanged main PID/start time, and successful TLS 1.3 login. Scheduled expiry-triggered renewal and continuity of existing sessions are untested.

## ADR-012: Automation validation and development baseline

**Decision:** Keep the working lab as the development baseline. Preserve the Vagrant blueprint and Ansible roles; use syntax checks and real existing-state convergence evidence without claiming clean deployment.

**Reason:** Application development can proceed on the operational infrastructure while remaining reproducibility requirements are tracked explicitly.

**Trade-off:** Manual initial FreeIPA and database/certificate bootstrap, changed-state paths and rollback remain work before final delivery. No requirement is waived. The proposed deferral must be managed against the academic deadline.

**Status:** Commit `57f930c`, green CI #3. Vagrant executable absent at Step 67; only historical Ruby syntax check is documented. See [Phase 1 status](phase1-status.md).

## ADR-013: Node.js 24 LTS runtime for the API

**Decision:** Run the NestJS API (and later Node.js components) on Node.js **24.23.0**, an LTS release line, instead of the Node.js 22 named in the original technology plan. The exact version is pinned in `api/.nvmrc`, `package.json` `engines` requires `>=24.23.0 <25`, and CI uses the same version. This is a runtime version decision only; the architecture and the rest of the stack (NestJS, TypeScript, Prisma, PostgreSQL) are unchanged.

**Reason:** Node.js 22 reaches end of life on 2027-04-30, which leaves little supported time after initial delivery. Node.js 24 is supported until 2028-04-30. Node.js 24.23.0 was installed through NVM and checksum-verified on the development host, and NestJS 11 and all selected tools support it.

**Release status (official Node.js schedule, checked 2026-12-05):** Node.js 22 — maintenance LTS since 2025-10-21, end of life 2027-04-30. Node.js 24 — maintenance LTS since 2026-10-20, end of life 2028-04-30. Node.js 26 — active LTS since 2026-10-28, end of life 2029-04-30.

**Alternatives:** Node.js 22, as originally planned: shortest remaining support. Node.js 26: newest active LTS with the longest support, but it was not the version prepared and verified for this project. It can be reviewed as a later upgrade.

**Trade-off:** Node.js 24 is already in its maintenance phase, so it receives security and critical fixes but no new features. The change from the originally planned version must be explained in the project documentation. The Gateway host runtime is not installed yet; the same version must be used there.

**Status:** Used on the development host (NVM) and in the API CI workflow. Gateway host deployment is pending.

## Open design decisions for Phase 2

The existing architecture is unchanged. Review the original schema and requirements before deciding Prisma migration ownership, application CA signing interface/key custody, LDAP transport and identity mapping, MFA enrollment and secret storage, certificate revocation, gateway session enforcement, and the final CLI technology (the reference specifies Go + Cobra as primary, with Node + Commander as an allowed alternative). These are pending design decisions, not implemented features.
