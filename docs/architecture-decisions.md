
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
Planned — not installed yet.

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

## Verification Completed

- FreeIPA installation completed successfully.
- FreeIPA services reported RUNNING.
- Kerberos authentication succeeded with kinit.
- Test user zt-test01 was added to zt-operators.
- DNS forward, reverse, and Kerberos SRV tests passed.
- DNS access from Zorin succeeded after the firewall fix.
- Ansible idp playbook returned changed=0, failed=0.
