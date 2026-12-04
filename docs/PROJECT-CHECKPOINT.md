# Project checkpoint — repository handoff

**Date:** 2026-12-04. **Last verified infrastructure commit:** `57f930c` (main, pushed; CI #3 successful according to the user's screenshot). **Last verified implementation milestone:** Step 74 acceptance review. Phase 1 operational baseline ready; Phase 2 not started.

**Step 75B (documentation only):** The shared documentation set was applied locally with a backup outside the repository, then corrected after owner and ChatGPT review: the accidental character in the ADR file was removed, planned final ports from reference section 4.2 were added to the IP plan, the CLI technology was documented, and the remaining reference automation requirements were listed in [phase status](phase1-status.md). Eight Markdown files are staged for review. They are **not committed or pushed**. No infrastructure, application code, VM, SSH, firewall or database change was made. Private reference material is kept outside Git at `~/sna12-project-reference/`. See [HANDOFF](HANDOFF.md) for details and verification scope.

## Current state

- Six-node VirtualBox lab, Zorin controller, network `10.10.10.0/24` via `vboxnet1`; see [IP plan](ip-plan.md).
- FreeIPA `idp.aegis.test`, realm `AEGIS.TEST`, PostgreSQL 16 on IDP; gateway-only TLS database access. Dedicated runtime role `sna12_app`, DB `sna12_gateway` owned by postgres; migration/DDL ownership not decided.
- OpenSSH user CA on Gateway, separate FreeIPA X.509 CA for PostgreSQL; targets accept certificates only, and new target SSH connections must originate from Gateway. Ansible uses a short-lived certificate via Gateway; IDP has a separate management key path.
- Current lab SSH, firewall, TLS reload and Ansible convergence verified. See [phase status](phase1-status.md) and [ADRs](architecture-decisions.md) for evidence and constraints.
- Fresh Vagrant deployment, full initial bootstrap, change-path safety and recovery remain open. No progress percentage is asserted.
- Not yet implemented and tracked: final port policy (reference section 4.2), target services, Ansible `gateway`/`target`/`workstation` roles, `site.yml`/`teardown.yml`, `Makefile` and Ansible Vault. Final CLI technology is open (reference primary: Go + Cobra; allowed alternative: Node + Commander).

## Next actions

1. Owner reviews the staged Step 75B documentation, then commits and pushes; verify Git status and the CI result for the new commit separately.
2. Review the original architecture and DB schema with the user, including Prisma migration ownership and the final CLI technology. Detailed Phase 1 study may continue alongside implementation, rather than block it; review the required infrastructure concepts before related coding tasks.
3. Phase 2 proposed task order: read-only project setup inspection, NestJS setup, Prisma schema/migrations/seed, LDAP/TOTP/JWT authentication, RBAC, access requests, SSH certificate management, simple gw-shell, CLI and end-to-end tests. These are task groupings, not a replacement for reference requirements.
4. Use AI-assisted development with one bounded task at a time, user review, real test evidence and checkpoint updates. Do not implement risk engine or recording prematurely.

The private cumulative `SNA-12-CHECKPOINT.md`, Technical Study Report, original reference and full implementation conversation contain more detail. This repository handoff is intentionally concise; do not publish private transcripts or secrets. Historical entries in the cumulative checkpoint are not current instructions. Update this file after verified milestones.
