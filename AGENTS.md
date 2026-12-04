# SNA-12 — AI-assisted development instructions

## Read first

- `README.md`
- `docs/PROJECT-CHECKPOINT.md`
- `docs/architecture-decisions.md`
- `docs/ip-plan.md`
- `docs/phase1-status.md`

The local academic reference and detailed study material are normally stored outside Git at `~/sna12-project-reference/`. Read the original project reference, professor requirements and detailed checkpoint there as needed, with user-approved access. Do not commit those private materials. If a needed source is missing, report the gap; do not invent its contents. These repository docs summarize the working baseline and do not replace the academic reference.

## Current baseline and constraints

Continue the existing repository. Do not restart the project. Phase 1 infrastructure commit is `57f930c`; Phase 2 application code has not been implemented as of the baseline. The lab runs on Zorin/VirtualBox, with Gateway at 10.10.10.20, IDP at 10.10.10.30 and protected targets .101/.102/.103. The established stack is NestJS/TypeScript, Prisma/PostgreSQL, FreeIPA/LDAP, TOTP/JWT, OpenSSH certificates, React/Vite and Python/FastAPI for later phases. The reference specifies Go + Cobra as the primary CLI technology, with Node + Commander as an allowed alternative; the final CLI choice must be reviewed with the user before CLI implementation. Preserve existing architecture and agreed requirements. Do not assume a clean deployment is verified.

## Workflow

1. Inspect the existing repository, source requirements, current Git status and requested task. Identify assumptions and dependencies. Start with a read-only plan and proposed acceptance criteria.
2. Wait for approval before implementation, package installation, schema changes or any infrastructure action. Implement only the requested bounded feature. Preserve unrelated edits; never reset or discard user changes.
3. Explain the flow, changed files, key design choices and security properties in plain English. The user wants to learn during implementation, not just receive a code dump.
4. Run appropriate approved tests. Include positive and negative cases, actual commands/results, and any skipped tests or blockers. Do not treat a mock or syntax check as live integration evidence. Do not fabricate outputs.
5. Provide a diff summary and suggested checkpoint update. Wait for user approval before committing, pushing or starting another feature. Never force-push or change history without explicit authorization.

## Security guardrails

- Never read, print, copy to source control, or transmit private keys, passwords, passphrases, tokens, MFA seeds, or other secrets unless an explicitly authorized task requires the minimum safe access. Use secret references and placeholders in documentation. Never log credentials.
- Do not disable SELinux, TLS verification, MFA, certificate verification, firewall enforcement, or host-key verification to make a test pass. Use verified CA trust and secure transports.
- Keep Gateway-only target access and certificate-only SSH policy. Do not restore direct raw-key/password target access or expose services for development convenience.
- The SSH CA is passphrase protected. Do not change CA key custody or automate signing until the user approves a secure design. Keep the two CAs separate.
- PostgreSQL is on IDP, not db01. The runtime account `sna12_app` is restricted; review migration privileges before applying Prisma migrations. No broad grants, production-style secrets, schema reset, destructive migration, or database recreation without explicit approval.
- Do not run Vagrant up/destroy, alter VM networks, restart/reload services, change firewall or SSH policy, install system packages, or alter the working lab without an approved operation and recovery plan. Do not bypass its network policy to reach the database from Zorin.
- Keep Phase 2 scoped to the original core access flow: authentication, RBAC, access requests, certificates, simple gateway shell and CLI. Risk scoring and session recording belong to later phases. Review the original schema and interface requirements rather than inventing new ones.

## Completion evidence

For every task report: objective, files changed, data flow, security decisions, tests passed/failed/skipped, actual test output, outstanding limitations and exact next step. Ask for approval at verification gates. At each phase end prepare a Simple English Technical Study Report and keep the checkpoint accurate. Distinguish planned, implemented and verified work.

## Shared agent handoff

Claude Code is the proposed primary implementer; Codex is the proposed independent reviewer for sensitive changes. Never let two agents edit the same working tree concurrently. Reviewers default to read-only unless explicitly authorized. Read the actual current Git status and `docs/PROJECT-CHECKPOINT.md` before each task. At a verified milestone, update the concise repository checkpoint after user review; preserve pending tasks and record actual evidence. The user wants a short explanation in Lebanese Arabic with English technical terms; repository documentation and phase reports use Simple English. For ChatGPT handoff, return a concise summary of changes, test evidence, blockers, and exact next action, without secrets.
