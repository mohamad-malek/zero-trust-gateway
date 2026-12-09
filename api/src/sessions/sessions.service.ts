/**
 * The gateway shell's view of the API: grant check (with the session claim
 * and the second-hop certificate) and session end.
 *
 * Before the database is touched, the presented first-hop certificate is
 * decoded and its CA signature is verified, and its profile is compared
 * with exactly what this server issues (key id = a request UUID, one
 * username principal, force-command = the gateway shell, permit-pty only).
 * A certificate signed by the same CA for another purpose (for example the
 * Ansible maintenance certificate) fails here.
 *
 * Outcomes (HTTP 200 unless stated):
 *   { allowed: true, ... }          the session is claimed (see repository)
 *   { allowed: false, reason }      a fixed denial code
 *   400                             malformed request (never echoed)
 *   401                             wrong or missing service credential
 *   503                             not configured, database, signing, audit
 *                                   or unknown-COMMIT failure: the shell
 *                                   must not connect (fail closed)
 */
import { Inject, Injectable, Logger } from '@nestjs/common';
import { BadRequestException } from '@nestjs/common';
import { accessUnavailable, notFound } from '../access/access-errors';
import { INVALID_REQUEST_MESSAGE } from '../access/dto/access-requests';
import {
  EXPECTED_CRITICAL_OPTIONS,
  EXPECTED_EXTENSIONS,
  isAllowedPrincipal,
} from '../certificates/certificate-profile';
import { SshCertificateAuthority } from '../certificates/ssh-certificate-authority';
import {
  CertificateVerificationError,
  decodeUserCertificate,
  type DecodedCertificate,
} from '../certificates/ssh-certificate';
import {
  parseSessionId,
  type GrantCheckInput,
  type SessionEndInput,
} from './dto/internal-requests';
import { SESSION_CONFIG, type SessionConfig } from './session-config';
import { SessionsRepository, type DenialReason } from './sessions.repository';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type GrantCheckView =
  | { readonly allowed: false; readonly reason: DenialReason }
  | {
      readonly allowed: true;
      readonly sessionId: string;
      readonly target: {
        readonly hostname: string;
        readonly ip: string;
        readonly port: number;
      };
      /** The account to log in as on the target. */
      readonly loginUser: string;
      readonly expiresAt: string;
      readonly remainingSeconds: number;
      /** The Gateway address the second-hop certificate is bound to. */
      readonly sourceAddress: string;
      readonly certificate: string;
    };

/** Exactly the profile this server issues to clients (first hop). */
export function hasFirstHopProfile(cert: DecodedCertificate): boolean {
  const [principal] = cert.principals;
  return (
    UUID.test(cert.keyId) &&
    cert.principals.length === 1 &&
    principal !== undefined &&
    isAllowedPrincipal(principal) &&
    cert.serial > 0n &&
    cert.serial < 1n << 63n &&
    cert.criticalOptions.length === EXPECTED_CRITICAL_OPTIONS.length &&
    cert.criticalOptions.every(
      ([name, value], i) =>
        name === EXPECTED_CRITICAL_OPTIONS[i]?.[0] &&
        value === EXPECTED_CRITICAL_OPTIONS[i]?.[1],
    ) &&
    cert.extensions.length === EXPECTED_EXTENSIONS.length &&
    cert.extensions.every((name, i) => name === EXPECTED_EXTENSIONS[i])
  );
}

@Injectable()
export class SessionsService {
  private readonly logger = new Logger('SessionsService');

  constructor(
    private readonly repository: SessionsRepository,
    private readonly authority: SshCertificateAuthority,
    @Inject(SESSION_CONFIG) private readonly config: SessionConfig | null,
  ) {}

  async checkGrant(input: GrantCheckInput): Promise<GrantCheckView> {
    if (!this.authority.enabled || this.config === null) {
      throw accessUnavailable();
    }
    const refuse = (reason: DenialReason): GrantCheckView => {
      // Fixed code only; certificate and user input are never logged.
      this.logger.warn(`GRANT CHECK DENIED: reason=${reason}`);
      return { allowed: false, reason };
    };
    let certificate: DecodedCertificate;
    try {
      certificate = decodeUserCertificate(input.certificate, this.authority.ca);
    } catch (error: unknown) {
      if (error instanceof CertificateVerificationError) {
        return refuse('invalid_certificate');
      }
      throw error;
    }
    if (!hasFirstHopProfile(certificate)) {
      return refuse('invalid_certificate');
    }
    // The throw-away key must be a new key: never the CA's, never the
    // user's own first-hop key.
    if (
      input.publicKey.blob.equals(this.authority.ca.blob) ||
      input.publicKey.blob.equals(certificate.subject.blob)
    ) {
      throw new BadRequestException(INVALID_REQUEST_MESSAGE);
    }
    const result = await this.repository.claim({
      certificate,
      username: input.username,
      target: input.target,
      publicKey: input.publicKey,
    });
    if (result.kind === 'denied') {
      return refuse(result.reason);
    }
    const { grant } = result;
    return {
      allowed: true,
      sessionId: grant.sessionId,
      target: { hostname: grant.hostname, ip: grant.ip, port: grant.port },
      loginUser: grant.loginUser,
      expiresAt: grant.expiresAt.toISOString(),
      remainingSeconds: grant.remainingSeconds,
      sourceAddress: grant.sourceAddress,
      certificate: grant.certificate,
    };
  }

  async endSession(sessionId: string, input: SessionEndInput): Promise<void> {
    const id = parseSessionId(sessionId);
    const result = await this.repository.end({ sessionId: id, ...input });
    if (result === 'not_found') {
      throw notFound();
    }
  }

  /** 404 unless the session is LIVE. */
  async heartbeat(sessionId: string): Promise<{ terminate: boolean }> {
    const id = parseSessionId(sessionId);
    const result = await this.repository.heartbeat(id);
    if (result === null) {
      throw notFound();
    }
    return { terminate: result.terminate };
  }
}
