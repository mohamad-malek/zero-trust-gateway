/**
 * JSON Web Tokens (HS256, @nestjs/jwt).
 *
 * Two token purposes exist, and they can never be swapped:
 *   access          30 minutes; the only token accepted by protected routes
 *   mfa_enrollment  10 minutes; accepted only by POST /auth/mfa/verify
 *
 * Separation is enforced three times: each purpose has its own signing key
 * (HKDF-SHA256 from the configured master key), its own audience, and its
 * own `typ` claim. Verification also pins the algorithm, issuer, exact
 * claim set, claim types and the exact lifetime. No refresh tokens exist.
 */
import { hkdfSync, randomUUID, timingSafeEqual } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { AUTH_CONFIG } from '../auth.constants';
import type { AuthConfig } from '../auth-config';
import { AUTH_CLOCK, type Clock } from '../clock';

export const TOKEN_ISSUER = 'zero-trust-gateway';
export const ACCESS_AUDIENCE = 'zero-trust-gateway-api';
export const ENROLLMENT_AUDIENCE = 'zero-trust-gateway-mfa-enrollment';
export const ACCESS_TOKEN_TTL_SECONDS = 30 * 60;
export const ENROLLMENT_TOKEN_TTL_SECONDS = 10 * 60;
const MAX_TOKEN_LENGTH = 4096;
const JWT_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const FINGERPRINT_PATTERN = /^[A-Za-z0-9_-]{43}$/;

type Purpose = 'access' | 'mfa_enrollment';

const PURPOSES: Readonly<
  Record<Purpose, { audience: string; ttl: number; claims: readonly string[] }>
> = Object.freeze({
  access: {
    audience: ACCESS_AUDIENCE,
    ttl: ACCESS_TOKEN_TTL_SECONDS,
    claims: ['aud', 'exp', 'iat', 'iss', 'jti', 'sub', 'typ'],
  },
  mfa_enrollment: {
    audience: ENROLLMENT_AUDIENCE,
    ttl: ENROLLMENT_TOKEN_TTL_SECONDS,
    claims: ['aud', 'exp', 'iat', 'iss', 'jti', 'sfp', 'sub', 'typ'],
  },
});

/** Raised for every invalid token; the reason is never sent to clients. */
export class InvalidTokenError extends Error {
  constructor() {
    super('Invalid token');
    this.name = 'InvalidTokenError';
  }
}

export interface IssuedToken {
  readonly token: string;
  readonly expiresAt: Date;
  readonly expiresIn: number;
}

export interface VerifiedAccessToken {
  readonly userId: string;
  readonly tokenId: string;
  readonly expiresAt: Date;
}

export interface VerifiedEnrollmentToken {
  readonly userId: string;
  /** base64url SHA-256 of the pending MFA envelope this token is bound to. */
  readonly secretFingerprint: string;
}

@Injectable()
export class TokenService {
  private readonly keys: Readonly<Record<Purpose, Buffer>>;

  constructor(
    private readonly jwt: JwtService,
    @Inject(AUTH_CONFIG) config: AuthConfig,
    @Inject(AUTH_CLOCK) private readonly clock: Clock,
  ) {
    const derive = (label: string): Buffer =>
      Buffer.from(
        hkdfSync(
          'sha256',
          config.jwtSigningKey,
          Buffer.alloc(0),
          `zt-gateway/jwt/${label}/v1`,
          32,
        ),
      );
    this.keys = Object.freeze({
      access: derive('access'),
      mfa_enrollment: derive('mfa-enrollment'),
    });
  }

  issueAccessToken(userId: string): IssuedToken {
    return this.issue('access', userId, {});
  }

  issueEnrollmentToken(userId: string, secretFingerprint: string): IssuedToken {
    if (!FINGERPRINT_PATTERN.test(secretFingerprint)) {
      throw new InvalidTokenError();
    }
    return this.issue('mfa_enrollment', userId, { sfp: secretFingerprint });
  }

  verifyAccessToken(token: unknown): VerifiedAccessToken {
    const claims = this.verify('access', token);
    return {
      userId: claims['sub'] as string,
      tokenId: claims['jti'] as string,
      expiresAt: new Date((claims['exp'] as number) * 1000),
    };
  }

  verifyEnrollmentToken(token: unknown): VerifiedEnrollmentToken {
    const claims = this.verify('mfa_enrollment', token);
    return {
      userId: claims['sub'] as string,
      secretFingerprint: claims['sfp'] as string,
    };
  }

  /** Constant-time comparison of two secret fingerprints. */
  static fingerprintsEqual(a: string, b: string): boolean {
    const left = Buffer.from(a);
    const right = Buffer.from(b);
    return left.length === right.length && timingSafeEqual(left, right);
  }

  private issue(
    purpose: Purpose,
    userId: string,
    extra: Record<string, string>,
  ): IssuedToken {
    if (!UUID_PATTERN.test(userId)) {
      throw new InvalidTokenError();
    }
    const { audience, ttl } = PURPOSES[purpose];
    const iat = Math.floor(this.clock.nowMs() / 1000);
    const token = this.jwt.sign(
      { ...extra, typ: purpose, iat, exp: iat + ttl },
      {
        secret: this.keys[purpose],
        algorithm: 'HS256',
        issuer: TOKEN_ISSUER,
        audience,
        subject: userId,
        jwtid: randomUUID(),
      },
    );
    return { token, expiresAt: new Date((iat + ttl) * 1000), expiresIn: ttl };
  }

  private verify(purpose: Purpose, token: unknown): Record<string, unknown> {
    if (
      typeof token !== 'string' ||
      token.length > MAX_TOKEN_LENGTH ||
      !JWT_SHAPE.test(token)
    ) {
      throw new InvalidTokenError();
    }
    const { audience, ttl, claims: expected } = PURPOSES[purpose];
    let claims: Record<string, unknown>;
    try {
      this.checkHeader(token);
      claims = this.jwt.verify<Record<string, unknown>>(token, {
        secret: this.keys[purpose],
        algorithms: ['HS256'],
        issuer: TOKEN_ISSUER,
        audience,
        clockTimestamp: Math.floor(this.clock.nowMs() / 1000),
        clockTolerance: 0,
        ignoreExpiration: false,
        ignoreNotBefore: false,
      });
    } catch {
      throw new InvalidTokenError();
    }
    const now = Math.floor(this.clock.nowMs() / 1000);
    const keys = Object.keys(claims).sort();
    const iat = claims['iat'];
    const exp = claims['exp'];
    if (
      keys.length !== expected.length ||
      keys.some((key, index) => key !== expected[index]) ||
      claims['typ'] !== purpose ||
      claims['iss'] !== TOKEN_ISSUER ||
      claims['aud'] !== audience ||
      typeof claims['sub'] !== 'string' ||
      !UUID_PATTERN.test(claims['sub']) ||
      typeof claims['jti'] !== 'string' ||
      !UUID_PATTERN.test(claims['jti']) ||
      !Number.isSafeInteger(iat) ||
      !Number.isSafeInteger(exp) ||
      (exp as number) - (iat as number) !== ttl ||
      (iat as number) > now ||
      (exp as number) <= now ||
      (purpose === 'mfa_enrollment' &&
        (typeof claims['sfp'] !== 'string' ||
          !FINGERPRINT_PATTERN.test(claims['sfp'])))
    ) {
      throw new InvalidTokenError();
    }
    return claims;
  }

  /** The protected header must be exactly {"alg":"HS256","typ":"JWT"}. */
  private checkHeader(token: string): void {
    const encoded = token.slice(0, token.indexOf('.'));
    const header: unknown = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8'),
    );
    if (
      typeof header !== 'object' ||
      header === null ||
      Array.isArray(header) ||
      Object.keys(header).sort().join(',') !== 'alg,typ' ||
      (header as Record<string, unknown>)['alg'] !== 'HS256' ||
      (header as Record<string, unknown>)['typ'] !== 'JWT'
    ) {
      throw new InvalidTokenError();
    }
  }
}
