import { hkdfSync, randomBytes, randomUUID } from 'node:crypto';
import { JwtService } from '@nestjs/jwt';
import { sign } from 'jsonwebtoken';
import type { AuthConfig } from '../auth-config';
import type { Clock } from '../clock';
import {
  ACCESS_AUDIENCE,
  ACCESS_TOKEN_TTL_SECONDS,
  ENROLLMENT_AUDIENCE,
  ENROLLMENT_TOKEN_TTL_SECONDS,
  InvalidTokenError,
  TOKEN_ISSUER,
  TokenService,
} from './token.service';

const master = randomBytes(32);
const config = { jwtSigningKey: master } as unknown as AuthConfig;

function derived(label: string): Buffer {
  return Buffer.from(
    hkdfSync(
      'sha256',
      master,
      Buffer.alloc(0),
      `zt-gateway/jwt/${label}/v1`,
      32,
    ),
  );
}

const ACCESS_KEY = derived('access');
const ENROLL_KEY = derived('mfa-enrollment');
const FINGERPRINT = randomBytes(32).toString('base64url');

describe('TokenService', () => {
  let now: number;
  const clock: Clock = { nowMs: () => now };
  let tokens: TokenService;
  const userId = randomUUID();

  beforeEach(() => {
    now = 1_900_000_000_000;
    tokens = new TokenService(new JwtService({}), config, clock);
  });

  /** A correctly signed token with arbitrary claims (for claim checks). */
  function forge(
    claims: Record<string, unknown>,
    key: Buffer = ACCESS_KEY,
    header: Record<string, unknown> = {},
    algorithm: 'HS256' | 'HS384' | 'HS512' = 'HS256',
  ): string {
    return sign(claims, key, {
      algorithm,
      header: { alg: algorithm, typ: 'JWT', ...header },
    });
  }

  function accessClaims(
    overrides: Record<string, unknown> = {},
  ): Record<string, unknown> {
    const iat = Math.floor(now / 1000);
    return {
      sub: userId,
      typ: 'access',
      jti: randomUUID(),
      iss: TOKEN_ISSUER,
      aud: ACCESS_AUDIENCE,
      iat,
      exp: iat + ACCESS_TOKEN_TTL_SECONDS,
      ...overrides,
    };
  }

  describe('access tokens', () => {
    it('issues a token valid for exactly 30 minutes with the user UUID as subject', () => {
      const issued = tokens.issueAccessToken(userId);
      expect(issued.expiresIn).toBe(1800);
      expect(issued.expiresAt.getTime()).toBe(now + 1800 * 1000);
      const payload = JSON.parse(
        Buffer.from(issued.token.split('.')[1] ?? '', 'base64url').toString(),
      ) as Record<string, unknown>;
      expect(Object.keys(payload).sort()).toEqual([
        'aud',
        'exp',
        'iat',
        'iss',
        'jti',
        'sub',
        'typ',
      ]);
      expect(payload['sub']).toBe(userId);
      expect(payload['typ']).toBe('access');
      expect(payload['exp']).toBe((payload['iat'] as number) + 1800);
      const verified = tokens.verifyAccessToken(issued.token);
      expect(verified.userId).toBe(userId);
    });

    it('is valid until just before expiry and invalid at expiry', () => {
      const issued = tokens.issueAccessToken(userId);
      now += 1799 * 1000;
      expect(tokens.verifyAccessToken(issued.token).userId).toBe(userId);
      now += 1000;
      expect(() => tokens.verifyAccessToken(issued.token)).toThrow(
        InvalidTokenError,
      );
    });

    it('accepts a correctly forged token (sanity check of the forge helper)', () => {
      expect(tokens.verifyAccessToken(forge(accessClaims())).userId).toBe(
        userId,
      );
    });

    it.each([
      ['missing', undefined],
      ['empty', ''],
      ['not a JWT', 'abc'],
      ['two segments', 'a.b'],
      ['four segments', 'a.b.c.d'],
      ['bad characters', 'a.b.c$'],
      [
        'too long',
        `${'a'.repeat(3000)}.${'b'.repeat(1000)}.${'c'.repeat(200)}`,
      ],
      ['non-string', 42],
    ])('rejects malformed input: %s', (_name, input) => {
      expect(() => tokens.verifyAccessToken(input)).toThrow(InvalidTokenError);
    });

    it('rejects a token with a changed payload (signature mismatch)', () => {
      const [h, , s] = tokens.issueAccessToken(userId).token.split('.');
      const other = Buffer.from(
        JSON.stringify(accessClaims({ sub: randomUUID() })),
      ).toString('base64url');
      expect(() => tokens.verifyAccessToken(`${h}.${other}.${s}`)).toThrow(
        InvalidTokenError,
      );
    });

    it('rejects a token with a changed signature', () => {
      const token = tokens.issueAccessToken(userId).token;
      const last = token.slice(-1) === 'A' ? 'B' : 'A';
      expect(() => tokens.verifyAccessToken(token.slice(0, -1) + last)).toThrow(
        InvalidTokenError,
      );
    });

    it('rejects alg "none" (unsigned token)', () => {
      const header = Buffer.from(
        JSON.stringify({ alg: 'none', typ: 'JWT' }),
      ).toString('base64url');
      const body = Buffer.from(JSON.stringify(accessClaims())).toString(
        'base64url',
      );
      expect(() => tokens.verifyAccessToken(`${header}.${body}.`)).toThrow(
        InvalidTokenError,
      );
      expect(() => tokens.verifyAccessToken(`${header}.${body}.x`)).toThrow(
        InvalidTokenError,
      );
    });

    it.each(['HS384', 'HS512'] as const)(
      'rejects another algorithm (%s) with the right key',
      (alg) => {
        expect(() =>
          tokens.verifyAccessToken(forge(accessClaims(), ACCESS_KEY, {}, alg)),
        ).toThrow(InvalidTokenError);
      },
    );

    it('rejects a token signed with the master key or the enrollment key', () => {
      expect(() =>
        tokens.verifyAccessToken(forge(accessClaims(), master)),
      ).toThrow(InvalidTokenError);
      expect(() =>
        tokens.verifyAccessToken(forge(accessClaims(), ENROLL_KEY)),
      ).toThrow(InvalidTokenError);
    });

    it('rejects extra header fields (kid, jku...)', () => {
      expect(() =>
        tokens.verifyAccessToken(
          forge(accessClaims(), ACCESS_KEY, { kid: 'x' }),
        ),
      ).toThrow(InvalidTokenError);
    });

    it.each([
      ['wrong issuer', { iss: 'someone-else' }],
      ['wrong audience', { aud: 'other-api' }],
      ['audience array', { aud: [ACCESS_AUDIENCE, 'x'] }],
      ['wrong purpose', { typ: 'mfa_enrollment' }],
      ['missing purpose', { typ: undefined }],
      ['subject not a UUID', { sub: 'alice' }],
      ['uppercase UUID subject', { sub: userId.toUpperCase() }],
      ['missing jti', { jti: undefined }],
      ['jti not a UUID', { jti: 'x' }],
      ['extra claim', { roles: ['senior'] }],
      [
        'lifetime longer than 30 minutes',
        { exp: Math.floor(1_900_000_000_000 / 1000) + 3600 },
      ],
      [
        'issued in the future',
        {
          iat: Math.floor(1_900_000_000_000 / 1000) + 60,
          exp: Math.floor(1_900_000_000_000 / 1000) + 60 + 1800,
        },
      ],
      [
        'expired',
        {
          iat: Math.floor(1_900_000_000_000 / 1000) - 1800,
          exp: Math.floor(1_900_000_000_000 / 1000),
        },
      ],
      ['non-integer iat', { iat: 1.5 }],
    ])('rejects mandatory-claim problem: %s', (_name, overrides) => {
      const claims = accessClaims(overrides);
      for (const key of Object.keys(claims)) {
        if (claims[key] === undefined) {
          delete claims[key];
        }
      }
      expect(() => tokens.verifyAccessToken(forge(claims))).toThrow(
        InvalidTokenError,
      );
    });
  });

  describe('enrollment tokens', () => {
    it('are valid for 10 minutes and carry the secret fingerprint', () => {
      const issued = tokens.issueEnrollmentToken(userId, FINGERPRINT);
      expect(issued.expiresIn).toBe(ENROLLMENT_TOKEN_TTL_SECONDS);
      expect(tokens.verifyEnrollmentToken(issued.token)).toEqual({
        userId,
        secretFingerprint: FINGERPRINT,
      });
      now += 600 * 1000;
      expect(() => tokens.verifyEnrollmentToken(issued.token)).toThrow(
        InvalidTokenError,
      );
    });

    it('are never accepted as access tokens, and vice versa', () => {
      const enrollment = tokens.issueEnrollmentToken(userId, FINGERPRINT).token;
      const access = tokens.issueAccessToken(userId).token;
      expect(() => tokens.verifyAccessToken(enrollment)).toThrow(
        InvalidTokenError,
      );
      expect(() => tokens.verifyEnrollmentToken(access)).toThrow(
        InvalidTokenError,
      );
    });

    it('rejects an enrollment-purpose token signed with the access key', () => {
      const iat = Math.floor(now / 1000);
      const claims = {
        sub: userId,
        typ: 'mfa_enrollment',
        sfp: FINGERPRINT,
        jti: randomUUID(),
        iss: TOKEN_ISSUER,
        aud: ENROLLMENT_AUDIENCE,
        iat,
        exp: iat + 600,
      };
      expect(
        tokens.verifyEnrollmentToken(forge(claims, ENROLL_KEY)).userId,
      ).toBe(userId);
      expect(() =>
        tokens.verifyEnrollmentToken(forge(claims, ACCESS_KEY)),
      ).toThrow(InvalidTokenError);
      expect(() =>
        tokens.verifyEnrollmentToken(
          forge({ ...claims, sfp: 'short' }, ENROLL_KEY),
        ),
      ).toThrow(InvalidTokenError);
    });

    it('refuses to issue for a malformed fingerprint or user id', () => {
      expect(() => tokens.issueEnrollmentToken(userId, 'x')).toThrow(
        InvalidTokenError,
      );
      expect(() => tokens.issueAccessToken('alice')).toThrow(InvalidTokenError);
    });
  });

  it('fingerprintsEqual compares in constant time and handles length differences', () => {
    expect(TokenService.fingerprintsEqual(FINGERPRINT, FINGERPRINT)).toBe(true);
    expect(TokenService.fingerprintsEqual(FINGERPRINT, `${FINGERPRINT}x`)).toBe(
      false,
    );
    expect(
      TokenService.fingerprintsEqual(
        FINGERPRINT,
        FINGERPRINT.replace(/.$/, '_'),
      ),
    ).toBe(FINGERPRINT.endsWith('_'));
  });
});
