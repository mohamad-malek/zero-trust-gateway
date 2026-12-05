import {
  base32Encode,
  generateTotpSecret,
  otpauthUri,
  timeStepAt,
  totpAt,
  verifyTotp,
} from './totp';

/** RFC 6238 appendix B seed for SHA-1: ASCII "12345678901234567890". */
const RFC_SECRET = base32Encode(Buffer.from('12345678901234567890', 'ascii'));

describe('TOTP', () => {
  it('base32 encoding matches RFC 4648 test vectors (no padding)', () => {
    expect(base32Encode(Buffer.from(''))).toBe('');
    expect(base32Encode(Buffer.from('f'))).toBe('MY');
    expect(base32Encode(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
  });

  it('matches the RFC 6238 SHA-1 vectors (last 6 digits)', () => {
    // 8-digit values from RFC 6238 appendix B: 94287082, 07081804, 14050471.
    expect(totpAt(RFC_SECRET, 59_000)).toBe('287082');
    expect(totpAt(RFC_SECRET, 1_111_111_109_000)).toBe('081804');
    expect(totpAt(RFC_SECRET, 1_111_111_111_000)).toBe('050471');
  });

  it('generates 160-bit secrets (32 base32 characters) that differ', () => {
    const secrets = new Set(
      Array.from({ length: 20 }, () => generateTotpSecret()),
    );
    expect(secrets.size).toBe(20);
    for (const secret of secrets) {
      expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    }
  });

  describe('time-step tolerance (30 s steps, at most one adjacent step)', () => {
    const secret = generateTotpSecret();
    const stepStart = 1_800_000_000 * 1000; // a step boundary (divisible by 30 s)
    const step = timeStepAt(stepStart);
    const code = totpAt(secret, stepStart);

    it('returns the exact matched step for the current step', () => {
      expect(verifyTotp(secret, code, stepStart)).toBe(step);
      expect(verifyTotp(secret, code, stepStart + 29_999)).toBe(step);
    });

    it('accepts the previous step (code generated 1 step earlier)', () => {
      expect(verifyTotp(secret, code, stepStart + 30_000)).toBe(step);
      expect(verifyTotp(secret, code, stepStart + 59_999)).toBe(step);
    });

    it('accepts the next step (client clock 1 step ahead)', () => {
      expect(verifyTotp(secret, code, stepStart - 1)).toBe(step);
      expect(verifyTotp(secret, code, stepStart - 30_000)).toBe(step);
    });

    it('rejects codes two or more steps away', () => {
      expect(verifyTotp(secret, code, stepStart + 60_000)).toBeNull();
      expect(verifyTotp(secret, code, stepStart - 30_001)).toBeNull();
      expect(verifyTotp(secret, code, stepStart + 3_600_000)).toBeNull();
    });

    it('rejects a step at or before afterStep (replay protection)', () => {
      expect(verifyTotp(secret, code, stepStart, step)).toBeNull();
      expect(verifyTotp(secret, code, stepStart, step + 1)).toBeNull();
      expect(verifyTotp(secret, code, stepStart, step - 1)).toBe(step);
    });

    it('rejects a code made with another secret', () => {
      const other = generateTotpSecret();
      expect(verifyTotp(other, code, stepStart)).toBeNull();
    });
  });

  it.each([
    '',
    '12345',
    '1234567',
    'abcdef',
    ' 123456',
    '12345a',
    '１２３４５６',
  ])('rejects malformed code %j', (code) => {
    expect(verifyTotp(generateTotpSecret(), code, Date.now())).toBeNull();
  });

  it('builds an otpauth URI with issuer, label and parameters', () => {
    const uri = otpauthUri('alice', 'JBSWY3DPEHPK3PXP');
    expect(uri).toMatch(/^otpauth:\/\/totp\//);
    expect(uri).toContain('secret=JBSWY3DPEHPK3PXP');
    expect(uri).toContain('issuer=Zero-Trust%20Gateway');
    // Non-default values would be written; defaults (6 / 30 / SHA1) may be omitted.
    const params = new URL(uri).searchParams;
    expect(params.get('digits') ?? '6').toBe('6');
    expect(params.get('period') ?? '30').toBe('30');
    expect((params.get('algorithm') ?? 'SHA1').toUpperCase()).toBe('SHA1');
  });
});
