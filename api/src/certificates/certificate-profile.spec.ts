import {
  BACKDATE_SECONDS,
  certificateValidity,
  isAllowedPrincipal,
  MAX_CERTIFICATE_MINUTES,
  newSerial,
} from './certificate-profile';

describe('certificate profile', () => {
  describe('isAllowedPrincipal', () => {
    it.each(['alice', 't1-ab12cd34', '_svc', 'a.b-c_d', 'x'.repeat(32)])(
      'accepts %s',
      (name) => expect(isAllowedPrincipal(name)).toBe(true),
    );
    it.each([
      'root',
      'sna12-test',
      'Alice',
      '-o',
      '1abc',
      '',
      'a b',
      'a,b',
      'a\n',
      'x'.repeat(33),
      'café',
      null,
      42,
    ])('refuses %p', (name) => expect(isAllowedPrincipal(name)).toBe(false));
  });

  describe('newSerial', () => {
    it('is in 1 .. 2^63-1 and skips 0', () => {
      const zeros = Buffer.alloc(8);
      const ones = Buffer.alloc(8, 0xff);
      const draws = [zeros, ones];
      expect(newSerial(() => draws.shift() ?? ones)).toBe((1n << 63n) - 1n);
      for (let i = 0; i < 100; i += 1) {
        const s = newSerial();
        expect(s > 0n && s < 1n << 63n).toBe(true);
      }
    });
  });

  describe('certificateValidity', () => {
    const now = new Date('2026-12-06T12:00:00.750Z');
    const minutes = (d: { validFrom: Date; validUntil: Date }): number =>
      (d.validUntil.getTime() - d.validFrom.getTime()) / 60_000;

    it('backdates 30 s and caps the WHOLE window at 15 minutes', () => {
      const v = certificateValidity({
        now,
        decidedAt: now,
        approvedMinutes: 60,
        currentMinutes: 60,
      });
      expect(v?.validFrom.toISOString()).toBe('2026-12-06T11:59:30.000Z');
      expect(v?.validUntil.toISOString()).toBe('2026-12-06T12:14:30.000Z');
      expect(v && minutes(v)).toBe(MAX_CERTIFICATE_MINUTES);
      expect(BACKDATE_SECONDS).toBe(30);
    });

    it('never passes the current (reduced) session limit', () => {
      const v = certificateValidity({
        now,
        decidedAt: now,
        approvedMinutes: 30,
        currentMinutes: 5,
      });
      expect(v?.validUntil.toISOString()).toBe('2026-12-06T12:05:00.000Z');
    });

    it('never passes the approved request window (decided_at + minutes)', () => {
      const v = certificateValidity({
        now,
        decidedAt: new Date('2026-12-06T11:50:00.000Z'),
        approvedMinutes: 12,
        currentMinutes: 60,
      });
      expect(v?.validUntil.toISOString()).toBe('2026-12-06T12:02:00.000Z');
    });

    it('returns null when no time is left', () => {
      expect(
        certificateValidity({
          now,
          decidedAt: new Date('2026-12-06T11:40:00.000Z'),
          approvedMinutes: 20,
          currentMinutes: 60,
        }),
      ).toBeNull();
    });
  });
});
