import { performance } from 'node:perf_hooks';
import { BadRequestException } from '@nestjs/common';
import { authFailed } from './auth-errors';
import { FailurePacer } from './failure-pacing';

async function elapsed(work: () => Promise<unknown>): Promise<number> {
  const started = performance.now();
  await work().catch(() => undefined);
  return performance.now() - started;
}

describe('FailurePacer', () => {
  const pacer = new FailurePacer({ minFailureMs: 80 });

  it('holds a fast 401 back to the minimum duration', async () => {
    const ms = await elapsed(() =>
      pacer.run(() => Promise.reject(authFailed())),
    );
    expect(ms).toBeGreaterThanOrEqual(75);
  });

  it('adds nothing to a 401 that is already slower than the minimum', async () => {
    const ms = await elapsed(() =>
      pacer.run(async () => {
        await new Promise((resolve) => setTimeout(resolve, 120));
        throw authFailed();
      }),
    );
    expect(ms).toBeGreaterThanOrEqual(115);
    expect(ms).toBeLessThan(190);
  });

  it('does not delay successes or other errors', async () => {
    expect(
      await elapsed(() => pacer.run(() => Promise.resolve(1))),
    ).toBeLessThan(40);
    expect(
      await elapsed(() =>
        pacer.run(() => Promise.reject(new BadRequestException())),
      ),
    ).toBeLessThan(40);
  });

  it('passes the original error through unchanged', async () => {
    const error = authFailed();
    await expect(pacer.run(() => Promise.reject(error))).rejects.toBe(error);
  });
});
