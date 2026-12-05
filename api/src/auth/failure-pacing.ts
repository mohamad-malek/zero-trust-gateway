/**
 * Bounded response pacing for refused credential checks.
 *
 * A refused login or enrollment may or may not have involved a directory
 * password bind (no bind is made for unknown, unprovisioned, disabled or
 * locked identities). A 401 response is therefore held back until at least
 * `minFailureMs` after the request started. The added delay is bounded by
 * that value; slower refusals are not delayed further. This narrows timing
 * differences but does not make responses indistinguishable.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { HttpException, HttpStatus, Inject, Injectable } from '@nestjs/common';
import { MIN_FAILURE_RESPONSE_MS } from './auth.constants';

export interface FailurePacingOptions {
  readonly minFailureMs: number;
}

export const FAILURE_PACING = Symbol('FAILURE_PACING');

export const DEFAULT_FAILURE_PACING: FailurePacingOptions = Object.freeze({
  minFailureMs: MIN_FAILURE_RESPONSE_MS,
});

@Injectable()
export class FailurePacer {
  constructor(
    @Inject(FAILURE_PACING) private readonly options: FailurePacingOptions,
  ) {}

  /** Runs `work`; a 401 it throws is delayed to the minimum duration. */
  async run<T>(work: () => Promise<T>): Promise<T> {
    const started = performance.now();
    try {
      return await work();
    } catch (error: unknown) {
      if (
        error instanceof HttpException &&
        error.getStatus() === (HttpStatus.UNAUTHORIZED as number)
      ) {
        const remaining =
          this.options.minFailureMs - (performance.now() - started);
        if (remaining > 0) {
          await sleep(remaining);
        }
      }
      throw error;
    }
  }
}
