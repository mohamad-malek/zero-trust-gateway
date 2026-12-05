/**
 * Per-source request throttle for the unauthenticated credential endpoints
 * (login, MFA enrollment and MFA verification).
 *
 * - The source is the TCP peer address of the connection. Forwarding
 *   headers such as X-Forwarded-For are never read, so a client cannot pick
 *   its own source. Behind the planned local reverse proxy every request
 *   would share the proxy's address; a trusted-proxy setting must be added
 *   together with the proxy.
 * - Fixed window per source; every attempt counts (valid or not).
 * - Memory is bounded: at most `maxSources` entries. When full, expired
 *   entries are removed first, then the oldest entry.
 * - State is per process and is lost on restart. It complements, and does
 *   not replace, the persistent per-account lockout in the database.
 */
import { Inject, Injectable } from '@nestjs/common';
import { AUTH_CLOCK, type Clock } from '../clock';

export interface SourceThrottleOptions {
  readonly maxAttempts: number;
  readonly windowMs: number;
  readonly maxSources: number;
}

export const SOURCE_THROTTLE_OPTIONS = Symbol('SOURCE_THROTTLE_OPTIONS');

export const DEFAULT_SOURCE_THROTTLE: SourceThrottleOptions = Object.freeze({
  maxAttempts: 10,
  windowMs: 60_000,
  maxSources: 10_000,
});

interface Bucket {
  count: number;
  windowStart: number;
}

/** Canonical form of a socket peer address (IPv4-mapped IPv6 → IPv4). */
export function normaliseSource(address: string | undefined): string {
  if (address === undefined || address === '') {
    return 'unknown';
  }
  const mapped = /^::ffff:(\d{1,3}(\.\d{1,3}){3})$/i.exec(address);
  return mapped?.[1] ?? address.toLowerCase();
}

@Injectable()
export class SourceThrottle {
  private readonly buckets = new Map<string, Bucket>();

  constructor(
    @Inject(SOURCE_THROTTLE_OPTIONS)
    private readonly options: SourceThrottleOptions,
    @Inject(AUTH_CLOCK) private readonly clock: Clock,
  ) {}

  /** Counts one attempt; returns false when the source is over its limit. */
  tryAcquire(source: string): boolean {
    const now = this.clock.nowMs();
    let bucket = this.buckets.get(source);
    if (
      bucket !== undefined &&
      now - bucket.windowStart >= this.options.windowMs
    ) {
      this.buckets.delete(source);
      bucket = undefined;
    }
    if (bucket === undefined) {
      this.makeRoom(now);
      bucket = { count: 0, windowStart: now };
      this.buckets.set(source, bucket);
    }
    bucket.count += 1;
    return bucket.count <= this.options.maxAttempts;
  }

  get size(): number {
    return this.buckets.size;
  }

  private makeRoom(now: number): void {
    if (this.buckets.size < this.options.maxSources) {
      return;
    }
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.windowStart >= this.options.windowMs) {
        this.buckets.delete(key);
      }
    }
    while (this.buckets.size >= this.options.maxSources) {
      const oldest = this.buckets.keys().next();
      if (oldest.done === true) {
        break;
      }
      this.buckets.delete(oldest.value);
    }
  }
}
