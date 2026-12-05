/** Time source for authentication decisions (replaced in tests). */
export interface Clock {
  nowMs(): number;
}

export const AUTH_CLOCK = Symbol('AUTH_CLOCK');

export const systemClock: Clock = Object.freeze({
  nowMs: (): number => Date.now(),
});
