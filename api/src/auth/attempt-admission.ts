/**
 * Attempt admission for every credential check (login password and TOTP,
 * enrollment password, MFA confirmation code).
 *
 *   1. take the account's attempt lock (AccountAttemptLocks), without
 *      waiting: if another attempt for the account is in progress, refuse
 *      at once ('attempt_in_progress'), before any check;
 *   2. read the account state on the locked row at the current database
 *      time (AccountStateRepository.readAdmission), in a transaction on the
 *      lock session: administrative LOCKED, an active temporary lockout, or
 *      MAX_FAILED_ATTEMPTS confirmed failures in the current window refuse
 *      the attempt;
 *   3. otherwise return an Attempt. The caller performs the check, writes
 *      its result at most once (recordFailure or completeLogin) and always
 *      calls end() (in a finally block), which releases the lock.
 *
 * Every write that decides or records the attempt runs through
 * Attempt.transaction(), i.e. on the session that owns the account's lock
 * (see attempt-lock.ts): it cannot take effect once the lock is lost. A lost
 * lock also aborts `signal`; callers check assertHeld() before starting a
 * credential check and cancel an in-flight directory bind on abort.
 *
 * Admission writes nothing: an attempt in progress is never part of the
 * failure counter, so pending attempts cannot start a lockout. Only
 * confirmed failures are counted.
 */
import { randomUUID } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import {
  AccountStateRepository,
  type AdmissionRefusal,
  type FailureState,
} from './account-state.repository';
import {
  AccountAttemptLocks,
  AttemptLockLostError,
  type AttemptLockHandle,
  type SqlExec,
} from './attempt-lock';

/** Thrown when an attempt's result would be written a second time. */
export class AttemptAlreadySettledError extends Error {
  constructor() {
    super('attempt already settled');
    this.name = 'AttemptAlreadySettledError';
  }
}

/** One admitted credential attempt. Holds the account's attempt lock. */
export class Attempt {
  /** Random, non-secret id: correlates log lines for this attempt. */
  readonly id = randomUUID();
  private settled = false;

  constructor(
    readonly userId: string,
    /** Failure state of the account when the attempt was admitted. */
    readonly admittedState: FailureState,
    private readonly lock: AttemptLockHandle,
  ) {}

  /** Aborted when the attempt loses its account lock. */
  get signal(): AbortSignal {
    return this.lock.signal;
  }

  /** True while the attempt (as far as this process knows) owns the lock. */
  get held(): boolean {
    return this.lock.held;
  }

  /** Server process id of the lock session, for reconciliation logs. */
  get backendPid(): number | null {
    return this.lock.backendPid;
  }

  /**
   * Call before starting a credential check.
   * @throws AttemptLockLostError if the lock is known to be lost.
   */
  assertHeld(): void {
    if (!this.lock.held) {
      throw new AttemptLockLostError();
    }
  }

  /** A transaction on the lock-owning session (fenced, see header). */
  transaction<T>(work: (exec: SqlExec) => Promise<T>): Promise<T> {
    return this.lock.transaction(work);
  }

  /**
   * Claims the attempt's single result write. Called by the repository
   * before recordFailure or completeLogin writes anything.
   * @throws AttemptAlreadySettledError on a second call.
   */
  settle(): void {
    if (this.settled) {
      throw new AttemptAlreadySettledError();
    }
    this.settled = true;
  }

  /** Releases the attempt lock. Idempotent; never throws. */
  async end(): Promise<void> {
    await this.lock.release();
  }
}

export type AdmissionResult =
  | { readonly kind: 'admitted'; readonly attempt: Attempt }
  | { readonly kind: 'refused'; readonly reason: AdmissionRefusal };

@Injectable()
export class AttemptAdmission {
  constructor(
    private readonly locks: AccountAttemptLocks,
    private readonly accounts: AccountStateRepository,
  ) {}

  /** @throws database errors (the caller fails closed); the lock is released. */
  async admit(userId: string): Promise<AdmissionResult> {
    const lock = await this.locks.tryAcquire(userId);
    if (lock === null) {
      return { kind: 'refused', reason: 'attempt_in_progress' };
    }
    try {
      const state = await lock.transaction((exec) =>
        this.accounts.readAdmission(exec, userId),
      );
      if (state.kind === 'refused') {
        await lock.release();
        return state;
      }
      return {
        kind: 'admitted',
        attempt: new Attempt(userId, state.failureState, lock),
      };
    } catch (error: unknown) {
      await lock.release();
      throw error;
    }
  }
}
