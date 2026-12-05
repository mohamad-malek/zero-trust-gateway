/**
 * In-memory stand-in for an attempt lock (unit tests only). `lose()`
 * simulates losing the lock: `held` becomes false, `signal` aborts and
 * transactions are refused, like a lock whose database session ended.
 */
import {
  AttemptLockLostError,
  type AttemptLockHandle,
  type SqlExec,
} from '../../src/auth/attempt-lock';

export class FakeAttemptLock implements AttemptLockHandle {
  held = true;
  readonly backendPid = null;
  private released = false;
  private readonly controller = new AbortController();

  constructor(
    private readonly onRelease: () => void = () => undefined,
    private readonly exec: SqlExec = <T>() => Promise.resolve([] as T[]),
  ) {}

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  lose(): void {
    this.held = false;
    this.controller.abort(new AttemptLockLostError());
  }

  transaction<T>(work: (exec: SqlExec) => Promise<T>): Promise<T> {
    return this.held
      ? work(this.exec)
      : Promise.reject(new AttemptLockLostError());
  }

  release(): Promise<void> {
    if (this.released) return Promise.resolve();
    this.released = true;
    this.held = false; // like the real lock: a released lock is not held
    this.onRelease();
    return Promise.resolve();
  }
}
