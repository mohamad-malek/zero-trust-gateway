/**
 * Periodic reconciliation of stale LIVE session rows (the shell process
 * died before it could report the end: SIGKILL, crash, host reboot).
 *
 * Safe rule (session-admin.repository.ts): only rows whose deadline passed
 * more than RECONCILE_AFTER_DEADLINE_SECONDS ago are ended. By then the
 * `timeout` wrapper has ended ssh, so the row no longer describes a running
 * connection. A missing heartbeat alone never ends a row (it is only shown
 * as "heartbeatStale" to administrators). The recording of such a session
 * has no reported digest, so it is not offered for playback.
 *
 * Runs only when gateway sessions are configured; the timer does not keep
 * the process alive, and failures are logged (fixed text) and retried at
 * the next period.
 */
import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
  type OnModuleInit,
} from '@nestjs/common';
import { safeCause } from '../common/safe-log-events';
import { SESSION_CONFIG, type SessionConfig } from './session-config';
import { SessionAdminRepository } from './session-admin.repository';

export const RECONCILE_PERIOD_MS = 60_000;

@Injectable()
export class SessionReconciler implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('SessionReconciler');
  private timer: NodeJS.Timeout | undefined;
  private running = false;

  constructor(
    private readonly repository: SessionAdminRepository,
    @Inject(SESSION_CONFIG) private readonly config: SessionConfig | null,
  ) {}

  onModuleInit(): void {
    if (this.config === null) return;
    this.timer = setInterval(() => void this.runOnce(), RECONCILE_PERIOD_MS);
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
  }

  /** One pass; returns the number of rows ended (0 on failure). */
  async runOnce(): Promise<number> {
    if (this.running) return 0;
    this.running = true;
    try {
      const ended = await this.repository.reconcileStale();
      if (ended > 0) {
        this.logger.warn(`SESSIONS RECONCILED: count=${ended}`);
      }
      return ended;
    } catch (error: unknown) {
      this.logger.warn(`SESSION RECONCILE FAILED (cause=${safeCause(error)})`);
      return 0;
    } finally {
      this.running = false;
    }
  }
}
