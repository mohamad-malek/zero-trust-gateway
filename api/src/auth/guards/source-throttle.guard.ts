import {
  Injectable,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import type { Request } from 'express';
import { tooManyRequests } from '../auth-errors';
import { SourceThrottle } from '../throttle/source-throttle';
import { requestSource } from './request-context';

/** Rejects a source that exceeded its attempt budget (429, generic body). */
@Injectable()
export class SourceThrottleGuard implements CanActivate {
  constructor(private readonly throttle: SourceThrottle) {}

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<Request>();
    if (!this.throttle.tryAcquire(requestSource(request))) {
      throw tooManyRequests();
    }
    return true;
  }
}
