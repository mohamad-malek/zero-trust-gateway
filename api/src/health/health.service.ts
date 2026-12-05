import { Injectable } from '@nestjs/common';

export interface HealthStatus {
  readonly status: 'ok';
}

/**
 * Liveness check only: it reports that the API process is running and can
 * serve HTTP requests. It does not check the database, LDAP, SSH CA or any
 * other dependency, so it must not be used as a readiness signal.
 */
@Injectable()
export class HealthService {
  check(): HealthStatus {
    return { status: 'ok' };
  }
}
