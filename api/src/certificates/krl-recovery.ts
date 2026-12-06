/**
 * Database side of manual KRL recovery (reconcile step). Runs while the KRL
 * lock is held (ssh-keygen.ts reconcileKrl), so a revocation committed
 * before this read is included, and one committed later is published by the
 * API after the recovered KRL is installed.
 *
 * Serials that must be in the recovered KRL:
 *   - every COMMITTED revocation of this CA (certificates.revoked);
 *   - every certificate named by a CERTIFICATE REVOCATION OUTCOME UNKNOWN
 *     event (--unknown-commit): its revocation may exist only in a KRL that
 *     was lost, because the API publishes the serial even when COMMIT may
 *     have failed. Including it is always safe (it only refuses more).
 *
 * KRL-only revocations whose event is not supplied cannot be found in the
 * database. So unless the operator states that every unknown-COMMIT event
 * was supplied, recovery is REFUSED while any certificate of this CA that is
 * neither revoked in the database nor listed is still valid: certificate
 * authentication stays locked down until those certificates have expired
 * (at most 15 minutes after issuance).
 */
import { KrlRecoveryError, type SerialRange } from './ssh-keygen';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SERIAL = /^[0-9]{1,19}$/;

/** The subset of pg's Client used here (parameterised queries only). */
export interface Queryable {
  query<R>(text: string, values: unknown[]): Promise<{ rows: R[] }>;
}

export interface RecoveryOptions {
  /** Certificate ids from CERTIFICATE REVOCATION OUTCOME UNKNOWN events. */
  readonly unknownCommitIds: readonly string[];
  /** Operator statement: every such event since the base KRL is supplied. */
  readonly unknownCommitsComplete: boolean;
}

function toSerial(raw: string): bigint {
  if (!SERIAL.test(raw)) {
    throw new KrlRecoveryError('inconsistent certificate data');
  }
  return BigInt(raw);
}

function listed(serial: bigint, ranges: readonly SerialRange[]): boolean {
  return ranges.some(([low, high]) => serial >= low && serial <= high);
}

/**
 * Collects the serials the recovered KRL must list, or refuses.
 * @param krlRanges serial ranges of this CA already taken from trusted KRLs
 */
export async function collectRevocations(
  db: Queryable,
  caFingerprint: string,
  options: RecoveryOptions,
  krlRanges: readonly SerialRange[],
): Promise<bigint[]> {
  if (options.unknownCommitIds.some((id) => !UUID.test(id))) {
    throw new KrlRecoveryError('an unknown-commit certificate id is invalid');
  }
  const committed = await db.query<{ serial: string }>(
    `SELECT serial::text AS serial FROM gateway.certificates
      WHERE ca_fingerprint = $1 AND revoked`,
    [caFingerprint],
  );
  const serials = committed.rows.map((row) => toSerial(row.serial));

  const ids = [...new Set(options.unknownCommitIds)];
  if (ids.length > 0) {
    const named = await db.query<{
      id: string;
      serial: string;
      ca_fingerprint: string;
    }>(
      `SELECT id::text AS id, serial::text AS serial, ca_fingerprint
         FROM gateway.certificates WHERE id = ANY($1::uuid[])`,
      [ids],
    );
    if (
      named.rows.length !== ids.length ||
      named.rows.some((row) => row.ca_fingerprint !== caFingerprint)
    ) {
      throw new KrlRecoveryError(
        'an unknown-commit certificate id is not a certificate of this CA',
      );
    }
    serials.push(...named.rows.map((row) => toSerial(row.serial)));
  }

  if (!options.unknownCommitsComplete) {
    const open = await db.query<{ serial: string; valid_until: Date }>(
      `SELECT serial::text AS serial, valid_until
         FROM gateway.certificates
        WHERE ca_fingerprint = $1 AND NOT revoked AND valid_until > now()`,
      [caFingerprint],
    );
    const atRisk = open.rows.filter((row) => {
      const serial = toSerial(row.serial);
      return !serials.includes(serial) && !listed(serial, krlRanges);
    });
    if (atRisk.length > 0) {
      const until = atRisk
        .map((row) => row.valid_until.getTime())
        .reduce((a, b) => Math.max(a, b));
      throw new KrlRecoveryError(
        `${atRisk.length} unrevoked certificate(s) of this CA are still valid ` +
          `until ${new Date(until).toISOString()} and may have a KRL-only ` +
          'revocation; supply every CERTIFICATE REVOCATION OUTCOME UNKNOWN ' +
          'certificate id with --unknown-commit and --unknown-commits-complete, ' +
          'or run reconcile again after that time',
      );
    }
  }
  return serials;
}
