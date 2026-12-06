/**
 * Trusted source address of an access request.
 *
 * The address is the TCP peer of the connection, normalised exactly like
 * the authentication throttle does (IPv4-mapped IPv6 becomes IPv4).
 * Forwarding headers (X-Forwarded-For, X-Real-IP, Forwarded) are NEVER
 * read: a client cannot choose the address that is recorded.
 *
 * The API listens on loopback only. When the planned TLS reverse proxy is
 * added in front of it, every request will come from the proxy's address;
 * using the client's real address will then need an explicit trusted-proxy
 * setting (only the proxy's own peer address may supply it). Until then the
 * recorded address is the direct peer.
 *
 * The value must be a single IPv4 or IPv6 host address that PostgreSQL's
 * INET type stores as one host (/32 or /128). Anything else (no address,
 * a zone index such as "%eth0", an unparsable value) is refused: the
 * request fails closed (503) instead of recording an untrusted value.
 */
import { isIP } from 'node:net';
import type { Request } from 'express';
import { requestSource } from '../auth/guards/request-context';

export class UntrustedSourceAddressError extends Error {
  constructor() {
    super('connection source address is not a valid host address');
    this.name = 'UntrustedSourceAddressError';
  }
}

/** A normalised address accepted for storage as INET, or an error. */
export function validatedSourceAddress(address: string): string {
  if (address.length > 45 || address.includes('%') || isIP(address) === 0) {
    throw new UntrustedSourceAddressError();
  }
  return address;
}

/** The request's TCP peer address, validated for storage. */
export function trustedSourceAddress(request: Request): string {
  return validatedSourceAddress(requestSource(request));
}
