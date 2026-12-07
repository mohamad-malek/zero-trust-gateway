/**
 * Trusted reverse proxy boundary (nginx on this host).
 *
 * Behind nginx every TCP peer is 127.0.0.1, so the real client address has
 * to come from nginx. It is trusted only when the request proves it comes
 * from nginx. Proof is a shared secret: nginx sends it in X-GW-Proxy-Token,
 * and the API holds only its SHA-256 (GW_PROXY_TOKEN_SHA256), compared in
 * constant time. Whoever can read the nginx configuration that holds the
 * secret (root) is the authority for client addresses.
 *
 *   - No X-GW-Proxy-Token: a direct caller (gateway shell, operator, any
 *     local process). Its own TCP peer is its address. Every forwarding
 *     header it sends, X-GW-Client-IP included, is ignored.
 *   - A token header that appears twice: refused (400), never compared.
 *   - A wrong or malformed token, or a non-loopback peer: refused (401).
 *   - A valid token: X-GW-Client-IP must be present once and be one plain
 *     IPv4 or IPv6 host address, otherwise 400. The address is kept in a
 *     server-side map keyed by the request object (a client cannot set it);
 *     both headers are then removed from the request.
 *   - The internal endpoints refuse a proxied request (see
 *     InternalServiceGuard): they are for local callers only.
 *
 * With GW_PROXY_TOKEN_SHA256 unset (direct mode) this middleware is not
 * installed and every header is ignored; a set but empty or malformed value
 * stops startup. Limitation: if nginx is misconfigured and stops
 * sending the token, requests silently fall back to the direct-caller case
 * (client address 127.0.0.1, one shared throttle bucket). That fails safe
 * (nothing is trusted) but loses attribution, so it is tested after
 * deployment. Nothing in this file logs a header value.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { BlockList, isIP } from 'node:net';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { TrustedProxyConfig } from '../../config/app-config';
import { AUTH_REQUIRED_MESSAGE } from '../auth-errors';
import { INVALID_REQUEST_MESSAGE } from '../dto/auth-requests';
import { normaliseSource } from '../throttle/source-throttle';

export const PROXY_TOKEN_HEADER = 'x-gw-proxy-token';
export const CLIENT_IP_HEADER = 'x-gw-client-ip';

/** nginx sends 32 random bytes as lowercase hex. */
const TOKEN_PATTERN = /^[0-9a-f]{64}$/;
const LOOPBACK_PEERS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

/** Addresses that can never be the TCP peer of a client. */
const NOT_A_CLIENT = new BlockList();
NOT_A_CLIENT.addAddress('0.0.0.0', 'ipv4');
NOT_A_CLIENT.addSubnet('224.0.0.0', 4, 'ipv4'); // multicast
NOT_A_CLIENT.addSubnet('240.0.0.0', 4, 'ipv4'); // reserved and broadcast
NOT_A_CLIENT.addAddress('::', 'ipv6');
NOT_A_CLIENT.addSubnet('ff00::', 8, 'ipv6'); // multicast

/** Client addresses of proxied requests, set only by the middleware. */
const proxiedClients = new WeakMap<object, string>();

/** The client address nginx vouched for, or undefined for a direct caller. */
export function proxiedClientAddress(request: Request): string | undefined {
  return proxiedClients.get(request);
}

/** How many times a header name occurs in the raw request (any case). */
function occurrences(request: Request, name: string): number {
  let count = 0;
  for (let i = 0; i < request.rawHeaders.length; i += 2) {
    if (request.rawHeaders[i]?.toLowerCase() === name) {
      count += 1;
    }
  }
  return count;
}

/** Digest comparison without an early exit on content. */
function tokenMatches(value: unknown, expected: Buffer): boolean {
  const wellFormed = typeof value === 'string' && TOKEN_PATTERN.test(value);
  const digest = createHash('sha256')
    .update(wellFormed ? value : '')
    .digest();
  return timingSafeEqual(digest, expected) && wellFormed;
}

/** One plain IPv4 or IPv6 host address in canonical form, or undefined. */
export function parseClientAddress(value: unknown): string | undefined {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 45 ||
    value.includes('%')
  ) {
    return undefined;
  }
  const family = isIP(value);
  if (family === 0) {
    return undefined;
  }
  const address = normaliseSource(value);
  const normalisedFamily = isIP(address) === 4 ? 'ipv4' : 'ipv6';
  return NOT_A_CLIENT.check(address, normalisedFamily) ? undefined : address;
}

function refuse(response: Response, status: 400 | 401): void {
  response
    .status(status)
    .setHeader('Cache-Control', 'no-store')
    .json(
      status === 401
        ? {
            statusCode: 401,
            message: AUTH_REQUIRED_MESSAGE,
            error: 'Unauthorized',
          }
        : {
            statusCode: 400,
            message: INVALID_REQUEST_MESSAGE,
            error: 'Bad Request',
          },
    );
}

/** Express middleware; install it before the body parsers. */
export function createTrustedProxyMiddleware(
  config: TrustedProxyConfig,
): RequestHandler {
  return (request: Request, response: Response, next: NextFunction): void => {
    const tokens = occurrences(request, PROXY_TOKEN_HEADER);
    if (tokens === 0) {
      next(); // direct caller: its own TCP peer is its address
      return;
    }
    if (tokens > 1) {
      refuse(response, 400);
      return;
    }
    const peer = request.socket.remoteAddress;
    if (
      peer === undefined ||
      !LOOPBACK_PEERS.has(peer) ||
      !tokenMatches(request.headers[PROXY_TOKEN_HEADER], config.tokenDigest)
    ) {
      refuse(response, 401);
      return;
    }
    const address =
      occurrences(request, CLIENT_IP_HEADER) === 1
        ? parseClientAddress(request.headers[CLIENT_IP_HEADER])
        : undefined;
    if (address === undefined) {
      refuse(response, 400);
      return;
    }
    proxiedClients.set(request, address);
    delete request.headers[PROXY_TOKEN_HEADER];
    delete request.headers[CLIENT_IP_HEADER];
    next();
  };
}
