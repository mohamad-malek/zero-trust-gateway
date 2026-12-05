/**
 * A minimal LDAP server over TLS for transport-level tests of the REAL
 * ldapts client. It speaks just enough BER (RFC 4511) to answer a simple
 * bind and a search with scripted entries, references, controls and final
 * result codes. It records the DN of every bind request.
 *
 * Test-only. It is not a directory and is not FreeIPA.
 */
import type { AddressInfo, Socket } from 'node:net';
import { createServer, type TLSSocket } from 'node:tls';
import type { ServerCert } from './test-pki';

// ------------------------------------------------------------------ BER

function length(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  if (n < 0x100) return Buffer.from([0x81, n]);
  return Buffer.from([0x82, n >> 8, n & 0xff]);
}

function tlv(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
}

function integer(n: number, tag = 0x02): Buffer {
  const bytes: number[] = [];
  let v = n;
  do {
    bytes.unshift(v & 0xff);
    v >>= 8;
  } while (v > 0);
  if ((bytes[0] ?? 0) & 0x80) bytes.unshift(0);
  return tlv(tag, Buffer.from(bytes));
}

const octets = (value: string | Buffer): Buffer =>
  tlv(0x04, typeof value === 'string' ? Buffer.from(value) : value);
const sequence = (...items: Buffer[]): Buffer => tlv(0x30, ...items);
const set = (...items: Buffer[]): Buffer => tlv(0x31, ...items);
const result = (code: number): Buffer[] => [
  integer(code, 0x0a),
  octets(''),
  octets(''),
];

export const PAGED_RESULTS_OID = '1.2.840.113556.1.4.319';

/** One LDAP response message (the server side of RFC 4511). */
export const ldapMessage = {
  bindResponse: (id: number, code = 0): Buffer =>
    sequence(integer(id), tlv(0x61, ...result(code))),
  entry: (
    id: number,
    dn: string,
    attributes: Record<string, string[]>,
  ): Buffer =>
    sequence(
      integer(id),
      tlv(
        0x64,
        octets(dn),
        sequence(
          ...Object.entries(attributes).map(([type, values]) =>
            sequence(octets(type), set(...values.map((v) => octets(v)))),
          ),
        ),
      ),
    ),
  reference: (id: number, ...uris: string[]): Buffer =>
    sequence(integer(id), tlv(0x73, ...uris.map((u) => octets(u)))),
  done: (id: number, code = 0, pagedCookie?: string): Buffer =>
    sequence(
      integer(id),
      tlv(0x65, ...result(code)),
      ...(pagedCookie === undefined
        ? []
        : [
            tlv(
              0xa0,
              sequence(
                octets(PAGED_RESULTS_OID),
                octets(sequence(integer(0), octets(pagedCookie))),
              ),
            ),
          ]),
    ),
};

// --------------------------------------------------------------- server

export interface LdapRequest {
  readonly id: number;
  /** BER application tag: 0x60 bind, 0x63 search, 0x42 unbind. */
  readonly op: number;
  /** Bind DN (bind requests only). */
  readonly bindDn?: string;
  /**
   * Criticality of a paged-results control in the request: the BOOLEAN
   * content byte (0 = false), or undefined if there is no such control.
   */
  readonly pagedControlCritical?: number;
}

const PAGED_OID_TLV = Buffer.concat([
  Buffer.from([0x04, '1.2.840.113556.1.4.319'.length]),
  Buffer.from('1.2.840.113556.1.4.319'),
]);

function pagedCriticality(message: Buffer): number | undefined {
  const at = message.indexOf(PAGED_OID_TLV);
  if (at < 0) return undefined;
  const next = at + PAGED_OID_TLV.length;
  // Control ::= SEQUENCE { controlType, criticality BOOLEAN DEFAULT FALSE, controlValue }
  return message[next] === 0x01 ? (message[next + 2] ?? 0) : 0;
}

/** Returns the response messages for one request (none for unbind). */
export type Responder = (request: LdapRequest, searchIndex: number) => Buffer[];

export interface FakeLdapServer {
  readonly port: number;
  readonly bindDns: string[];
  readonly searches: number;
  close(): Promise<void>;
}

function readLength(buf: Buffer, at: number): [number, number] | null {
  const first = buf[at];
  if (first === undefined) return null;
  if (first < 0x80) return [first, 1];
  const count = first & 0x7f;
  if (at + 1 + count > buf.length) return null;
  let n = 0;
  for (let i = 0; i < count; i += 1) n = n * 256 + (buf[at + 1 + i] ?? 0);
  return [n, 1 + count];
}

/** Splits complete LDAPMessages off the front of `buf`. */
function parseMessages(buf: Buffer): { requests: LdapRequest[]; rest: Buffer } {
  const requests: LdapRequest[] = [];
  let offset = 0;
  for (;;) {
    if (buf[offset] !== 0x30) break;
    const outer = readLength(buf, offset + 1);
    if (outer === null) break;
    const start = offset + 1 + outer[1];
    const end = start + outer[0];
    if (end > buf.length) break;
    // messageID INTEGER
    const idLen = readLength(buf, start + 1);
    if (idLen === null) break;
    let id = 0;
    for (let i = 0; i < idLen[0]; i += 1) {
      id = id * 256 + (buf[start + 1 + idLen[1] + i] ?? 0);
    }
    const opAt = start + 1 + idLen[1] + idLen[0];
    const op = buf[opAt] ?? 0;
    let bindDn: string | undefined;
    if (op === 0x60) {
      const opLen = readLength(buf, opAt + 1);
      if (opLen !== null) {
        // version INTEGER, then name OCTET STRING
        const versionAt = opAt + 1 + opLen[1];
        const vLen = readLength(buf, versionAt + 1);
        if (vLen !== null) {
          const nameAt = versionAt + 1 + vLen[1] + vLen[0];
          const nLen = readLength(buf, nameAt + 1);
          if (nLen !== null) {
            const from = nameAt + 1 + nLen[1];
            bindDn = buf.subarray(from, from + nLen[0]).toString('utf8');
          }
        }
      }
    }
    const critical =
      op === 0x63 ? pagedCriticality(buf.subarray(start, end)) : undefined;
    requests.push({
      id,
      op,
      ...(bindDn === undefined ? {} : { bindDn }),
      ...(critical === undefined ? {} : { pagedControlCritical: critical }),
    });
    offset = end;
  }
  return { requests, rest: buf.subarray(offset) };
}

export function startFakeLdapServer(
  cert: ServerCert,
  respond: Responder,
): Promise<FakeLdapServer> {
  const bindDns: string[] = [];
  let searches = 0;
  const sockets = new Set<Socket>();
  const server = createServer(
    { key: cert.key, cert: cert.cert },
    (socket: TLSSocket) => {
      sockets.add(socket);
      socket.on('error', () => undefined);
      let pending: Buffer = Buffer.alloc(0);
      socket.on('data', (chunk: Buffer) => {
        pending = Buffer.concat([pending, chunk]);
        const { requests, rest } = parseMessages(pending);
        pending = rest;
        for (const request of requests) {
          if (request.op === 0x42) {
            socket.end();
            return;
          }
          if (request.op === 0x60 && request.bindDn !== undefined) {
            bindDns.push(request.bindDn);
          }
          const index = request.op === 0x63 ? searches++ : -1;
          for (const message of respond(request, index)) {
            socket.write(message);
          }
        }
      });
    },
  );
  server.on('connection', (socket: Socket) => sockets.add(socket));
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        port,
        bindDns,
        get searches() {
          return searches;
        },
        close: () =>
          new Promise((done) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => done());
          }),
      });
    });
  });
}
