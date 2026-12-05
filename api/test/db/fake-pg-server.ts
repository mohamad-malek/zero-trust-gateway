/**
 * Isolated fake PostgreSQL endpoints for TLS negative tests. They listen on
 * 127.0.0.1 (a random port), answer the client's SSLRequest, and record
 * what happens next. They never read real credentials: tests point clients
 * at them with fake ones.
 *
 *   tls    answers 'S' and completes a TLS handshake with the given
 *          certificate (a client must REJECT it before sending anything)
 *   plain  answers 'N' (no TLS support); a client must stop and send nothing
 *
 * Also creates a throwaway "alternate root" CA and a server certificate for
 * localhost signed by it, with the openssl CLI, in a private temp directory.
 */
import { spawnSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type Server, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TLSSocket } from 'node:tls';

const SSL_REQUEST_CODE = 80877103;

export interface FakeServerEvents {
  sslRequest: boolean;
  handshake: boolean;
  /** Bytes the client sent after the SSLRequest (startup, credentials...). */
  bytesAfter: number;
}

export interface FakeServer {
  readonly port: number;
  readonly events: FakeServerEvents;
  close(): Promise<void>;
}

export function startFakeServer(
  mode: 'tls' | 'plain',
  tlsFiles?: { key: Buffer; cert: Buffer },
  /** Called when the SSLRequest arrives (the client is still running). */
  onSslRequest?: () => void,
): Promise<FakeServer> {
  const events: FakeServerEvents = {
    sslRequest: false,
    handshake: false,
    bytesAfter: 0,
  };
  const sockets = new Set<Socket>();
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => undefined);
    socket.once('data', (first: Buffer) => {
      events.sslRequest =
        first.length >= 8 && first.readUInt32BE(4) === SSL_REQUEST_CODE;
      onSslRequest?.();
      if (first.length > 8) {
        events.bytesAfter += first.length - 8;
      }
      if (mode === 'plain' || tlsFiles === undefined) {
        socket.on(
          'data',
          (chunk: Buffer) => (events.bytesAfter += chunk.length),
        );
        socket.write('N');
        return;
      }
      socket.write('S');
      const secure = new TLSSocket(socket, {
        isServer: true,
        key: tlsFiles.key,
        cert: tlsFiles.cert,
      });
      secure.on('secure', () => (events.handshake = true));
      secure.on('data', (chunk: Buffer) => {
        events.bytesAfter += chunk.length;
        secure.destroy();
      });
      secure.on('error', () => undefined);
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        reject(new Error('fake server has no TCP address'));
        return;
      }
      resolve({
        port: address.port,
        events,
        close: () =>
          new Promise((done) => {
            for (const socket of sockets) {
              socket.destroy();
            }
            server.close(() => done());
          }),
      });
    });
  });
}

export interface AlternateRoot {
  readonly dir: string;
  /** The alternate root CA certificate (PEM file). */
  readonly caFile: string;
  /** A hashed certificate directory containing only the alternate root. */
  readonly caDir: string;
  readonly serverKey: Buffer;
  readonly serverCert: Buffer;
  remove(): void;
}

function openssl(args: string[], cwd: string): string {
  const result = spawnSync('openssl', args, { cwd, encoding: 'utf8' });
  if (result.status !== 0) {
    throw new Error(`openssl ${args[0] ?? ''} failed`);
  }
  return result.stdout;
}

/** A matching-host (localhost) certificate trusted only by an alternate root. */
export function createAlternateRoot(): AlternateRoot {
  const dir = mkdtempSync(join(tmpdir(), 'zt-alt-root-'));
  const ec = [
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
  ];
  openssl(
    [
      'req',
      '-x509',
      '-new',
      ...ec,
      '-keyout',
      'ca.key',
      '-out',
      'ca.crt',
      '-days',
      '1',
      '-subj',
      '/CN=Alternate System Root (test)',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign',
    ],
    dir,
  );
  openssl(
    [
      'req',
      '-new',
      ...ec,
      '-keyout',
      'server.key',
      '-out',
      'server.csr',
      '-subj',
      '/CN=localhost',
    ],
    dir,
  );
  writeFileSync(
    join(dir, 'server.ext'),
    'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' +
      'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n',
  );
  openssl(
    [
      'x509',
      '-req',
      '-in',
      'server.csr',
      '-CA',
      'ca.crt',
      '-CAkey',
      'ca.key',
      '-set_serial',
      '0x01',
      '-days',
      '1',
      '-sha256',
      '-extfile',
      'server.ext',
      '-out',
      'server.crt',
    ],
    dir,
  );
  const hash = openssl(
    ['x509', '-in', 'ca.crt', '-noout', '-subject_hash'],
    dir,
  ).trim();
  const caDir = join(dir, 'certs');
  mkdirSync(caDir);
  writeFileSync(join(caDir, `${hash}.0`), readFileSync(join(dir, 'ca.crt')));
  rmSync(join(dir, 'ca.key'));
  return {
    dir,
    caFile: join(dir, 'ca.crt'),
    caDir,
    serverKey: readFileSync(join(dir, 'server.key')),
    serverCert: readFileSync(join(dir, 'server.crt')),
    remove: () => rmSync(dir, { recursive: true, force: true }),
  };
}
