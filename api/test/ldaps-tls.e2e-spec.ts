/**
 * LDAPS transport security with the REAL ldapts client and real TLS.
 *
 * Local listeners on 127.0.0.1 stand in for the directory. They do not
 * implement LDAP; they only show what the client does at the transport
 * level:
 *   - a certificate from the trusted CA for "localhost" is accepted: the
 *     handshake completes and the client then sends LDAP data (encrypted);
 *   - an untrusted issuer, a wrong host name, or a plain (non-TLS) server
 *     is refused BEFORE any LDAP data or credential is sent;
 *   - a silent server is abandoned within the configured timeout.
 * Every case fails closed with LdapUnavailableError.
 * This is not a FreeIPA integration test.
 */
import {
  createServer as createTcpServer,
  type Server,
  type Socket,
} from 'node:net';
import { createServer as createTlsServer, type TLSSocket } from 'node:tls';
import { loadAuthConfig } from '../src/auth/auth-config';
import {
  createLdapsClient,
  LdapDirectory,
  LdapUnavailableError,
} from '../src/auth/ldap/ldap-directory';
import { authTestEnv, sharedTestPki } from './support/auth-test-env';
import type { ServerCert } from './support/test-pki';

interface Listener {
  readonly port: number;
  readonly events: { secure: boolean; tlsError: boolean; received: Buffer };
  close(): Promise<void>;
}

function listen(
  server: Server,
  events: Listener['events'],
  sockets: Set<Socket>,
): Promise<Listener> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        reject(new Error('no address'));
        return;
      }
      resolve({
        port: address.port,
        events,
        close: () =>
          new Promise((done) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => done());
          }),
      });
    });
  });
}

/** TLS server; after the first application data it closes the connection. */
function tlsListener(cert: ServerCert): Promise<Listener> {
  const events = { secure: false, tlsError: false, received: Buffer.alloc(0) };
  const sockets = new Set<Socket>();
  const server = createTlsServer(
    { key: cert.key, cert: cert.cert },
    (socket: TLSSocket) => {
      events.secure = true;
      sockets.add(socket);
      socket.on('error', () => undefined);
      socket.on('data', (chunk: Buffer) => {
        events.received = Buffer.concat([events.received, chunk]);
        socket.destroy();
      });
    },
  );
  server.on('tlsClientError', () => (events.tlsError = true));
  server.on('connection', (socket: Socket) => sockets.add(socket));
  return listen(server, events, sockets);
}

/** Plain TCP server that records raw bytes and, optionally, never answers. */
function plainListener(silent = false): Promise<Listener> {
  const events = { secure: false, tlsError: false, received: Buffer.alloc(0) };
  const sockets = new Set<Socket>();
  const server = createTcpServer((socket) => {
    sockets.add(socket);
    socket.on('error', () => undefined);
    socket.on('data', (chunk: Buffer) => {
      events.received = Buffer.concat([events.received, chunk]);
      if (!silent) socket.end('not tls\r\n');
    });
  });
  return listen(server, events, sockets);
}

describe('LDAPS transport security (real ldapts client, local TLS listeners)', () => {
  const pki = sharedTestPki();
  const servicePassword = 'SENTINEL_SVC_PW_77a1';
  let listener: Listener | undefined;

  afterEach(async () => {
    await listener?.close();
    listener = undefined;
  });

  function directoryFor(port: number, timeoutMs = 2000): LdapDirectory {
    const config = loadAuthConfig(
      authTestEnv({
        LDAP_URL: `ldaps://localhost:${port}`,
        LDAP_BIND_PASSWORD: servicePassword,
        LDAP_TIMEOUT_MS: String(timeoutMs),
      }),
    );
    return new LdapDirectory(config, createLdapsClient);
  }

  async function attempt(directory: LdapDirectory): Promise<unknown> {
    try {
      await directory.withSession((session) => session.lookup('alice'));
    } catch (error) {
      return error;
    }
    return undefined;
  }

  it('trusted CA + matching host: handshake completes, LDAP bind data is sent encrypted', async () => {
    listener = await tlsListener(pki.validLocalhost);
    const error = await attempt(directoryFor(listener.port));
    // The stand-in server is not LDAP, so the session still fails closed.
    expect(error).toBeInstanceOf(LdapUnavailableError);
    expect(listener.events.secure).toBe(true);
    // Decrypted application data is an LDAP message (BER SEQUENCE, 0x30).
    expect(listener.events.received[0]).toBe(0x30);
  });

  it('untrusted issuer: refused during the handshake, no LDAP data sent', async () => {
    listener = await tlsListener(pki.untrustedLocalhost);
    expect(await attempt(directoryFor(listener.port))).toBeInstanceOf(
      LdapUnavailableError,
    );
    expect(listener.events.received.length).toBe(0);
  });

  it('host name mismatch: refused, no LDAP data sent', async () => {
    listener = await tlsListener(pki.wrongHost);
    expect(await attempt(directoryFor(listener.port))).toBeInstanceOf(
      LdapUnavailableError,
    );
    expect(listener.events.received.length).toBe(0);
  });

  it('plain (non-TLS) server: only a TLS ClientHello is sent, never plaintext LDAP or the password', async () => {
    listener = await plainListener();
    expect(await attempt(directoryFor(listener.port))).toBeInstanceOf(
      LdapUnavailableError,
    );
    const bytes = listener.events.received;
    expect(bytes[0]).toBe(0x16); // TLS handshake record
    expect(bytes.includes(Buffer.from(servicePassword))).toBe(false);
    expect(bytes.includes(Buffer.from('cn=sysaccounts'))).toBe(false);
  });

  it('silent server: gives up within the configured timeout', async () => {
    listener = await plainListener(true);
    const started = Date.now();
    expect(await attempt(directoryFor(listener.port, 1000))).toBeInstanceOf(
      LdapUnavailableError,
    );
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('nothing listening: fails closed', async () => {
    const closed = await plainListener();
    const port = closed.port;
    await closed.close();
    expect(await attempt(directoryFor(port))).toBeInstanceOf(
      LdapUnavailableError,
    );
  });
});
