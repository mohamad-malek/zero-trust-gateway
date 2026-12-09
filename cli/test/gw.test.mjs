import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import {
  chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync,
  readdirSync, rmSync, statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { createServer as httpsServer } from 'node:https';
import { createServer as tcpServer } from 'node:net';
import { once } from 'node:events';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { connect } from '../dist/connect.js';
import { loadConfig, loadToken, saveLogin } from '../dist/local.js';

const main = fileURLToPath(new URL('../dist/gw.js', import.meta.url));
const serverId = '11111111-1111-4111-8111-111111111111';
const requestId = '22222222-2222-4222-8222-222222222222';
const anotherId = '33333333-3333-4333-8333-333333333333';
const servers = { servers: [{ id: serverId, hostname: 'db01', ssh: true, maxSessionMinutes: 10 }] };
const testPassword = 'fixture-password-with-spaces test';
const testTotp = '042857';
const goodCredentials = { username: 'testuser', password: testPassword, totp: testTotp };
const root = mkdtempSync('/tmp/gw-test-');
const caKey = join(root, 'ssh-ca');
const childEnv = { LC_ALL: 'C', TZ: 'UTC', TERM: 'xterm' };
const originalHome = process.env.HOME;
let api;
let apiOrigin;
let signerFingerprint;
let handle;
let requests;

function exec(command, args) {
  return execFileSync(command, args, { env: childEnv, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function tlsFiles(prefix) {
  const certificate = join(root, prefix + '.pem');
  const key = join(root, prefix + '.key');
  exec('/usr/bin/openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', certificate,
  ]);
  return { certificate, key };
}

let tls;
let foreignTls;
before(async () => {
  tls = tlsFiles('trusted');
  foreignTls = tlsFiles('foreign');
  exec('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', caKey]);
  signerFingerprint = exec('/usr/bin/ssh-keygen', ['-l', '-f', caKey + '.pub']).split(' ')[1];
  api = httpsServer({
    key: readFileSync(tls.key),
    cert: readFileSync(tls.certificate),
  }, (req, res) => {
    void (async () => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const data = Buffer.concat(chunks).toString('utf8');
      const request = {
        method: req.method, url: req.url, authorization: req.headers.authorization,
        body: data ? JSON.parse(data) : undefined,
      };
      requests.push(request);
      const reply = handle(request);
      if (!reply) {
        res.destroy();
        return;
      }
      const [status, value, headers] = reply;
      res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
      res.end(JSON.stringify(value));
    })().catch(() => res.destroy());
  });
  api.listen(0, '127.0.0.1');
  await once(api, 'listening');
  apiOrigin = 'https://localhost:' + api.address().port;
});

after(async () => {
  if (api) {
    api.close();
    api.closeAllConnections();
    await once(api, 'close');
  }
  rmSync(root, { recursive: true, force: true });
});

function fixture(t, options = {}) {
  const home = mkdtempSync(join(root, 'home-'));
  const directory = join(home, '.config', 'gw');
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const knownHosts = join(directory, 'known_hosts');
  writeFileSync(knownHosts, 'localhost ' + readFileSync(caKey + '.pub', 'utf8'), { mode: 0o600 });
  const config = {
    apiUrl: apiOrigin, caFile: tls.certificate,
    gatewayHost: 'localhost', gatewayPort: 22, knownHostsFile: knownHosts,
    ...options,
  };
  writeFileSync(join(directory, 'config.yaml'), JSON.stringify(config), { mode: 0o600 });
  process.env.HOME = home;
  requests = [];
  handle = () => [500, { error: 'unexpected request' }];
  t.after(() => { process.env.HOME = originalHome; });
  return { home, directory, config };
}

function jwtResponse(issued = Math.floor(Date.now() / 1000), overrides = {}) {
  const payload = {
    iat: issued, exp: issued + 1800, typ: 'access',
    iss: 'zero-trust-gateway', aud: 'zero-trust-gateway-api', ...overrides,
  };
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const accessToken = [
    encode({ alg: 'HS256', typ: 'JWT' }), encode(payload), 'a'.repeat(43),
  ].join('.');
  return { accessToken, expiresAt: new Date(payload.exp * 1000).toISOString(), expiresIn: 1800, tokenType: 'Bearer' };
}

function cli(args, { interactive = false, env = {} } = {}) {
  const quote = (arg) => "'" + arg.replaceAll("'", "'\\''") + "'";
  const command = interactive ? '/usr/bin/script' : process.execPath;
  const commandArgs = interactive
    ? ['-qefc', [process.execPath, main, ...args].map(quote).join(' '), '/dev/null']
    : [main, ...args];
  const child = spawn(command, commandArgs, {
    env: { ...childEnv, HOME: process.env.HOME, ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let output = '';
  let error = '';
  child.stdout.setEncoding('utf8').on('data', (data) => { output += data; });
  child.stderr.setEncoding('utf8').on('data', (data) => { error += data; });
  const done = once(child, 'close').then(([code]) => ({ code, output, error }));
  return { child, done, output: () => output };
}

async function answerPrompt({ child, output }, prompt, answer) {
  const deadline = Date.now() + 3000;
  while (!output().includes(prompt) && Date.now() < deadline && child.exitCode === null) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.ok(output().includes(prompt), 'missing prompt ' + prompt);
  await new Promise((resolve) => setTimeout(resolve, 25));
  child.stdin.write(answer);
}

async function completePrompts(running) {
  for (const [prompt, answer] of [
    ['Username:', goodCredentials.username], ['LDAP password:', testPassword], ['TOTP code:', testTotp],
  ]) {
    await answerPrompt(running, prompt, answer + '\r');
  }
}

function approval(publicKey, options = {}) {
  const path = join(root, 'offered.pub');
  const signed = join(root, 'offered-cert.pub');
  rmSync(path, { force: true });
  rmSync(signed, { force: true });
  writeFileSync(path, publicKey + '\n', { mode: 0o600 });
  const now = Math.floor(Date.now() / 1000);
  const from = options.from ?? now - 30;
  const until = now + (options.validFor ?? 240);
  const fingerprint = exec('/usr/bin/ssh-keygen', ['-l', '-f', path]).split(' ')[1];
  exec('/usr/bin/ssh-keygen', [
    '-q', '-s', caKey, '-I', options.keyId ?? requestId, '-z', '42',
    '-n', options.principal ?? 'testuser', '-V', '0x' + from.toString(16) + ':0x' + until.toString(16),
    '-O', 'clear', '-O', 'force-command=/opt/gw/bin/gw-shell',
    '-O', 'permit-pty', ...(options.extra ?? []), path,
  ]);
  const line = readFileSync(signed, 'utf8').trimEnd();
  return {
    decision: 'APPROVED', serverId, hostname: 'db01', requestId, maxSessionMinutes: 10,
    decidedAt: new Date(now * 1000).toISOString(),
    certificate: {
      principals: ['testuser'], caFingerprint: signerFingerprint, keyId: requestId,
      publicKeyFingerprint: fingerprint, serial: '42', certificate: line,
      validFrom: new Date(from * 1000).toISOString(), validUntil: new Date(until * 1000).toISOString(),
    },
  };
}

function authenticated(t, decide, config) {
  const paths = fixture(t, config);
  const login = jwtResponse();
  saveLogin(loadConfig(), login);
  handle = (req) => req.url === '/api/v1/servers'
    ? [200, servers]
    : decide(req);
  return { ...paths, login };
}

test('interactive LDAP and TOTP login hides both secrets and saves a 0600 JWT', { timeout: 10000 }, async (t) => {
  const { directory } = fixture(t);
  const login = jwtResponse();
  handle = () => [200, login];
  const run = cli(['login'], { interactive: true });
  t.after(() => run.child.kill());
  await completePrompts(run);
  const result = await run.done;
  assert.equal(result.code, 0);
  assert.match(result.output, /Logged in/);
  assert.equal(result.output.includes(testPassword), false);
  assert.equal(result.output.includes(testTotp), false);
  assert.equal(result.output.includes(login.accessToken), false);
  assert.deepEqual(requests, [
    { method: 'POST', url: '/api/v1/auth/login', authorization: undefined, body: goodCredentials },
  ]);
  const file = join(directory, 'token');
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(loadToken(loadConfig()), login.accessToken);
  assert.deepEqual(readdirSync(directory).sort(), ['config.yaml', 'known_hosts', 'token']);
});

test('non-terminal login refuses credential input', async (t) => {
  fixture(t);
  const result = await cli(['login']).done;
  assert.equal(result.code, 4);
  assert.match(result.error, /interactive terminal/);
  assert.equal(requests.length, 0);
});

test('Ctrl+C at the username prompt exits without sending credentials', { timeout: 10000 }, async (t) => {
  const { directory } = fixture(t);
  const run = cli(['login'], { interactive: true });
  t.after(() => run.child.kill());
  await answerPrompt(run, 'Username:', '\x03');
  const result = await run.done;
  assert.equal(result.code, 4);
  assert.match(result.output, /Interrupted/);
  assert.equal(requests.length, 0);
  assert.equal(existsSync(join(directory, 'token')), false);
});

test('rejected login returns 2 and creates no token', { timeout: 10000 }, async (t) => {
  const { directory } = fixture(t);
  handle = () => [401, { message: testPassword }];
  const run = cli(['login'], { interactive: true });
  t.after(() => run.child.kill());
  await completePrompts(run);
  const result = await run.done;
  assert.equal(result.code, 2);
  assert.equal(result.output.includes(testPassword), false);
  assert.equal(existsSync(join(directory, 'token')), false);
});

test('atomically replaces the token and refuses bad expiry, mode, links and origin', (t) => {
  const { directory } = fixture(t);
  const config = loadConfig();
  const token = join(directory, 'token');
  const login = jwtResponse();
  saveLogin(config, login);
  const firstInode = statSync(token).ino;
  const replacement = jwtResponse(Math.floor(Date.now() / 1000) - 1);
  saveLogin(config, replacement);
  assert.notEqual(statSync(token).ino, firstInode);
  assert.equal(loadToken(config), replacement.accessToken);
  assert.throws(() => saveLogin(config, { ...login, expiresAt: '2099-01-01T00:00:00.000Z' }), /Invalid login/);
  assert.equal(loadToken(config), replacement.accessToken);
  assert.throws(() => loadToken({ ...config, origin: 'https://other.example' }), { code: 2 });
  chmodSync(token, 0o644);
  assert.throws(() => loadToken(config), { code: 2 });
  chmodSync(token, 0o600);
  const alias = join(directory, 'token-alias');
  linkSync(token, alias);
  assert.throws(() => loadToken(config), { code: 2 });
  rmSync(token);
  symlinkSync(alias, token);
  assert.throws(() => loadToken(config), { code: 2 });
  saveLogin(config, login);
  assert.equal(loadToken(config), login.accessToken);
  assert.equal(JSON.parse(readFileSync(alias, 'utf8')).accessToken, replacement.accessToken);
  const stale = jwtResponse(Math.floor(Date.now() / 1000) - 1801);
  writeFileSync(token, JSON.stringify({ origin: config.origin, ...stale }));
  assert.throws(() => loadToken(config), { code: 2 });
  assert.throws(() => saveLogin(config, jwtResponse(undefined, { typ: 'mfa_enrollment' })), /Invalid login/);
});

for (const [label, settings] of [
  ['untrusted CA', () => ({ caFile: foreignTls.certificate })],
  ['incorrect hostname', () => ({ apiUrl: apiOrigin.replace('localhost', '127.0.0.1') })],
]) {
  test('HTTPS refuses ' + label + ' even with a TLS environment override', async (t) => {
    authenticated(t, () => [500, {}], settings());
    const result = await cli(['connect', 'db01', '--reason', 'test'], {
      env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' },
    }).done;
    assert.equal(result.code, 4);
    assert.match(result.error, /verified HTTPS/);
    assert.equal(requests.length, 0);
  });
}

test('insecure HTTP is refused in configuration', async (t) => {
  fixture(t, { apiUrl: apiOrigin.replace('https:', 'http:') });
  const result = await cli(['connect', 'db01', '--reason', 'test']).done;
  assert.equal(result.code, 4);
  assert.match(result.error, /Invalid or unsafe/);
  assert.equal(requests.length, 0);
});

test('no usable token or target means no access-request POST', async (t) => {
  fixture(t);
  const noToken = await cli(['connect', 'db01', '--reason', 'test']).done;
  assert.equal(noToken.code, 2);
  assert.equal(requests.length, 0);
  saveLogin(loadConfig(), jwtResponse());
  handle = () => [200, { servers: [] }];
  const noTarget = await cli(['connect', 'db01', '--reason', 'test']).done;
  assert.equal(noTarget.code, 2);
  assert.deepEqual(requests.map(({ url }) => url), ['/api/v1/servers']);
});

test('command input is validated locally and Commander errors suppress raw argument values', async (t) => {
  fixture(t);
  for (const args of [
    ['connect', 'db01 extra', '--reason', 'test'],
    ['connect', 'sftp', '--reason', 'test'],
    ['connect', 'db01', '--reason', 'test\nanother line'],
    ['connect', 'db01', '--reason', '   '],
    ['login', '--' + testTotp],
  ]) {
    const result = await cli(args).done;
    assert.equal(result.code, 4);
    assert.equal(result.error.includes(testTotp), false);
  }
  assert.equal(requests.length, 0);
});

test('approved requests use fresh credentials and isolated, certificate-only SSH settings', async (t) => {
  const { login } = authenticated(t, (req) => [201, approval(req.body.publicKey)]);
  const paths = [];
  const simulatedSsh = async (args) => {
    const key = args[args.indexOf('-i') + 1];
    paths.push(key);
    const directory = join(key, '..');
    assert.equal(statSync(directory).mode & 0o777, 0o700);
    for (const name of ['identity', 'identity.pub', 'identity-cert.pub', 'known_hosts']) {
      assert.equal(statSync(join(directory, name)).mode & 0o777, 0o600);
    }
    assert.deepEqual(args.slice(-3), ['--', 'localhost', 'db01']);
    assert.deepEqual(args.slice(0, 2), ['-F', '/dev/null']);
    const effective = exec('/usr/bin/ssh', ['-G', ...args]);
    for (const line of [
      /^stricthostkeychecking (?:yes|true)$/m, /^globalknownhostsfile none$/m,
      /^userknownhostsfile \/tmp\/gw-connect-[^/]+\/known_hosts$/m,
      /^identityagent none$/m, /^identitiesonly yes$/m, /^clearallforwardings yes$/m,
      /^pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh\.com$/m, /^user testuser$/m,
    ]) assert.match(effective, line);
    // Regression (P09 "Load key identity-cert.pub: error in libcrypto"): the
    // certificate must be paired with the key by OpenSSH's "<key>-cert.pub"
    // convention, never listed separately as a CertificateFile.
    assert.doesNotMatch(effective, /^certificatefile /m);
    assert.equal(effective.match(/^identityfile .*$/gm)?.join('\n'), 'identityfile ' + key);
    const certifiedKey = exec('/usr/bin/ssh-keygen', ['-L', '-E', 'sha256', '-f', key + '-cert.pub'])
      .match(/Public key: ED25519-CERT (SHA256:\S+)/)?.[1];
    const plainKey = exec('/usr/bin/ssh-keygen', ['-l', '-E', 'sha256', '-f', key + '.pub']).split(' ')[1];
    assert.ok(certifiedKey);
    assert.equal(certifiedKey, plainKey);
  };
  await connect('db01', ' test reason ', new AbortController().signal, simulatedSsh);
  await connect('db01', ' test reason ', new AbortController().signal, simulatedSsh);
  assert.equal(paths.length, 2);
  assert.notEqual(paths[0], paths[1]);
  assert.ok(paths.every((key) => !existsSync(join(key, '..'))));
  const posts = requests.filter((req) => req.method === 'POST');
  assert.equal(posts.length, 2);
  assert.notEqual(posts[0].body.publicKey, posts[1].body.publicKey);
  for (const req of posts) {
    assert.equal(req.authorization, 'Bearer ' + login.accessToken);
    assert.deepEqual(Object.keys(req.body).sort(), ['publicKey', 'reason', 'serverId']);
    assert.equal(req.body.serverId, serverId);
    assert.equal(req.body.reason, 'test reason');
    assert.match(req.body.publicKey, /^ssh-ed25519 /);
  }
});

for (const [label, reply, code] of [
  ['denial', [201, { decision: 'DENIED', certificate: null }], 2],
  ['pending approval', [201, { decision: 'PENDING', certificate: null }], 3],
  ['malformed decision', [201, { decision: 'OTHER' }], 4],
  ['missing certificate', [201, { decision: 'APPROVED', certificate: null }], 4],
  ['authentication refusal', [401, {}], 2],
  ['issuance refusal', [403, {}], 2],
  ['temporary outage', [503, {}], 4],
  ['lost response', undefined, 4],
  ['redirect', [307, {}, { Location: '/api/v1/redirect-trap' }], 4],
]) {
  test(label + ' stops without SSH or a repeated POST', async (t) => {
    authenticated(t, () => reply);
    const result = await cli(['connect', 'db01', '--reason', 'test']).done;
    assert.equal(result.code, code);
    assert.deepEqual(requests.map(({ url }) => url), ['/api/v1/servers', '/api/v1/access/requests']);
  });
}

const wrongKey = (body) => {
  const path = join(root, 'other-key');
  exec('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path]);
  const forged = approval(readFileSync(path + '.pub', 'utf8').trimEnd());
  body.certificate.certificate = forged.certificate.certificate;
};
const tamperedSignature = ({ certificate }) => {
  const [type, encoded, comment] = certificate.certificate.split(' ');
  const bytes = Buffer.from(encoded, 'base64');
  bytes[bytes.length - 1] ^= 1;
  certificate.certificate = [type, bytes.toString('base64'), comment].join(' ');
};
for (const [label, options, change] of [
  ['wrong target', {}, (body) => { body.hostname = 'web01'; }],
  ['wrong server UUID', {}, (body) => { body.serverId = anotherId; }],
  ['wrong key ID', { keyId: anotherId }, () => {}],
  ['wrong public key', {}, wrongKey],
  ['wrong principal', { principal: 'otheruser' }, () => {}],
  ['wrong profile', { extra: ['-O', 'permit-agent-forwarding'] }, () => {}],
  ['expired certificate', { validFor: -5 }, () => {}],
  ['mismatched validity metadata', {}, ({ certificate }) => { certificate.validFrom = certificate.validUntil; }],
  ['tampered signature', {}, tamperedSignature],
]) {
  test(label + ' is rejected before SSH starts', async (t) => {
    authenticated(t, (req) => {
      const body = approval(req.body.publicKey, options);
      change(body);
      return [201, body];
    });
    let invoked = false;
    await assert.rejects(
      connect('db01', 'test', new AbortController().signal, async () => { invoked = true; }),
      { code: 4, message: /invalid or mismatched SSH certificate/ },
    );
    assert.equal(invoked, false);
  });
}

function tempFor(publicKey) {
  return readdirSync('/tmp').filter((name) => name.startsWith('gw-connect-'))
    .map((name) => join('/tmp', name))
    .find((path) => {
      try {
        return readFileSync(join(path, 'identity.pub'), 'utf8').trimEnd() === publicKey;
      } catch {
        return false;
      }
    });
}

test('approved request returns 4 and cleans up when real OpenSSH cannot negotiate', { timeout: 10000 }, async (t) => {
  const listener = tcpServer((socket) => socket.destroy());
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  t.after(() => listener.close());
  let temp;
  authenticated(t, ({ body }) => {
    temp = tempFor(body.publicKey);
    return [201, approval(body.publicKey)];
  }, { gatewayHost: '127.0.0.1', gatewayPort: listener.address().port });
  const result = await cli(['connect', 'db01', '--reason', 'test']).done;
  assert.equal(result.code, 4);
  assert.match(result.error, /SSH connection failed/);
  assert.ok(temp);
  assert.equal(existsSync(temp), false);
});

test('real OpenSSH loads the certificate as the private key\'s certificate, not as a separate file', { timeout: 10000 }, async (t) => {
  // Regression for P09: with a separate CertificateFile and certificate-only
  // PubkeyAcceptedAlgorithms, ssh had no private key paired with the
  // certificate and tried to read identity-cert.pub as a private key.
  // Here the real client connects to a TCP listener that closes at once; the
  // identity files are loaded before the SSH banner exchange fails.
  const listener = tcpServer((socket) => socket.destroy());
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  t.after(() => listener.close());
  authenticated(t, (req) => [201, approval(req.body.publicKey)],
    { gatewayHost: '127.0.0.1', gatewayPort: listener.address().port });
  let trace = '';
  let key;
  const tracedSsh = async (args) => {
    key = args[args.indexOf('-i') + 1];
    const child = spawn('/usr/bin/ssh', ['-vvv', ...args], {
      stdio: ['ignore', 'ignore', 'pipe'], env: { LC_ALL: 'C', TZ: 'UTC' },
    });
    child.stderr.on('data', (chunk) => { trace += chunk; });
    await once(child, 'close');
  };
  await connect('db01', 'test', new AbortController().signal, tracedSsh);
  assert.ok(key);
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // OpenSSH 9.x: "identity file <key>-cert type <n>"; 10.x: "loaded identity pubkey from <key>: ED25519-CERT".
  assert.match(trace, new RegExp('identity file ' + escaped + '-cert type [0-9]+|' +
    'loaded identity pubkey from ' + escaped + ': ED25519-CERT'));
  assert.doesNotMatch(trace, /certificate file |loaded identity cert from /);
  assert.doesNotMatch(trace, /Load key/);
});

test('SIGTERM stops the active OpenSSH child and removes its temporary credentials', { timeout: 10000 }, async (t) => {
  const listener = tcpServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  t.after(() => listener.close());
  let temp;
  authenticated(t, ({ body }) => {
    temp = tempFor(body.publicKey);
    return [201, approval(body.publicKey)];
  }, { gatewayHost: '127.0.0.1', gatewayPort: listener.address().port });
  const connected = once(listener, 'connection');
  const run = cli(['connect', 'db01', '--reason', 'test']);
  t.after(() => run.child.kill());
  const [socket] = await Promise.race([
    connected,
    run.done.then((result) => { throw new Error('CLI exited before SSH: ' + result.error); }),
  ]);
  t.after(() => socket.destroy());
  const closed = once(socket, 'close');
  socket.resume();
  run.child.kill('SIGTERM');
  const result = await run.done;
  await closed;
  assert.equal(result.code, 4);
  assert.match(result.error, /Interrupted/);
  assert.ok(temp);
  assert.equal(existsSync(temp), false);
});
