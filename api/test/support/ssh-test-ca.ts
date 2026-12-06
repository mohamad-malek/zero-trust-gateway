/**
 * TEST-ONLY SSH CA: a temporary, passphrase-protected Ed25519 CA in a
 * private temporary directory, unlocked into a private ssh-agent exactly as
 * the approved custody design does on the Gateway (operator runs ssh-add
 * once; the API only gets the agent socket and the CA public key).
 *
 * Nothing here touches the lab CA, ~/.ssh or a user agent: every key,
 * socket and KRL is created under a fresh mkdtemp directory and removed by
 * close(). The passphrase is a fixed test value used only for this
 * throw-away key; it is passed to ssh-add through a temporary askpass
 * script and never logged.
 */
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const SSH_KEYGEN = '/usr/bin/ssh-keygen';
const SSH_AGENT = '/usr/bin/ssh-agent';
const SSH_ADD = '/usr/bin/ssh-add';
const TEST_ONLY_PASSPHRASE = 'test-only-throwaway-ca-passphrase';

export interface TestCa {
  readonly dir: string;
  readonly caPublicKeyFile: string;
  readonly caPublicKeyLine: string;
  readonly agentSocket: string;
  readonly krlFile: string;
  /** Environment for loadCertificateConfig / the API process. */
  readonly env: Readonly<Record<string, string>>;
  /** New client key pair (unencrypted, test only). Returns the .pub path. */
  newClientKey(name: string): {
    privateFile: string;
    publicFile: string;
    line: string;
  };
  /** ssh-keygen -Q against the KRL: true = REVOKED, false = ok. */
  krlRevokes(certificateFile: string, krlFile?: string): boolean;
  /** ssh-keygen -L output (TZ=UTC). */
  describe(certificateFile: string): string;
  /** ssh-keygen -l fingerprint of a public key or certificate file. */
  fingerprint(file: string): string;
  close(): Promise<void>;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Creates the CA, starts its agent and adds the key; creates an empty KRL. */
export async function startTestCa(
  options: { addKey?: boolean } = {},
): Promise<TestCa> {
  const dir = mkdtempSync(join(tmpdir(), 'zt-test-ca-'));
  const caKey = join(dir, 'user_ca');
  const caPublicKeyFile = `${caKey}.pub`;
  const agentSocket = join(dir, 'agent.sock');
  const krlFile = join(dir, 'revoked_keys');
  const env = { LC_ALL: 'C', TZ: 'UTC', PATH: '/usr/bin:/bin' };

  execFileSync(
    SSH_KEYGEN,
    [
      '-q',
      '-t',
      'ed25519',
      '-N',
      TEST_ONLY_PASSPHRASE,
      '-C',
      'zt-test-ca',
      '-f',
      caKey,
    ],
    { env, stdio: 'ignore' },
  );
  const caPublicKeyLine = readFileSync(caPublicKeyFile, 'utf8').trim();

  const agent: ChildProcess = spawn(SSH_AGENT, ['-D', '-a', agentSocket], {
    env,
    stdio: 'ignore',
  });
  for (let i = 0; i < 100 && !existsSync(agentSocket); i += 1) {
    await sleep(20);
  }
  if (!existsSync(agentSocket)) {
    agent.kill('SIGKILL');
    throw new Error('test ssh-agent did not start');
  }
  if (options.addKey !== false) {
    const askpass = join(dir, 'askpass.sh');
    writeFileSync(askpass, `#!/bin/sh\necho '${TEST_ONLY_PASSPHRASE}'\n`, {
      mode: 0o700,
    });
    execFileSync(SSH_ADD, ['-q', caKey], {
      env: {
        ...env,
        SSH_AUTH_SOCK: agentSocket,
        SSH_ASKPASS: askpass,
        SSH_ASKPASS_REQUIRE: 'force',
        DISPLAY: ':0',
      },
      stdio: 'ignore',
    });
    rmSync(askpass);
  }
  // Initial empty KRL, as created at deployment.
  const emptySpec = join(dir, 'empty.spec');
  writeFileSync(emptySpec, '');
  execFileSync(
    SSH_KEYGEN,
    ['-q', '-k', '-f', krlFile, '-s', caPublicKeyFile, emptySpec],
    { env, stdio: 'ignore' },
  );

  const run = (args: string[]): { code: number; out: string } => {
    try {
      return {
        code: 0,
        out: execFileSync(SSH_KEYGEN, args, {
          env,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        }),
      };
    } catch (error: unknown) {
      const e = error as { status?: number; stdout?: string };
      return { code: e.status ?? -1, out: e.stdout ?? '' };
    }
  };

  return {
    dir,
    caPublicKeyFile,
    caPublicKeyLine,
    agentSocket,
    krlFile,
    env: {
      SSH_CA_PUBLIC_KEY_FILE: caPublicKeyFile,
      SSH_CA_AGENT_SOCKET: agentSocket,
      SSH_KRL_FILE: krlFile,
      SSH_KEYGEN_PATH: SSH_KEYGEN,
    },
    newClientKey(name: string) {
      const privateFile = join(dir, name);
      execFileSync(
        SSH_KEYGEN,
        [
          '-q',
          '-t',
          'ed25519',
          '-N',
          '',
          '-C',
          `${name}@test`,
          '-f',
          privateFile,
        ],
        { env, stdio: 'ignore' },
      );
      const publicFile = `${privateFile}.pub`;
      return {
        privateFile,
        publicFile,
        line: readFileSync(publicFile, 'utf8').trim(),
      };
    },
    krlRevokes(certificateFile: string, krl = krlFile) {
      const { code, out } = run(['-Q', '-f', krl, certificateFile]);
      if (code === 1 && out.includes('REVOKED')) return true;
      if (code === 0 && out.includes(': ok')) return false;
      throw new Error(`unexpected ssh-keygen -Q result ${code}`);
    },
    describe(certificateFile: string) {
      const { code, out } = run(['-L', '-f', certificateFile]);
      if (code !== 0) throw new Error('ssh-keygen -L failed');
      return out;
    },
    fingerprint(file: string) {
      const { code, out } = run(['-l', '-E', 'sha256', '-f', file]);
      const fp = /SHA256:[A-Za-z0-9+/]{43}/.exec(out)?.[0];
      if (code !== 0 || fp === undefined)
        throw new Error('ssh-keygen -l failed');
      return fp;
    },
    async close() {
      agent.kill('SIGTERM');
      await sleep(20);
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
