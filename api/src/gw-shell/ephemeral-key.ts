/**
 * The throw-away Ed25519 key of one session's second hop.
 *
 * It is created with ssh-keygen (argument array, closed stdin, timeout) in
 * the session's private directory (mode 0700, owned by the service account),
 * without a passphrase because nobody is there to type one and the file is
 * readable by that account only. Only the PUBLIC key leaves this process
 * (to be certified by the API). The private key is deleted with the
 * directory when the session ends.
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { runSshKeygen, SshKeygenError } from '../certificates/ssh-keygen';
import {
  parseEd25519PublicKey,
  type SshPublicKey,
} from '../certificates/ssh-public-key';

export interface EphemeralKey {
  readonly privateFile: string;
  readonly publicKey: SshPublicKey;
}

export async function createEphemeralKey(
  directory: string,
  sshKeygenPath: string,
): Promise<EphemeralKey> {
  const privateFile = join(directory, 'id');
  const result = await runSshKeygen(
    sshKeygenPath,
    ['-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', privateFile],
    { LC_ALL: 'C', PATH: '/usr/bin:/bin' },
  );
  if (result.code !== 0) {
    throw new SshKeygenError('generate key');
  }
  const [type, data] = (await readFile(`${privateFile}.pub`, 'utf8'))
    .trim()
    .split(/\s+/);
  return {
    privateFile,
    publicKey: parseEd25519PublicKey(`${type ?? ''} ${data ?? ''}`),
  };
}
