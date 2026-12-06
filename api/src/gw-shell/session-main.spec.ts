import { sessionIdentity } from './session-main';

const CERT = 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ';
const GOOD = { SUDO_USER: 'alice', SUDO_UID: '1001', GW_USER_CERT: CERT };

describe('session stage identity (what sudo provides)', () => {
  it('accepts the sudo-provided account and certificate', () => {
    expect(sessionIdentity(GOOD, 996)).toEqual({
      username: 'alice',
      certificate: CERT,
    });
  });

  it('refuses root (the stage never runs as root)', () => {
    expect(sessionIdentity(GOOD, 0)).toBeNull();
  });

  it('refuses a direct run without sudo (no SUDO_USER / SUDO_UID)', () => {
    expect(sessionIdentity({ GW_USER_CERT: CERT }, 996)).toBeNull();
    expect(
      sessionIdentity({ GW_USER_CERT: CERT, SUDO_USER: 'alice' }, 996),
    ).toBeNull();
  });

  it.each([
    ['root', { SUDO_USER: 'root' }],
    ['the Ansible principal', { SUDO_USER: 'sna12-test' }],
    ['a second-hop principal', { SUDO_USER: 'hop2:alice' }],
    ['an uppercase name', { SUDO_USER: 'Alice' }],
    ['a name with a space', { SUDO_USER: 'alice bob' }],
    ['an empty name', { SUDO_USER: '' }],
    ['uid 0', { SUDO_UID: '0' }],
    ['a non-numeric uid', { SUDO_UID: '1001; id' }],
    ['no certificate', { GW_USER_CERT: undefined }],
    ['a non-certificate key', { GW_USER_CERT: 'ssh-ed25519 AAAA' }],
    ['a multi-line value', { GW_USER_CERT: `${CERT}\n${CERT}` }],
  ])('refuses %s', (_name, over) => {
    expect(sessionIdentity({ ...GOOD, ...over }, 996)).toBeNull();
  });
});
