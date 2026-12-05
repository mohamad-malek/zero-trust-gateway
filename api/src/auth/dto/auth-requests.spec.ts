import { BadRequestException } from '@nestjs/common';
import {
  parseActivationRequest,
  parseEnrollRequest,
  parseLoginRequest,
  parseVerifyRequest,
} from './auth-requests';

const CODE = 'A'.repeat(43);

function rejects(fn: () => unknown): void {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(BadRequestException);
    expect((error as BadRequestException).getResponse()).toEqual({
      statusCode: 400,
      message: 'Invalid request',
      error: 'Bad Request',
    });
    return;
  }
  throw new Error('expected a 400');
}

describe('request validation', () => {
  const login = { username: 'alice', password: 'pw', totp: '123456' };

  it('accepts valid bodies', () => {
    expect(parseLoginRequest(login)).toEqual(login);
    expect(
      parseEnrollRequest({
        username: 'a.b-c_1',
        password: ' x ',
        activationCode: CODE,
      }),
    ).toEqual({
      username: 'a.b-c_1',
      password: ' x ',
      activationCode: CODE,
    });
    expect(parseVerifyRequest({ totp: '000000' })).toEqual({ totp: '000000' });
    const userId = '0b8e7c1e-1f2a-4b3c-8d4e-5f6a7b8c9d0e';
    expect(parseActivationRequest({ userId })).toEqual({ userId });
  });

  it('rejects an empty password (anonymous-bind bypass) and over-long passwords', () => {
    rejects(() => parseLoginRequest({ ...login, password: '' }));
    rejects(() =>
      parseEnrollRequest({
        username: 'alice',
        password: '',
        activationCode: CODE,
      }),
    );
    rejects(() => parseLoginRequest({ ...login, password: 'x'.repeat(1025) }));
  });

  it.each([
    'Alice',
    'a*',
    '*',
    'a)(uid=*',
    'a,ou=x',
    'a\\2a',
    'a b',
    '',
    '-alice',
    'a'.repeat(33),
    'ä',
    'alice\u0000',
  ])(
    'rejects username %j (LDAP/DN special characters, case, length)',
    (username) => {
      rejects(() => parseLoginRequest({ ...login, username }));
    },
  );

  it.each(['12345', '1234567', '12345a', ' 123456', ''])(
    'rejects TOTP %j',
    (totp) => {
      rejects(() => parseLoginRequest({ ...login, totp }));
      rejects(() => parseVerifyRequest({ totp }));
    },
  );

  it('rejects non-objects, arrays, missing, extra and non-string fields', () => {
    for (const body of [
      undefined,
      null,
      'x',
      42,
      [],
      [login],
      Object.create(null) as object,
    ]) {
      rejects(() => parseLoginRequest(body));
    }
    rejects(() => parseLoginRequest({ username: 'alice', password: 'pw' }));
    rejects(() => parseLoginRequest({ ...login, extra: 'x' }));
    rejects(() => parseLoginRequest({ ...login, totp: 123456 }));
    rejects(() => parseLoginRequest({ ...login, password: ['pw'] }));
    rejects(() =>
      parseLoginRequest(
        JSON.parse(
          '{"username":"alice","password":"pw","totp":"123456","__proto__":{"x":1}}',
        ),
      ),
    );
  });

  it('rejects malformed activation codes and user ids', () => {
    for (const code of [
      'A'.repeat(42),
      'A'.repeat(44),
      `${'A'.repeat(42)}=`,
      `${'A'.repeat(42)}+`,
    ]) {
      rejects(() =>
        parseEnrollRequest({
          username: 'alice',
          password: 'pw',
          activationCode: code,
        }),
      );
    }
    for (const userId of [
      'x',
      '0B8E7C1E-1F2A-4B3C-8D4E-5F6A7B8C9D0E',
      `'; DROP TABLE users; --`,
    ]) {
      rejects(() => parseActivationRequest({ userId }));
    }
  });
});
