import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { DatabaseModule } from '../database/database.module';
import { AccountStateRepository } from './account-state.repository';
import { AttemptAdmission } from './attempt-admission';
import {
  AccountAttemptLocks,
  ATTEMPT_LOCK_OPTIONS,
  DEFAULT_ATTEMPT_LOCK_OPTIONS,
} from './attempt-lock';
import { loadAuthConfig, type AuthConfig } from './auth-config';
import { AUTH_CONFIG } from './auth.constants';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { AUTH_CLOCK, systemClock } from './clock';
import { AccessTokenGuard } from './guards/access-token.guard';
import { SourceThrottleGuard } from './guards/source-throttle.guard';
import {
  DEFAULT_FAILURE_PACING,
  FAILURE_PACING,
  FailurePacer,
} from './failure-pacing';
import {
  createLdapsClient,
  LDAP_CLIENT_FACTORY,
  LdapDirectory,
} from './ldap/ldap-directory';
import { MeController } from './me.controller';
import { MfaSecretCipher } from './mfa/mfa-secret-cipher';
import { MfaService } from './mfa/mfa.service';
import { PrimaryAuthenticator } from './primary-authenticator';
import {
  DEFAULT_SOURCE_THROTTLE,
  SOURCE_THROTTLE_OPTIONS,
  SourceThrottle,
} from './throttle/source-throttle';
import { TokenService } from './tokens/token.service';

/**
 * Authentication: LDAPS first factor, TOTP MFA, access tokens and the
 * protected /me route. Configuration is validated when the module is
 * created; a missing or invalid setting stops startup.
 */
@Module({
  imports: [DatabaseModule, JwtModule.register({})],
  controllers: [AuthController, MeController],
  providers: [
    { provide: AUTH_CONFIG, useFactory: () => loadAuthConfig(process.env) },
    { provide: AUTH_CLOCK, useValue: systemClock },
    { provide: LDAP_CLIENT_FACTORY, useValue: createLdapsClient },
    { provide: SOURCE_THROTTLE_OPTIONS, useValue: DEFAULT_SOURCE_THROTTLE },
    { provide: FAILURE_PACING, useValue: DEFAULT_FAILURE_PACING },
    { provide: ATTEMPT_LOCK_OPTIONS, useValue: DEFAULT_ATTEMPT_LOCK_OPTIONS },
    FailurePacer,
    {
      provide: MfaSecretCipher,
      inject: [AUTH_CONFIG],
      useFactory: (config: AuthConfig) =>
        new MfaSecretCipher(config.mfaEncryptionKey, config.mfaKeyId),
    },
    AccountStateRepository,
    AccountAttemptLocks,
    AttemptAdmission,
    LdapDirectory,
    PrimaryAuthenticator,
    TokenService,
    SourceThrottle,
    SourceThrottleGuard,
    AccessTokenGuard,
    AuthService,
    MfaService,
  ],
  exports: [AccessTokenGuard, TokenService, AccountStateRepository],
})
export class AuthModule {}
