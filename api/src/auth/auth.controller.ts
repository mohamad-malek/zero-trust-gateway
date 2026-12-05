/**
 * Authentication endpoints (all under /api/v1):
 *
 *   POST /auth/login            username + password + TOTP → access token
 *   POST /auth/mfa/enroll       username + password + activation code
 *                               → pending secret, QR code, enrollment token
 *   POST /auth/mfa/verify       enrollment token + TOTP → MFA enabled
 *   POST /auth/mfa/activations  access token (senior) + userId
 *                               → one-time activation code
 *
 * Bodies must be JSON. All responses are marked no-store. Errors are
 * generic (see auth-errors.ts). Refusals (401) of login, enroll and verify
 * are paced to a bounded minimum duration (see failure-pacing.ts).
 */
import {
  BadRequestException,
  Controller,
  HttpCode,
  Post,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { AuthExceptionFilter, authRequired, setNoStore } from './auth-errors';
import { AuthService } from './auth.service';
import { FailurePacer } from './failure-pacing';
import {
  INVALID_REQUEST_MESSAGE,
  parseActivationRequest,
  parseEnrollRequest,
  parseLoginRequest,
  parseVerifyRequest,
} from './dto/auth-requests';
import { AccessTokenGuard, bearerToken } from './guards/access-token.guard';
import { getCurrentUser, requestSource } from './guards/request-context';
import { SourceThrottleGuard } from './guards/source-throttle.guard';
import {
  MfaService,
  type ActivationIssued,
  type EnrollmentMaterial,
} from './mfa/mfa.service';

export interface LoginResponse {
  readonly accessToken: string;
  readonly tokenType: 'Bearer';
  readonly expiresIn: number;
  readonly expiresAt: string;
}

/** Only application/json bodies are accepted (no form posts). */
function jsonBody(request: Request): unknown {
  if (request.is('application/json') !== 'application/json') {
    throw new BadRequestException(INVALID_REQUEST_MESSAGE);
  }
  return request.body as unknown;
}

@Controller('auth')
@UseFilters(AuthExceptionFilter)
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly mfa: MfaService,
    private readonly pacer: FailurePacer,
  ) {}

  @Post('login')
  @HttpCode(200)
  @UseGuards(SourceThrottleGuard)
  async login(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<LoginResponse> {
    setNoStore(response);
    const body = parseLoginRequest(jsonBody(request));
    const issued = await this.pacer.run(() =>
      this.auth.login(body, requestSource(request)),
    );
    return {
      accessToken: issued.token,
      tokenType: 'Bearer',
      expiresIn: issued.expiresIn,
      expiresAt: issued.expiresAt.toISOString(),
    };
  }

  @Post('mfa/enroll')
  @HttpCode(200)
  @UseGuards(SourceThrottleGuard)
  async enroll(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<EnrollmentMaterial> {
    setNoStore(response);
    const body = parseEnrollRequest(jsonBody(request));
    return this.pacer.run(() => this.mfa.enroll(body, requestSource(request)));
  }

  @Post('mfa/verify')
  @HttpCode(200)
  @UseGuards(SourceThrottleGuard)
  async verify(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<{ readonly mfaEnabled: true }> {
    setNoStore(response);
    const body = parseVerifyRequest(jsonBody(request));
    return this.pacer.run(() =>
      this.mfa.confirm(bearerToken(request), body, requestSource(request)),
    );
  }

  @Post('mfa/activations')
  @HttpCode(201)
  @UseGuards(AccessTokenGuard)
  async issueActivation(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<ActivationIssued> {
    setNoStore(response);
    const issuer = getCurrentUser(request);
    if (issuer === undefined) {
      throw authRequired();
    }
    const body = parseActivationRequest(jsonBody(request));
    return this.mfa.issueActivation(issuer, body, requestSource(request));
  }
}
