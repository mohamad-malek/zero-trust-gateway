import {
  Controller,
  Get,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { AuthExceptionFilter, authRequired, setNoStore } from './auth-errors';
import { AccessTokenGuard } from './guards/access-token.guard';
import { getCurrentUser } from './guards/request-context';

export interface MeResponse {
  readonly id: string;
  readonly username: string;
  readonly fullName: string | null;
  readonly email: string | null;
  readonly status: 'ACTIVE' | 'LOCKED';
  readonly mfaEnabled: boolean;
  readonly roles: readonly string[];
}

/** GET /api/v1/me: the caller's current account and roles (from the database). */
@Controller('me')
@UseFilters(AuthExceptionFilter)
export class MeController {
  @Get()
  @UseGuards(AccessTokenGuard)
  me(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): MeResponse {
    setNoStore(response);
    const user = getCurrentUser(request);
    if (user === undefined) {
      throw authRequired();
    }
    return {
      id: user.id,
      username: user.username,
      fullName: user.fullName,
      email: user.email,
      status: user.status,
      mfaEnabled: user.mfaEnabled,
      roles: user.roles,
    };
  }
}
