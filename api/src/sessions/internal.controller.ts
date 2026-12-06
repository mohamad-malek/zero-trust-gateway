/**
 * Internal endpoints for the gateway shell (under /api/v1, no-store):
 *
 *   POST /internal/grants/check        -> grant check + session claim
 *   POST /internal/sessions/:id/end    -> session end
 *
 * Reachable only from a loopback peer with the local service credential
 * (InternalServiceGuard). They share the Gate C write admission, so claims
 * and ends cannot take more pooled database connections than the other
 * write routes. The body must be application/json.
 */
import {
  BadRequestException,
  Controller,
  HttpCode,
  Param,
  Post,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { setNoStore } from '../auth/auth-errors';
import { AccessExceptionFilter } from '../access/access-errors';
import { INVALID_REQUEST_MESSAGE } from '../access/dto/access-requests';
import { parseGrantCheck, parseSessionEnd } from './dto/internal-requests';
import { InternalServiceGuard } from './internal-service.guard';
import { SessionsService, type GrantCheckView } from './sessions.service';

function jsonBody(request: Request): unknown {
  if (request.is('application/json') !== 'application/json') {
    throw new BadRequestException(INVALID_REQUEST_MESSAGE);
  }
  return request.body as unknown;
}

@Controller('internal')
@UseFilters(AccessExceptionFilter)
@UseGuards(InternalServiceGuard)
export class InternalController {
  constructor(private readonly sessions: SessionsService) {}

  @Post('grants/check')
  @HttpCode(200)
  checkGrant(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<GrantCheckView> {
    setNoStore(response);
    return this.sessions.checkGrant(parseGrantCheck(jsonBody(request)));
  }

  @Post('sessions/:id/end')
  @HttpCode(200)
  async endSession(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('id') id: string,
  ): Promise<{ ended: true }> {
    setNoStore(response);
    await this.sessions.endSession(id, parseSessionEnd(jsonBody(request)));
    return { ended: true };
  }
}
