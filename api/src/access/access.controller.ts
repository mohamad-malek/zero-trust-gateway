/**
 * RBAC and access-request endpoints (all under /api/v1, access token
 * required, responses marked no-store):
 *
 *   GET  /servers               targets the caller may currently open an SSH
 *                               session to, with the effective duration
 *   POST /access/requests       { serverId, reason } → recorded RBAC decision
 *                               (201; `decision` is APPROVED or DENIED)
 *   GET  /access/requests/:id   the caller's own request (404 otherwise)
 *
 * Request bodies must be application/json. The access token guard runs
 * first, so an unauthenticated request is always 401, whatever its body.
 *
 * POST /access/requests is admission-bounded (access-request-admission.ts):
 * its guard validates the token locally, takes a permit (or refuses at once
 * with a generic 503), then runs the access token guard. The handler
 * releases the permit after all of its database work has settled.
 */
import {
  BadRequestException,
  Controller,
  Get,
  HttpCode,
  Param,
  Post,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import type { CurrentUser } from '../auth/account-state.repository';
import { authRequired, setNoStore } from '../auth/auth-errors';
import { AccessTokenGuard } from '../auth/guards/access-token.guard';
import { getCurrentUser } from '../auth/guards/request-context';
import { accessUnavailable, AccessExceptionFilter } from './access-errors';
import { claimLease } from './access-request-admission';
import { AccessRequestAdmissionGuard } from './access-request-admission.guard';
import {
  AccessService,
  type AccessRequestCreated,
  type AccessRequestView,
  type ServersResponse,
} from './access.service';
import {
  INVALID_REQUEST_MESSAGE,
  parseAccessRequestId,
  parseCreateAccessRequest,
} from './dto/access-requests';
import { trustedSourceAddress } from './source-address';

/** Only application/json bodies are accepted (no form posts). */
function jsonBody(request: Request): unknown {
  if (request.is('application/json') !== 'application/json') {
    throw new BadRequestException(INVALID_REQUEST_MESSAGE);
  }
  return request.body as unknown;
}

function currentUser(request: Request): CurrentUser {
  const user = getCurrentUser(request);
  if (user === undefined) {
    throw authRequired();
  }
  return user;
}

@Controller('servers')
@UseFilters(AccessExceptionFilter)
export class ServersController {
  constructor(private readonly access: AccessService) {}

  @Get()
  @UseGuards(AccessTokenGuard)
  async list(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<ServersResponse> {
    setNoStore(response);
    return this.access.listServers(currentUser(request));
  }
}

@Controller('access/requests')
@UseFilters(AccessExceptionFilter)
export class AccessRequestsController {
  constructor(private readonly access: AccessService) {}

  @Post()
  @HttpCode(201)
  @UseGuards(AccessRequestAdmissionGuard)
  async create(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<AccessRequestCreated> {
    setNoStore(response);
    const lease = claimLease(request);
    if (lease === undefined) {
      // No permit held (released on a closed response): no database work.
      throw accessUnavailable();
    }
    try {
      const user = currentUser(request);
      const body = parseCreateAccessRequest(jsonBody(request));
      return await this.access.createRequest(
        user,
        body,
        trustedSourceAddress(request),
      );
    } finally {
      lease.release();
    }
  }

  @Get(':id')
  @UseGuards(AccessTokenGuard)
  async get(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('id') id: string,
  ): Promise<AccessRequestView> {
    setNoStore(response);
    const user = currentUser(request);
    return this.access.getRequest(user, parseAccessRequestId(id));
  }
}
