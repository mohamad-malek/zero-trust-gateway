/**
 * Dashboard-facing session and audit endpoints (under /api/v1, access token
 * required, every response no-store):
 *
 *   GET  /sessions                    senior, auditor   list (filter, pages)
 *   GET  /sessions/:id                senior, auditor   one session
 *   GET  /sessions/:id/commands       senior, auditor   command audit availability
 *   GET  /sessions/:id/recording      senior, auditor   verified playback
 *   POST /sessions/:id/terminate      senior            terminate + receipt
 *   GET  /audit/logs                  senior, auditor   audit chain entries
 *   GET  /audit/log/verify            senior, auditor   chain verification
 *
 * The access token guard re-reads the account and its roles from the
 * database on every request; the service decides the role (403 otherwise)
 * and the repository re-checks the senior role inside the termination
 * transaction. Bodies must be application/json; unknown query parameters
 * are refused (400, never echoed).
 */
import {
  BadRequestException,
  Controller,
  Get,
  HttpCode,
  Param,
  Post,
  Query,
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
import { AccessExceptionFilter } from '../access/access-errors';
import { INVALID_REQUEST_MESSAGE } from '../access/dto/access-requests';
import {
  parseAuditList,
  parseCommandList,
  parseSessionList,
  parseTerminate,
} from './dto/admin-requests';
import { parseSessionId } from './dto/internal-requests';
import {
  SessionAdminService,
  type AuditListView,
  type CommandListView,
  type RecordingView,
  type SessionListView,
  type SessionView,
  type TerminationReceipt,
} from './session-admin.service';

function currentUser(request: Request): CurrentUser {
  const user = getCurrentUser(request);
  if (user === undefined) {
    throw authRequired();
  }
  return user;
}

type QueryParams = Record<string, unknown>;

@Controller('sessions')
@UseFilters(AccessExceptionFilter)
@UseGuards(AccessTokenGuard)
export class SessionAdminController {
  constructor(private readonly admin: SessionAdminService) {}

  @Get()
  list(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Query() query: QueryParams,
  ): Promise<SessionListView> {
    setNoStore(response);
    return this.admin.listSessions(
      currentUser(request),
      parseSessionList(query),
    );
  }

  @Get(':id')
  get(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('id') id: string,
  ): Promise<SessionView> {
    setNoStore(response);
    return this.admin.getSession(currentUser(request), parseSessionId(id));
  }

  @Get(':id/commands')
  commands(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('id') id: string,
    @Query() query: QueryParams,
  ): Promise<CommandListView> {
    setNoStore(response);
    parseCommandList(query);
    return this.admin.listCommands(currentUser(request), parseSessionId(id));
  }

  @Get(':id/recording')
  recording(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('id') id: string,
  ): Promise<RecordingView> {
    setNoStore(response);
    return this.admin.getRecording(currentUser(request), parseSessionId(id));
  }

  @Post(':id/terminate')
  @HttpCode(200)
  terminate(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('id') id: string,
  ): Promise<TerminationReceipt> {
    setNoStore(response);
    const user = currentUser(request);
    if (request.is('application/json') !== 'application/json') {
      throw new BadRequestException(INVALID_REQUEST_MESSAGE);
    }
    const sessionId = parseSessionId(id);
    const { reason } = parseTerminate(request.body as unknown);
    return this.admin.terminate(user, sessionId, reason);
  }
}

@Controller('audit')
@UseFilters(AccessExceptionFilter)
@UseGuards(AccessTokenGuard)
export class AuditController {
  constructor(private readonly admin: SessionAdminService) {}

  @Get('logs')
  logs(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Query() query: QueryParams,
  ): Promise<AuditListView> {
    setNoStore(response);
    return this.admin.listAudit(currentUser(request), parseAuditList(query));
  }

  @Get('log/verify')
  verify(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<{
    valid: boolean;
    checkedEntries: number;
    firstInvalidId: string | null;
  }> {
    setNoStore(response);
    return this.admin.verifyAudit(currentUser(request));
  }
}
