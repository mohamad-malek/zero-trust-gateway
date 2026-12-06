/**
 * Certificate revocation (under /api/v1, access token required, no-store):
 *
 *   POST /certificates/:id/revoke   { reason }  → 200 revocation record
 *
 * Allowed for the certificate's owner, or a current holder of the revoker
 * role; both are re-checked in the database inside the revocation
 * transaction (the guard's role list is not used). Anyone else gets the
 * same 404 as for a missing certificate. The body must be application/json.
 *
 * Admission: the same guard and the same per-process permits as
 * POST /access/requests (Gate C). The access token is verified locally
 * first, then one shared permit is taken BEFORE the database account
 * lookup; over the limit the request is refused at once (503, Retry-After)
 * without a lookup. The handler releases the permit when its database and
 * KRL work has settled.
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
import { authRequired, setNoStore } from '../auth/auth-errors';
import { getCurrentUser } from '../auth/guards/request-context';
import {
  AccessExceptionFilter,
  accessUnavailable,
} from '../access/access-errors';
import { claimLease } from '../access/access-request-admission';
import { AccessRequestAdmissionGuard } from '../access/access-request-admission.guard';
import { INVALID_REQUEST_MESSAGE } from '../access/dto/access-requests';
import {
  CertificatesService,
  type RevocationView,
} from './certificates.service';
import {
  parseCertificateId,
  parseRevokeCertificate,
} from './dto/revoke-certificate';

@Controller('certificates')
@UseFilters(AccessExceptionFilter)
export class CertificatesController {
  constructor(private readonly certificates: CertificatesService) {}

  @Post(':id/revoke')
  @HttpCode(200)
  @UseGuards(AccessRequestAdmissionGuard)
  async revoke(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('id') id: string,
  ): Promise<RevocationView> {
    setNoStore(response);
    const lease = claimLease(request);
    if (lease === undefined) {
      // No permit held (released on a closed response): no database work.
      throw accessUnavailable();
    }
    try {
      const user = getCurrentUser(request);
      if (user === undefined) {
        throw authRequired();
      }
      if (request.is('application/json') !== 'application/json') {
        throw new BadRequestException(INVALID_REQUEST_MESSAGE);
      }
      const certificateId = parseCertificateId(id);
      const { reason } = parseRevokeCertificate(request.body as unknown);
      return await this.certificates.revoke(user, certificateId, reason);
    } finally {
      lease.release();
    }
  }
}
