import { timingSafeEqual } from 'node:crypto';
import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import {
  ACCESS_COOKIE_NAME,
  AuthenticatedRequest,
  CSRF_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
} from './auth.guard';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

@Injectable()
export class CsrfGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    if (SAFE_METHODS.has(req.method.toUpperCase())) {
      return true;
    }

    // Only enforce double-submit CSRF when authenticating via cookies
    const hasAuthCookie = Boolean(
      req.cookies?.[ACCESS_COOKIE_NAME] || req.cookies?.[REFRESH_COOKIE_NAME],
    );
    if (!hasAuthCookie) {
      return true;
    }

    const cookieCsrf = req.cookies?.[CSRF_COOKIE_NAME];
    const headerCsrf = req.headers['x-csrf-token'];
    const headerValue = Array.isArray(headerCsrf) ? headerCsrf[0] : headerCsrf;

    if (
      typeof cookieCsrf !== 'string' ||
      typeof headerValue !== 'string' ||
      cookieCsrf.length === 0 ||
      cookieCsrf.length !== headerValue.length ||
      !timingSafeEqual(Buffer.from(cookieCsrf), Buffer.from(headerValue))
    ) {
      throw new ForbiddenException('Invalid or missing CSRF token.');
    }

    return true;
  }
}
