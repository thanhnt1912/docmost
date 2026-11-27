import {
  BadRequestException,
  Controller,
  ForbiddenException,
  Get,
  Logger,
  Param,
  Query,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { SkipThrottle, ThrottlerGuard } from '@nestjs/throttler';
import { RedisService } from '@nestjs-labs/nestjs-ioredis';
import type { Redis } from 'ioredis';
import { FastifyReply, FastifyRequest } from 'fastify';
import { Workspace } from '@docmost/db/types/entity.types';
import { Public } from '../../common/decorators/public.decorator';
import { EnvironmentService } from '../../integrations/environment/environment.service';
import {
  ALL_NAMED_THROTTLERS_SKIPPED,
  AUTH_THROTTLER,
} from '../../integrations/throttle/throttler-names';
import { SessionService } from '../session/session.service';
import { AuthentikRbacService } from './services/authentik-rbac.service';
import { OidcProviderService } from './services/oidc-provider.service';
import { SsoProvisioningService } from './services/sso-provisioning.service';
import { OidcLoginState } from './sso.types';

const OIDC_STATE_PREFIX = 'sso:oidc:state:';
const OIDC_STATE_TTL_SECONDS = 300;
const KNOWN_LOGIN_ERROR_CODES = new Set([
  'no_access',
  'user_disabled',
  'email_not_verified',
  'signup_disabled',
  'sso_unavailable',
  'invalid_state',
  'workspace_not_found',
]);

@Public()
@SkipThrottle({ ...ALL_NAMED_THROTTLERS_SKIPPED, [AUTH_THROTTLER]: false })
@UseGuards(ThrottlerGuard)
@Controller('sso/oidc')
export class SsoController {
  private readonly logger = new Logger(SsoController.name);
  private readonly redis: Redis;

  constructor(
    private readonly redisService: RedisService,
    private readonly environmentService: EnvironmentService,
    private readonly sessionService: SessionService,
    private readonly oidcProviderService: OidcProviderService,
    private readonly authentikRbacService: AuthentikRbacService,
    private readonly ssoProvisioningService: SsoProvisioningService,
  ) {
    this.redis = this.redisService.getOrThrow();
  }

  @Get('login')
  async loginDefault(
    @Req() req: FastifyRequest,
    @Res() res: FastifyReply,
    @Query('redirect') redirect?: string,
  ) {
    return this.handleLogin(req, res, undefined, redirect);
  }

  @Get(':providerId/login')
  async loginByProvider(
    @Param('providerId') providerId: string,
    @Req() req: FastifyRequest,
    @Res() res: FastifyReply,
    @Query('redirect') redirect?: string,
  ) {
    return this.handleLogin(req, res, providerId, redirect);
  }

  @Get('callback')
  async callbackDefault(
    @Req() req: FastifyRequest,
    @Res() res: FastifyReply,
    @Query() query: Record<string, string>,
  ) {
    return this.handleCallback(req, res, query, undefined);
  }

  @Get(':providerId/callback')
  async callbackByProvider(
    @Param('providerId') providerId: string,
    @Req() req: FastifyRequest,
    @Res() res: FastifyReply,
    @Query() query: Record<string, string>,
  ) {
    return this.handleCallback(req, res, query, providerId);
  }

  private async handleLogin(
    req: FastifyRequest,
    res: FastifyReply,
    providerId: string | undefined,
    redirect: string | undefined,
  ) {
    const workspaceId = (req.raw as any).workspaceId as string | undefined;
    if (!workspaceId) {
      return this.redirectWithError(res, 'workspace_not_found');
    }

    const provider = await this.oidcProviderService.getEnabledProvider(
      workspaceId,
      providerId,
    );
    if (!provider) {
      return this.redirectWithError(res, 'sso_unavailable');
    }

    try {
      const redirectUri = this.oidcProviderService.resolveRedirectUri(provider);
      const { authorizationUrl, state, nonce, codeVerifier } =
        await this.oidcProviderService.createAuthorizationRequest(
          provider,
          redirectUri,
        );

      const loginState: OidcLoginState = {
        providerId: provider.id,
        workspaceId,
        nonce,
        codeVerifier,
        redirectUri,
        redirect: this.sanitizeRedirect(redirect),
      };

      await this.redis.set(
        `${OIDC_STATE_PREFIX}${state}`,
        JSON.stringify(loginState),
        'EX',
        OIDC_STATE_TTL_SECONDS,
      );

      return res.status(302).redirect(authorizationUrl);
    } catch (err) {
      this.logger.error(
        `Failed to initiate OIDC login for provider ${provider.id}: ${(err as Error).message}`,
      );
      return this.redirectWithError(res, 'oidc_failed');
    }
  }

  private async handleCallback(
    req: FastifyRequest,
    res: FastifyReply,
    query: Record<string, string>,
    providerIdParam: string | undefined,
  ) {
    if (query.error) {
      this.logger.warn(
        `OIDC IdP returned error: ${query.error} (${query.error_description || 'no description'})`,
      );
      return this.redirectWithError(res, 'oidc_failed');
    }

    const state = query.state;
    if (!state) {
      return this.redirectWithError(res, 'invalid_state');
    }

    const stateKey = `${OIDC_STATE_PREFIX}${state}`;
    const txResult = await this.redis.multi().get(stateKey).del(stateKey).exec();
    const rawState = txResult?.[0]?.[1] as string | null | undefined;
    if (!rawState) {
      return this.redirectWithError(res, 'invalid_state');
    }

    let loginState: OidcLoginState;
    try {
      loginState = JSON.parse(rawState) as OidcLoginState;
    } catch {
      return this.redirectWithError(res, 'invalid_state');
    }

    const workspace = (req.raw as any).workspace as Workspace | undefined;
    const workspaceId = (req.raw as any).workspaceId as string | undefined;
    if (!workspace || !workspaceId || workspaceId !== loginState.workspaceId) {
      return this.redirectWithError(res, 'workspace_not_found');
    }

    if (providerIdParam && providerIdParam !== loginState.providerId) {
      return this.redirectWithError(res, 'invalid_state');
    }

    const provider = await this.oidcProviderService.getEnabledProvider(
      workspaceId,
      loginState.providerId,
    );
    if (!provider) {
      return this.redirectWithError(res, 'sso_unavailable');
    }

    try {
      // Reconstruct callback URL from the stored external redirectUri so reverse proxies (Traefik) never mismatch scheme/host.
      const callbackUrl = new URL(loginState.redirectUri);
      for (const [key, value] of Object.entries(query)) {
        if (typeof value === 'string') {
          callbackUrl.searchParams.set(key, value);
        }
      }

      const claims = await this.oidcProviderService.exchangeCodeAndFetchClaims(
        provider,
        callbackUrl,
        state,
        loginState,
      );

      const evaluated = this.authentikRbacService.evaluate(claims);
      if (!evaluated.allowed) {
        this.logger.warn(
          `OIDC access denied for sub=${claims.sub} role=${claims.role || ''}`,
        );
        return this.redirectWithError(res, evaluated.reason || 'no_access');
      }

      const user = await this.ssoProvisioningService.provisionAndSyncUser({
        workspace,
        providerId: provider.id,
        allowSignup: provider.allowSignup,
        groupSync: provider.groupSync,
        claims,
        evaluated,
      });

      const authToken = await this.sessionService.createSessionAndToken(user);
      res.setCookie('authToken', authToken, {
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        expires: this.environmentService.getCookieExpiresIn(),
        secure: this.environmentService.isHttps(),
      });

      return res.status(302).redirect(this.sanitizeRedirect(loginState.redirect));
    } catch (err) {
      const errorCode = this.extractSafeErrorCode(err);
      this.logger.warn(
        `OIDC callback failed (${errorCode}): ${(err as Error).message}`,
      );
      return this.redirectWithError(res, errorCode);
    }
  }

  private sanitizeRedirect(redirect?: string): string {
    if (!redirect || typeof redirect !== 'string') {
      return '/home';
    }
    const trimmed = redirect.trim();
    if (
      !trimmed.startsWith('/') ||
      trimmed.startsWith('//') ||
      trimmed.startsWith('/\\')
    ) {
      return '/home';
    }
    return trimmed;
  }

  private extractSafeErrorCode(err: unknown): string {
    if (err instanceof ForbiddenException || err instanceof BadRequestException) {
      const msg = (err as Error).message;
      if (KNOWN_LOGIN_ERROR_CODES.has(msg)) {
        return msg;
      }
    }
    return 'oidc_failed';
  }

  private redirectWithError(res: FastifyReply, errorCode: string) {
    const safeCode = KNOWN_LOGIN_ERROR_CODES.has(errorCode)
      ? errorCode
      : 'oidc_failed';
    return res
      .status(302)
      .redirect(`/login?error=${encodeURIComponent(safeCode)}`);
  }
}
