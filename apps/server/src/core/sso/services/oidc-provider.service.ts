import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { InjectKysely } from 'nestjs-kysely';
import { sql } from 'kysely';
import { KyselyDB } from '@docmost/db/types/kysely.types';
import { AuthProvider } from '@docmost/db/types/entity.types';
import { WorkspaceRepo } from '@docmost/db/repos/workspace/workspace.repo';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { EncryptionService } from '../../../integrations/encryption/encryption.service';
import { AuthentikUserClaim, OidcLoginState } from '../sso.types';

@Injectable()
export class OidcProviderService implements OnApplicationBootstrap {
  private readonly logger = new Logger(OidcProviderService.name);

  constructor(
    @InjectKysely() private readonly db: KyselyDB,
    private readonly workspaceRepo: WorkspaceRepo,
    private readonly environmentService: EnvironmentService,
    private readonly encryptionService: EncryptionService,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    try {
      if (this.environmentService.isSelfHosted()) {
        const workspace = await this.workspaceRepo.findFirst();
        if (workspace) {
          await this.syncEnvProviderForWorkspace(workspace.id);
        }
      }
    } catch (err) {
      this.logger.warn(
        `Failed to sync env OIDC provider on startup: ${(err as Error).message}`,
      );
    }
  }

  /**
   * Synchronizes the environment-configured OIDC provider into `auth_providers`
   * so the workspace login page renders the SSO button via `/api/workspace/public`.
   */
  async syncEnvProviderForWorkspace(workspaceId: string): Promise<void> {
    const existing = await this.db
      .selectFrom('authProviders')
      .selectAll()
      .where('workspaceId', '=', workspaceId)
      .where('type', '=', 'oidc')
      .where('deletedAt', 'is', null)
      .where(sql`coalesce((settings->>'managedByEnv')::boolean, false)`, '=', true)
      .executeTakeFirst();

    if (!this.environmentService.isOidcEnabled()) {
      if (existing && existing.isEnabled) {
        await this.db
          .updateTable('authProviders')
          .set({ isEnabled: false, updatedAt: new Date() })
          .where('id', '=', existing.id)
          .execute();
      }
      return;
    }

    const issuer = this.environmentService.getOidcIssuer();
    const clientId = this.environmentService.getOidcClientId();
    const clientSecret = this.environmentService.getOidcClientSecret();
    if (!issuer || !clientId || !clientSecret) {
      return;
    }

    const encryptedSecret = this.encryptionService.encrypt(clientSecret);
    const values = {
      name: this.environmentService.getOidcProviderName(),
      type: 'oidc',
      oidcIssuer: issuer,
      oidcClientId: clientId,
      oidcClientSecret: encryptedSecret,
      allowSignup: this.environmentService.isOidcAllowSignup(),
      groupSync: this.environmentService.isOidcGroupSync(),
      isEnabled: true,
      settings: { managedByEnv: true },
      updatedAt: new Date(),
    };

    if (existing) {
      await this.db
        .updateTable('authProviders')
        .set(values)
        .where('id', '=', existing.id)
        .execute();
    } else {
      await this.db
        .insertInto('authProviders')
        .values({
          ...values,
          workspaceId,
        })
        .execute();
    }
  }

  async getEnabledProvider(
    workspaceId: string,
    providerId?: string,
  ): Promise<AuthProvider | undefined> {
    if (this.environmentService.isOidcEnabled()) {
      await this.syncEnvProviderForWorkspace(workspaceId);
    }

    let query = this.db
      .selectFrom('authProviders')
      .selectAll()
      .where('workspaceId', '=', workspaceId)
      .where('type', '=', 'oidc')
      .where('isEnabled', '=', true)
      .where('deletedAt', 'is', null);

    if (providerId) {
      query = query.where('id', '=', providerId);
    } else {
      query = query.orderBy('createdAt', 'asc');
    }

    return query.executeTakeFirst();
  }

  resolveRedirectUri(provider: AuthProvider): string {
    const settings = (provider.settings ?? {}) as Record<string, unknown>;
    const envRedirectUri = this.environmentService.getOidcRedirectUri();
    if (settings.managedByEnv && envRedirectUri) {
      return envRedirectUri;
    }
    return `${this.environmentService.getAppUrl()}/api/sso/oidc/${provider.id}/callback`;
  }

  async createAuthorizationRequest(
    provider: AuthProvider,
    redirectUri: string,
  ): Promise<{
    authorizationUrl: string;
    state: string;
    nonce: string;
    codeVerifier: string;
  }> {
    const oc = this.getOpenIdClient();
    const config = await this.discover(oc, provider);

    const state = oc.randomState();
    const nonce = oc.randomNonce();
    const codeVerifier = oc.randomPKCECodeVerifier();
    const codeChallenge = await oc.calculatePKCECodeChallenge(codeVerifier);

    const authUrl = oc.buildAuthorizationUrl(config, {
      redirect_uri: redirectUri,
      scope: this.environmentService.getOidcScopes(),
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });

    return {
      authorizationUrl: authUrl.toString(),
      state,
      nonce,
      codeVerifier,
    };
  }

  async exchangeCodeAndFetchClaims(
    provider: AuthProvider,
    callbackUrl: URL,
    expectedState: string,
    loginState: OidcLoginState,
  ): Promise<AuthentikUserClaim> {
    const oc = this.getOpenIdClient();
    const config = await this.discover(oc, provider);

    const tokens = await oc.authorizationCodeGrant(config, callbackUrl, {
      expectedState,
      expectedNonce: loginState.nonce,
      pkceCodeVerifier: loginState.codeVerifier,
      idTokenExpected: true,
    });

    const idClaims = tokens.claims() as Record<string, any> | undefined;
    const expectedSub =
      typeof idClaims?.sub === 'string' && idClaims.sub
        ? idClaims.sub
        : oc.skipSubjectCheck;

    const userInfo = (await oc.fetchUserInfo(
      config,
      tokens.access_token,
      expectedSub,
    )) as Record<string, any>;

    const sub = (userInfo.sub ?? idClaims?.sub) as string;

    return {
      sub,
      email: (userInfo.email ?? idClaims?.email) as string | undefined,
      email_verified: (userInfo.email_verified ??
        idClaims?.email_verified) as boolean | undefined,
      name: (userInfo.name ?? idClaims?.name) as string | undefined,
      preferred_username: (userInfo.preferred_username ??
        idClaims?.preferred_username) as string | undefined,
      role: (userInfo.role ?? idClaims?.role) as string | undefined,
      groups: (userInfo.groups ?? idClaims?.groups) as
        | AuthentikUserClaim['groups']
        | undefined,
    };
  }

  private async discover(oc: typeof import('openid-client'), provider: AuthProvider) {
    if (!provider.oidcIssuer || !provider.oidcClientId) {
      throw new Error('OIDC provider configuration is incomplete');
    }

    const clientSecret = this.decryptClientSecret(provider.oidcClientSecret);
    const issuerUrl = new URL(provider.oidcIssuer);
    const options =
      issuerUrl.protocol === 'http:'
        ? { execute: [oc.allowInsecureRequests] }
        : undefined;

    return oc.discovery(
      issuerUrl,
      provider.oidcClientId,
      clientSecret,
      undefined,
      options,
    );
  }

  private decryptClientSecret(storedSecret: string | null): string | undefined {
    if (!storedSecret) return undefined;
    try {
      return this.encryptionService.decrypt(storedSecret);
    } catch {
      // Allow plaintext secret if provider row was seeded manually in DB
      return storedSecret;
    }
  }

  private getOpenIdClient(): typeof import('openid-client') {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require('openid-client');
  }
}
