import { Module } from '@nestjs/common';
import { SsoController } from './sso.controller';
import { AuthentikRbacService } from './services/authentik-rbac.service';
import { OidcProviderService } from './services/oidc-provider.service';
import { SsoProvisioningService } from './services/sso-provisioning.service';

@Module({
  controllers: [SsoController],
  providers: [
    AuthentikRbacService,
    OidcProviderService,
    SsoProvisioningService,
  ],
  exports: [
    AuthentikRbacService,
    OidcProviderService,
    SsoProvisioningService,
  ],
})
export class SsoModule {}
