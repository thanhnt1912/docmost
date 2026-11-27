import {
  BadRequestException,
  ForbiddenException,
  Inject,
  Injectable,
  Logger,
} from '@nestjs/common';
import { CACHE_MANAGER } from '@nestjs/cache-manager';
import { Cache } from 'cache-manager';
import { InjectKysely } from 'nestjs-kysely';
import { KyselyDB, KyselyTransaction } from '@docmost/db/types/kysely.types';
import { executeTx } from '@docmost/db/utils';
import { User, Workspace } from '@docmost/db/types/entity.types';
import { UserRepo } from '@docmost/db/repos/user/user.repo';
import { GroupRepo } from '@docmost/db/repos/group/group.repo';
import { GroupUserRepo } from '@docmost/db/repos/group/group-user.repo';
import { SpaceMemberRepo } from '@docmost/db/repos/space/space-member.repo';
import { UserRole } from '../../../common/helpers/types/permission';
import { isUserDisabled } from '../../../common/helpers';
import { CacheKey } from '../../../common/helpers/cache-keys';
import { AuditEvent, AuditResource } from '../../../common/events/audit-events';
import {
  AUDIT_SERVICE,
  IAuditService,
} from '../../../integrations/audit/audit.service';
import { validateAllowedEmail } from '../../auth/auth.util';
import { getWorkspaceDefaultPageEditMode } from '../../workspace/workspace.util';
import {
  AuthentikUserClaim,
  EvaluatedAuthentikPermissions,
} from '../sso.types';

export interface ProvisionSsoUserParams {
  workspace: Workspace;
  providerId: string;
  allowSignup: boolean;
  groupSync: boolean;
  claims: AuthentikUserClaim;
  evaluated: EvaluatedAuthentikPermissions;
}

@Injectable()
export class SsoProvisioningService {
  private readonly logger = new Logger(SsoProvisioningService.name);

  constructor(
    @InjectKysely() private readonly db: KyselyDB,
    private readonly userRepo: UserRepo,
    private readonly groupRepo: GroupRepo,
    private readonly groupUserRepo: GroupUserRepo,
    private readonly spaceMemberRepo: SpaceMemberRepo,
    @Inject(CACHE_MANAGER) private readonly cacheManager: Cache,
    @Inject(AUDIT_SERVICE) private readonly auditService: IAuditService,
  ) {}

  async provisionAndSyncUser(params: ProvisionSsoUserParams): Promise<User> {
    const {
      workspace,
      providerId,
      allowSignup,
      groupSync,
      claims,
      evaluated,
    } = params;

    if (!claims.sub || !claims.email) {
      throw new BadRequestException('oidc_missing_claims');
    }

    if (!evaluated.allowed || !evaluated.workspaceRole) {
      throw new ForbiddenException('no_access');
    }

    const email = claims.email.trim().toLowerCase();
    const displayName =
      (claims.name || claims.preferred_username || email.split('@')[0]).trim();

    const result = await executeTx(this.db, async (trx) => {
      let isNewUser = false;
      let roleChange: { before: string; after: string } | null = null;
      let user: User | undefined;

      const existingAccount = await trx
        .selectFrom('authAccounts')
        .select(['id', 'userId'])
        .where('authProviderId', '=', providerId)
        .where('providerUserId', '=', claims.sub)
        .where('workspaceId', '=', workspace.id)
        .where('deletedAt', 'is', null)
        .executeTakeFirst();

      if (existingAccount) {
        user = await this.userRepo.findById(
          existingAccount.userId,
          workspace.id,
          { trx },
        );
      }

      if (!user) {
        const userByEmail = await this.userRepo.findByEmail(
          email,
          workspace.id,
          { trx },
        );

        if (userByEmail) {
          if (isUserDisabled(userByEmail)) {
            throw new ForbiddenException('user_disabled');
          }
          // Require verified email before linking to an existing local account to prevent account takeover.
          if (claims.email_verified !== true) {
            throw new ForbiddenException('email_not_verified');
          }

          await trx
            .insertInto('authAccounts')
            .values({
              userId: userByEmail.id,
              providerUserId: claims.sub,
              authProviderId: providerId,
              workspaceId: workspace.id,
            })
            .onConflict((oc) =>
              oc.columns(['userId', 'authProviderId']).doNothing(),
            )
            .execute();

          user = userByEmail;
        }
      }

      if (!user) {
        if (!allowSignup) {
          throw new ForbiddenException('signup_disabled');
        }

        validateAllowedEmail(email, workspace);

        user = await this.userRepo.insertUser(
          {
            name: displayName,
            email,
            password: null,
            role: evaluated.workspaceRole,
            workspaceId: workspace.id,
            emailVerifiedAt: new Date(),
            hasGeneratedPassword: true,
          },
          trx,
          { pageEditMode: getWorkspaceDefaultPageEditMode(workspace) },
        );

        await this.groupUserRepo.addUserToDefaultGroup(
          user.id,
          workspace.id,
          trx,
        );

        await trx
          .insertInto('authAccounts')
          .values({
            userId: user.id,
            providerUserId: claims.sub,
            authProviderId: providerId,
            workspaceId: workspace.id,
          })
          .execute();

        isNewUser = true;
      } else {
        if (isUserDisabled(user)) {
          throw new ForbiddenException('user_disabled');
        }

        let targetRole = evaluated.workspaceRole;
        if (user.role !== targetRole) {
          if (
            user.role === UserRole.OWNER &&
            targetRole !== UserRole.OWNER
          ) {
            const ownerCount = await this.userRepo.roleCountByWorkspaceId(
              UserRole.OWNER,
              workspace.id,
              trx,
            );
            if (Number(ownerCount) <= 1) {
              this.logger.warn(
                `Skipped role downgrade for last workspace owner ${user.id}`,
              );
              targetRole = UserRole.OWNER;
            }
          }

          if (user.role !== targetRole) {
            roleChange = { before: user.role, after: targetRole };
          }
        }

        const updates: Record<string, unknown> = {
          lastLoginAt: new Date(),
        };
        if (roleChange) {
          updates.role = targetRole;
        }
        if (!user.name && displayName) {
          updates.name = displayName;
          user.name = displayName;
        }
        if (!user.emailVerifiedAt && claims.email_verified === true) {
          updates.emailVerifiedAt = new Date();
        }

        await this.userRepo.updateUser(updates, user.id, workspace.id, trx);
        user.role = targetRole;
      }

      const changedGroupIds = groupSync
        ? await this.syncExternalGroups(
            user.id,
            workspace.id,
            evaluated.externalGroupNames,
            trx,
          )
        : [];

      return { user, isNewUser, roleChange, changedGroupIds };
    });

    await this.invalidateSpaceRoleCaches(
      result.user.id,
      result.changedGroupIds,
    );

    this.auditService.setActorId(result.user.id);

    if (result.isNewUser) {
      this.auditService.log({
        event: AuditEvent.USER_CREATED,
        resourceType: AuditResource.USER,
        resourceId: result.user.id,
        changes: {
          after: {
            name: result.user.name,
            email: result.user.email,
            role: result.user.role,
          },
        },
        metadata: { source: 'oidc', providerId },
      });
    }

    if (result.roleChange) {
      this.auditService.log({
        event: AuditEvent.USER_ROLE_CHANGED,
        resourceType: AuditResource.USER,
        resourceId: result.user.id,
        changes: {
          before: { role: result.roleChange.before },
          after: { role: result.roleChange.after },
        },
        metadata: { source: 'oidc', providerId },
      });
    }

    this.auditService.log({
      event: AuditEvent.USER_LOGIN,
      resourceType: AuditResource.USER,
      resourceId: result.user.id,
      metadata: {
        source: 'oidc',
        providerId,
        assignedRole: evaluated.assignedRole,
      },
    });

    return result.user;
  }

  private async syncExternalGroups(
    userId: string,
    workspaceId: string,
    desiredGroupNames: string[],
    trx: KyselyTransaction,
  ): Promise<string[]> {
    const desiredMap = new Map<string, string>();
    for (const name of desiredGroupNames) {
      const trimmed = name.trim();
      const lower = trimmed.toLowerCase();
      if (lower && !desiredMap.has(lower)) {
        desiredMap.set(lower, trimmed);
      }
    }

    const workspaceGroups = await trx
      .selectFrom('groups')
      .select(['id', 'name', 'isDefault', 'isExternal'])
      .where('workspaceId', '=', workspaceId)
      .where('deletedAt', 'is', null)
      .execute();

    const groupsByLowerName = new Map(
      workspaceGroups.map((g) => [g.name.toLowerCase(), g]),
    );

    const existingMemberships = await trx
      .selectFrom('groupUsers')
      .select(['groupId'])
      .where('userId', '=', userId)
      .execute();
    const memberGroupIds = new Set(existingMemberships.map((m) => m.groupId));

    const changedGroupIds: string[] = [];
    const targetGroupIdsToEnsure = new Set<string>();

    for (const [lowerName, originalName] of desiredMap.entries()) {
      let group = groupsByLowerName.get(lowerName);
      if (!group) {
        const created = await this.groupRepo.insertGroup(
          {
            name: originalName,
            isDefault: false,
            isExternal: true,
            creatorId: null,
            workspaceId,
          },
          trx,
        );
        group = {
          id: created.id,
          name: created.name,
          isDefault: created.isDefault,
          isExternal: created.isExternal,
        };
        groupsByLowerName.set(lowerName, group);
      }

      if (!group.isDefault) {
        targetGroupIdsToEnsure.add(group.id);
      }
    }

    const toInsert = Array.from(targetGroupIdsToEnsure).filter(
      (gid) => !memberGroupIds.has(gid),
    );
    if (toInsert.length > 0) {
      await trx
        .insertInto('groupUsers')
        .values(toInsert.map((groupId) => ({ userId, groupId })))
        .onConflict((oc) => oc.columns(['userId', 'groupId']).doNothing())
        .execute();
      changedGroupIds.push(...toInsert);
    }

    // Only remove memberships from external groups not present in current claims;
    // never touch the default "Everyone" group or manually managed internal groups.
    const externalGroupIdsToRemove = workspaceGroups
      .filter(
        (g) =>
          g.isExternal &&
          !g.isDefault &&
          memberGroupIds.has(g.id) &&
          !desiredMap.has(g.name.toLowerCase()),
      )
      .map((g) => g.id);

    if (externalGroupIdsToRemove.length > 0) {
      await trx
        .deleteFrom('groupUsers')
        .where('userId', '=', userId)
        .where('groupId', 'in', externalGroupIdsToRemove)
        .execute();
      changedGroupIds.push(...externalGroupIdsToRemove);
    }

    return changedGroupIds;
  }

  private async invalidateSpaceRoleCaches(
    userId: string,
    changedGroupIds: string[],
  ): Promise<void> {
    if (changedGroupIds.length === 0) return;

    const spaceIds = new Set<string>();
    for (const groupId of changedGroupIds) {
      const ids = await this.spaceMemberRepo.getSpaceIdsByGroupId(groupId);
      for (const id of ids) {
        spaceIds.add(id);
      }
    }

    await Promise.all(
      Array.from(spaceIds).map((spaceId) =>
        this.cacheManager.del(CacheKey.SPACE_ROLES(userId, spaceId)),
      ),
    );
  }
}
