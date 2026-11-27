import { ForbiddenException } from '@nestjs/common';
import { UserRole } from '../../../common/helpers/types/permission';
import { AuditEvent } from '../../../common/events/audit-events';
import { CacheKey } from '../../../common/helpers/cache-keys';
import { SsoProvisioningService } from './sso-provisioning.service';

jest.mock('@docmost/db/utils', () => ({
  executeTx: jest.fn((db, fn) => fn(db)),
}));

function createMockDb(config: {
  existingAccount?: { id: string; userId: string } | null;
  workspaceGroups?: Array<{
    id: string;
    name: string;
    isDefault: boolean;
    isExternal: boolean;
  }>;
  userGroupIds?: string[];
}) {
  const insertedAuthAccounts: any[] = [];
  const insertedGroupUsers: any[] = [];
  const deletedGroupIds: string[] = [];

  const makeSelectChain = (table: string) => {
    const chain: any = {
      select: jest.fn(() => chain),
      where: jest.fn((col: string, op: string, val: any) => {
        if (table === 'groupUsers' && col === 'groupId' && op === 'in') {
          chain._deletedFilter = val;
        }
        return chain;
      }),
      executeTakeFirst: jest.fn(async () => {
        if (table === 'authAccounts') {
          return config.existingAccount ?? undefined;
        }
        return undefined;
      }),
      execute: jest.fn(async () => {
        if (table === 'groups') {
          return config.workspaceGroups ?? [];
        }
        if (table === 'groupUsers') {
          return (config.userGroupIds ?? []).map((groupId) => ({ groupId }));
        }
        return [];
      }),
    };
    return chain;
  };

  const makeInsertChain = (table: string) => {
    let payload: any;
    const chain: any = {
      values: jest.fn((v: any) => {
        payload = v;
        return chain;
      }),
      onConflict: jest.fn(() => chain),
      execute: jest.fn(async () => {
        if (table === 'authAccounts') {
          insertedAuthAccounts.push(payload);
        } else if (table === 'groupUsers') {
          insertedGroupUsers.push(
            ...(Array.isArray(payload) ? payload : [payload]),
          );
        }
      }),
    };
    return chain;
  };

  const makeDeleteChain = () => {
    const chain: any = {
      where: jest.fn((col: string, op: string, val: any) => {
        if (col === 'groupId' && op === 'in') {
          deletedGroupIds.push(...val);
        }
        return chain;
      }),
      execute: jest.fn(async () => undefined),
    };
    return chain;
  };

  const db: any = {
    selectFrom: jest.fn((table: string) => makeSelectChain(table)),
    insertInto: jest.fn((table: string) => makeInsertChain(table)),
    deleteFrom: jest.fn(() => makeDeleteChain()),
  };

  return {
    db,
    insertedAuthAccounts,
    insertedGroupUsers,
    deletedGroupIds,
  };
}

describe('SsoProvisioningService', () => {
  const workspace: any = {
    id: 'ws-1',
    name: 'Docs',
    emailDomains: [],
    settings: {},
  };

  let userRepo: any;
  let groupRepo: any;
  let groupUserRepo: any;
  let spaceMemberRepo: any;
  let cacheManager: any;
  let auditService: any;

  beforeEach(() => {
    userRepo = {
      findById: jest.fn(),
      findByEmail: jest.fn(),
      insertUser: jest.fn(),
      updateUser: jest.fn(),
      roleCountByWorkspaceId: jest.fn(),
    };
    groupRepo = {
      insertGroup: jest.fn(),
    };
    groupUserRepo = {
      addUserToDefaultGroup: jest.fn(),
    };
    spaceMemberRepo = {
      getSpaceIdsByGroupId: jest.fn().mockResolvedValue([]),
    };
    cacheManager = {
      del: jest.fn().mockResolvedValue(undefined),
    };
    auditService = {
      setActorId: jest.fn(),
      log: jest.fn(),
    };
  });

  it('JIT-provisions a new passwordless user, adds to default group, and creates external groups', async () => {
    const { db, insertedAuthAccounts, insertedGroupUsers } = createMockDb({
      existingAccount: null,
      workspaceGroups: [
        { id: 'grp-everyone', name: 'Everyone', isDefault: true, isExternal: false },
      ],
      userGroupIds: ['grp-everyone'],
    });

    userRepo.findByEmail.mockResolvedValue(undefined);
    userRepo.insertUser.mockResolvedValue({
      id: 'user-1',
      email: 'alice@company.com',
      name: 'Alice',
      role: UserRole.MEMBER,
      workspaceId: 'ws-1',
    });
    groupRepo.insertGroup.mockResolvedValue({
      id: 'grp-staff',
      name: 'staff',
      isDefault: false,
      isExternal: true,
    });

    const service = new SsoProvisioningService(
      db,
      userRepo,
      groupRepo,
      groupUserRepo,
      spaceMemberRepo,
      cacheManager,
      auditService,
    );

    const user = await service.provisionAndSyncUser({
      workspace,
      providerId: 'prov-1',
      allowSignup: true,
      groupSync: true,
      claims: {
        sub: 'oidc-sub-1',
        email: 'Alice@Company.com',
        email_verified: true,
        name: 'Alice',
        role: 'user',
        groups: ['staff'],
      },
      evaluated: {
        allowed: true,
        workspaceRole: UserRole.MEMBER,
        assignedRole: 'SYSTEM_STAFF',
        externalGroupNames: ['staff'],
        normalizedGroupNames: ['staff'],
      },
    });

    expect(user.id).toBe('user-1');
    expect(userRepo.insertUser).toHaveBeenCalledWith(
      expect.objectContaining({
        email: 'alice@company.com',
        password: null,
        role: UserRole.MEMBER,
        hasGeneratedPassword: true,
      }),
      db,
      expect.any(Object),
    );
    expect(groupUserRepo.addUserToDefaultGroup).toHaveBeenCalledWith(
      'user-1',
      'ws-1',
      db,
    );
    expect(insertedAuthAccounts).toHaveLength(1);
    expect(groupRepo.insertGroup).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'staff',
        isExternal: true,
        isDefault: false,
      }),
      db,
    );
    expect(insertedGroupUsers).toEqual([{ userId: 'user-1', groupId: 'grp-staff' }]);
    expect(auditService.log).toHaveBeenCalledWith(
      expect.objectContaining({ event: AuditEvent.USER_CREATED }),
    );
    expect(auditService.log).toHaveBeenCalledWith(
      expect.objectContaining({ event: AuditEvent.USER_LOGIN }),
    );
  });

  it('refuses email linking when email_verified is not true', async () => {
    const { db } = createMockDb({ existingAccount: null });
    userRepo.findByEmail.mockResolvedValue({
      id: 'user-existing',
      email: 'alice@company.com',
      role: UserRole.MEMBER,
      deletedAt: null,
      deactivatedAt: null,
    });

    const service = new SsoProvisioningService(
      db,
      userRepo,
      groupRepo,
      groupUserRepo,
      spaceMemberRepo,
      cacheManager,
      auditService,
    );

    await expect(
      service.provisionAndSyncUser({
        workspace,
        providerId: 'prov-1',
        allowSignup: true,
        groupSync: true,
        claims: {
          sub: 'oidc-sub-2',
          email: 'alice@company.com',
          email_verified: false,
          role: 'user',
          groups: ['user'],
        },
        evaluated: {
          allowed: true,
          workspaceRole: UserRole.MEMBER,
          assignedRole: 'MERCHANT_USER',
          externalGroupNames: ['user'],
          normalizedGroupNames: ['user'],
        },
      }),
    ).rejects.toThrow(new ForbiddenException('email_not_verified'));
  });

  it('re-syncs role, protects last OWNER, removes stale external groups only, and clears space cache', async () => {
    const { db, deletedGroupIds, insertedGroupUsers } = createMockDb({
      existingAccount: { id: 'acc-1', userId: 'user-owner' },
      workspaceGroups: [
        { id: 'grp-everyone', name: 'Everyone', isDefault: true, isExternal: false },
        { id: 'grp-manual', name: 'Manual Team', isDefault: false, isExternal: false },
        { id: 'grp-old-ext', name: 'old-ext', isDefault: false, isExternal: true },
        { id: 'grp-user', name: 'user', isDefault: false, isExternal: true },
      ],
      userGroupIds: ['grp-everyone', 'grp-manual', 'grp-old-ext'],
    });

    userRepo.findById.mockResolvedValue({
      id: 'user-owner',
      email: 'owner@company.com',
      name: 'Owner',
      role: UserRole.OWNER,
      workspaceId: 'ws-1',
      deletedAt: null,
      deactivatedAt: null,
    });
    // Only 1 active owner -> must NOT downgrade
    userRepo.roleCountByWorkspaceId.mockResolvedValue(1);
    spaceMemberRepo.getSpaceIdsByGroupId.mockImplementation(async (gid: string) =>
      gid === 'grp-old-ext' ? ['space-1'] : [],
    );

    const service = new SsoProvisioningService(
      db,
      userRepo,
      groupRepo,
      groupUserRepo,
      spaceMemberRepo,
      cacheManager,
      auditService,
    );

    const user = await service.provisionAndSyncUser({
      workspace,
      providerId: 'prov-1',
      allowSignup: true,
      groupSync: true,
      claims: {
        sub: 'oidc-owner',
        email: 'owner@company.com',
        email_verified: true,
        role: 'user',
        groups: ['user'],
      },
      evaluated: {
        allowed: true,
        workspaceRole: UserRole.MEMBER,
        assignedRole: 'MERCHANT_USER',
        externalGroupNames: ['user'],
        normalizedGroupNames: ['user'],
      },
    });

    expect(user.role).toBe(UserRole.OWNER);
    expect(deletedGroupIds).toEqual(['grp-old-ext']);
    expect(insertedGroupUsers).toEqual([{ userId: 'user-owner', groupId: 'grp-user' }]);
    expect(cacheManager.del).toHaveBeenCalledWith(
      CacheKey.SPACE_ROLES('user-owner', 'space-1'),
    );
  });

  it('downgrades OWNER when another active OWNER exists', async () => {
    const { db } = createMockDb({
      existingAccount: { id: 'acc-2', userId: 'user-2' },
      workspaceGroups: [],
      userGroupIds: [],
    });

    userRepo.findById.mockResolvedValue({
      id: 'user-2',
      email: 'ex-admin@company.com',
      name: 'Ex Admin',
      role: UserRole.OWNER,
      workspaceId: 'ws-1',
      deletedAt: null,
      deactivatedAt: null,
    });
    userRepo.roleCountByWorkspaceId.mockResolvedValue(2);

    const service = new SsoProvisioningService(
      db,
      userRepo,
      groupRepo,
      groupUserRepo,
      spaceMemberRepo,
      cacheManager,
      auditService,
    );

    const user = await service.provisionAndSyncUser({
      workspace,
      providerId: 'prov-1',
      allowSignup: true,
      groupSync: false,
      claims: {
        sub: 'oidc-ex-admin',
        email: 'ex-admin@company.com',
        email_verified: true,
        role: 'user',
        groups: ['user'],
      },
      evaluated: {
        allowed: true,
        workspaceRole: UserRole.MEMBER,
        assignedRole: 'MERCHANT_USER',
        externalGroupNames: ['user'],
        normalizedGroupNames: ['user'],
      },
    });

    expect(user.role).toBe(UserRole.MEMBER);
    expect(userRepo.updateUser).toHaveBeenCalledWith(
      expect.objectContaining({ role: UserRole.MEMBER }),
      'user-2',
      'ws-1',
      db,
    );
    expect(auditService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        event: AuditEvent.USER_ROLE_CHANGED,
        changes: {
          before: { role: UserRole.OWNER },
          after: { role: UserRole.MEMBER },
        },
      }),
    );
  });
});
