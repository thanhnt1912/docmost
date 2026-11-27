import { UserRole } from '../../../common/helpers/types/permission';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { AuthentikRbacService } from './authentik-rbac.service';

describe('AuthentikRbacService', () => {
  let service: AuthentikRbacService;
  let mockEnv: jest.Mocked<
    Pick<
      EnvironmentService,
      'getOidcSuperAdminGroups' | 'getOidcAllowedGroups'
    >
  >;

  beforeEach(() => {
    mockEnv = {
      getOidcSuperAdminGroups: jest
        .fn()
        .mockReturnValue(['super admin group', 'superadmin', 'super-admin']),
      getOidcAllowedGroups: jest.fn().mockReturnValue(['user', 'staff']),
    };
    service = new AuthentikRbacService(mockEnv as unknown as EnvironmentService);
  });

  it('grants OWNER (SYSTEM_SUPER_ADMIN) when role is admin regardless of groups', () => {
    const res = service.evaluate({
      sub: 'sub-1',
      role: 'admin',
      groups: [],
    });

    expect(res).toEqual({
      allowed: true,
      workspaceRole: UserRole.OWNER,
      assignedRole: 'SYSTEM_SUPER_ADMIN',
      externalGroupNames: [],
      normalizedGroupNames: [],
    });
  });

  it('normalizes role case and preserves non-superadmin groups for admin role', () => {
    const res = service.evaluate({
      sub: 'sub-1',
      role: '  ADMIN ',
      groups: [{ name: 'Engineering', isSuperuser: false }],
    });

    expect(res.allowed).toBe(true);
    expect(res.workspaceRole).toBe(UserRole.OWNER);
    expect(res.assignedRole).toBe('SYSTEM_SUPER_ADMIN');
    expect(res.externalGroupNames).toEqual(['Engineering']);
  });

  it('grants ADMIN (SERVICE_SUPER_ADMIN) for role=user with super admin group name (string or object)', () => {
    const resString = service.evaluate({
      sub: 'sub-2',
      role: 'user',
      groups: ['super-admin', 'staff'],
    });
    expect(resString.allowed).toBe(true);
    expect(resString.workspaceRole).toBe(UserRole.ADMIN);
    expect(resString.assignedRole).toBe('SERVICE_SUPER_ADMIN');
    expect(resString.externalGroupNames).toEqual(['staff']);

    const resObject = service.evaluate({
      sub: 'sub-3',
      role: 'user',
      groups: [{ name: 'Super Admin Group', isSuperuser: false }],
    });
    expect(resObject.allowed).toBe(true);
    expect(resObject.workspaceRole).toBe(UserRole.ADMIN);
    expect(resObject.externalGroupNames).toEqual([]);
  });

  it('grants ADMIN when any object group has isSuperuser=true', () => {
    const res = service.evaluate({
      sub: 'sub-4',
      role: 'user',
      groups: [{ name: 'platform-ops', isSuperuser: true }],
    });

    expect(res.allowed).toBe(true);
    expect(res.workspaceRole).toBe(UserRole.ADMIN);
    expect(res.assignedRole).toBe('SERVICE_SUPER_ADMIN');
    expect(res.externalGroupNames).toEqual(['platform-ops']);
  });

  it('grants MEMBER and syncs staff/user groups for non-admin users', () => {
    const staffOnly = service.evaluate({
      sub: 'sub-5',
      role: 'user',
      groups: [{ name: 'staff', isSuperuser: false }],
    });
    expect(staffOnly.allowed).toBe(true);
    expect(staffOnly.workspaceRole).toBe(UserRole.MEMBER);
    expect(staffOnly.assignedRole).toBe('SYSTEM_STAFF');
    expect(staffOnly.externalGroupNames).toEqual(['staff']);

    const hybrid = service.evaluate({
      sub: 'sub-6',
      role: 'user',
      groups: ['staff', 'user', 'Product'],
    });
    expect(hybrid.allowed).toBe(true);
    expect(hybrid.workspaceRole).toBe(UserRole.MEMBER);
    expect(hybrid.assignedRole).toBe('HYBRID_STAFF_USER');
    expect(hybrid.externalGroupNames).toEqual(['staff', 'user', 'Product']);

    const userOnly = service.evaluate({
      sub: 'sub-7',
      role: 'user',
      groups: ['user'],
    });
    expect(userOnly.allowed).toBe(true);
    expect(userOnly.workspaceRole).toBe(UserRole.MEMBER);
    expect(userOnly.assignedRole).toBe('MERCHANT_USER');
  });

  it('denies access (NO_ACCESS) when role=user has no valid group', () => {
    const empty = service.evaluate({
      sub: 'sub-8',
      role: 'user',
      groups: [],
    });
    expect(empty.allowed).toBe(false);
    expect(empty.workspaceRole).toBeNull();
    expect(empty.assignedRole).toBe('NO_ACCESS');

    const unapproved = service.evaluate({
      sub: 'sub-9',
      role: 'user',
      groups: ['contractors'],
    });
    expect(unapproved.allowed).toBe(false);
    expect(unapproved.assignedRole).toBe('NO_ACCESS');
  });

  it('allows any non-empty group when OIDC_ALLOWED_GROUPS contains wildcard *', () => {
    mockEnv.getOidcAllowedGroups.mockReturnValue(['*']);

    const res = service.evaluate({
      sub: 'sub-10',
      role: 'user',
      groups: ['Engineering'],
    });
    expect(res.allowed).toBe(true);
    expect(res.workspaceRole).toBe(UserRole.MEMBER);
    expect(res.assignedRole).toBe('GROUP_MEMBER');
    expect(res.externalGroupNames).toEqual(['Engineering']);

    const emptyRes = service.evaluate({
      sub: 'sub-11',
      role: 'user',
      groups: [],
    });
    expect(emptyRes.allowed).toBe(false);
    expect(emptyRes.assignedRole).toBe('NO_ACCESS');
  });
});
