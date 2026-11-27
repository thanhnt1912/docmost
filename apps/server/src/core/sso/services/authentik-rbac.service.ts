import { Injectable } from '@nestjs/common';
import { UserRole } from '../../../common/helpers/types/permission';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import {
  AuthentikAssignedRole,
  AuthentikUserClaim,
  EvaluatedAuthentikPermissions,
} from '../sso.types';

@Injectable()
export class AuthentikRbacService {
  constructor(private readonly environmentService: EnvironmentService) {}

  /**
   * Evaluates Authentik OIDC claims into Docmost's built-in UserRole and external groups.
   *
   * Mapping rules:
   * - role = "admin" -> UserRole.OWNER (system-wide admin)
   * - role = "user" + super admin group / isSuperuser -> UserRole.ADMIN (workspace admin)
   * - role = "user" + valid groups -> UserRole.MEMBER + synced external groups (delegates to Space/Page RBAC)
   * - role = "user" + no valid groups -> NO_ACCESS (denied)
   */
  evaluate(claims: AuthentikUserClaim): EvaluatedAuthentikPermissions {
    const role = (claims.role || '').toLowerCase().trim();
    const superAdminSet = new Set(
      this.environmentService.getOidcSuperAdminGroups(),
    );
    const allowedGroups = this.environmentService.getOidcAllowedGroups();
    const allowAnyNonEmptyGroup = allowedGroups.includes('*');
    const allowedGroupsSet = new Set(allowedGroups);

    const groupMap = new Map<string, string>();
    let hasSuperuserGroup = false;

    if (Array.isArray(claims.groups)) {
      for (const entry of claims.groups) {
        if (typeof entry === 'string') {
          const trimmed = entry.trim();
          const lower = trimmed.toLowerCase();
          if (!lower) continue;
          if (!groupMap.has(lower)) {
            groupMap.set(lower, trimmed);
          }
          if (superAdminSet.has(lower)) {
            hasSuperuserGroup = true;
          }
        } else if (entry && typeof entry === 'object') {
          const trimmed = (entry.name || '').trim();
          const lower = trimmed.toLowerCase();
          if (lower && !groupMap.has(lower)) {
            groupMap.set(lower, trimmed);
          }
          if (entry.isSuperuser === true || (lower && superAdminSet.has(lower))) {
            hasSuperuserGroup = true;
          }
        }
      }
    }

    const normalizedGroupNames = Array.from(groupMap.keys());
    // Exclude super-admin marker groups from Docmost team groups so they don't clutter Space/Group lists.
    const externalGroupNames = Array.from(groupMap.entries())
      .filter(([lower]) => !superAdminSet.has(lower))
      .map(([, original]) => original);

    if (role === 'admin') {
      return {
        allowed: true,
        workspaceRole: UserRole.OWNER,
        assignedRole: 'SYSTEM_SUPER_ADMIN',
        externalGroupNames,
        normalizedGroupNames,
      };
    }

    if (hasSuperuserGroup) {
      return {
        allowed: true,
        workspaceRole: UserRole.ADMIN,
        assignedRole: 'SERVICE_SUPER_ADMIN',
        externalGroupNames,
        normalizedGroupNames,
      };
    }

    const hasValidGroup = allowAnyNonEmptyGroup
      ? normalizedGroupNames.length > 0
      : normalizedGroupNames.some((g) => allowedGroupsSet.has(g));

    if (!hasValidGroup) {
      return {
        allowed: false,
        workspaceRole: null,
        assignedRole: 'NO_ACCESS',
        externalGroupNames: [],
        normalizedGroupNames,
        reason: 'no_access',
      };
    }

    const hasStaffGroup = groupMap.has('staff');
    const hasUserGroup = groupMap.has('user');
    let assignedRole: AuthentikAssignedRole = 'GROUP_MEMBER';
    if (hasStaffGroup && hasUserGroup) {
      assignedRole = 'HYBRID_STAFF_USER';
    } else if (hasStaffGroup) {
      assignedRole = 'SYSTEM_STAFF';
    } else if (hasUserGroup) {
      assignedRole = 'MERCHANT_USER';
    }

    return {
      allowed: true,
      workspaceRole: UserRole.MEMBER,
      assignedRole,
      externalGroupNames,
      normalizedGroupNames,
    };
  }
}
