import { UserRole } from '../../common/helpers/types/permission';

export interface AuthentikGroupClaim {
  pk?: string;
  name?: string;
  isSuperuser?: boolean;
  memberCount?: number;
}

export interface AuthentikUserClaim {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  role?: string;
  groups?: Array<string | AuthentikGroupClaim>;
}

export type AuthentikAssignedRole =
  | 'SYSTEM_SUPER_ADMIN'
  | 'SERVICE_SUPER_ADMIN'
  | 'HYBRID_STAFF_USER'
  | 'SYSTEM_STAFF'
  | 'MERCHANT_USER'
  | 'GROUP_MEMBER'
  | 'NO_ACCESS';

export interface EvaluatedAuthentikPermissions {
  allowed: boolean;
  workspaceRole: UserRole | null;
  assignedRole: AuthentikAssignedRole;
  externalGroupNames: string[];
  normalizedGroupNames: string[];
  reason?: string;
}

export interface OidcLoginState {
  providerId: string;
  workspaceId: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  redirect: string;
}
