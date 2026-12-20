import type { Role } from './types.js';

export type PermissionAction =
  | 'fleet:read'
  | 'alerts:ack'
  | 'audit:read'
  | 'oci:account_write'
  | 'instance:power'
  | 'instance:snapshot'
  | 'instance:ssh'
  | 'instance:rdp'
  | 'safety_lock:manage'
  | 'hnmo:control_safe'
  | 'hnmo:control_destructive'
  | 'users:manage'
  | 'devices:manage';

const ROLE_ORDER: Record<Role, number> = {
  Viewer: 1,
  Operator: 2,
  Administrator: 3,
};

const ACTION_MIN_ROLE: Record<PermissionAction, Role> = {
  'fleet:read': 'Viewer',
  'alerts:ack': 'Operator',
  'audit:read': 'Administrator',
  'oci:account_write': 'Administrator',
  'instance:power': 'Operator',
  'instance:snapshot': 'Operator',
  'instance:ssh': 'Operator',
  'instance:rdp': 'Operator',
  'safety_lock:manage': 'Administrator',
  'hnmo:control_safe': 'Operator',
  'hnmo:control_destructive': 'Administrator',
  'users:manage': 'Administrator',
  'devices:manage': 'Administrator',
};

const STEP_UP_REQUIRED_ACTIONS = new Set<PermissionAction>([
  'oci:account_write',
  'instance:power',
  'instance:snapshot',
  'instance:ssh',
  'instance:rdp',
  'safety_lock:manage',
  'hnmo:control_destructive',
  'users:manage',
  'devices:manage',
]);

const TYPED_TARGET_REQUIRED_ACTIONS = new Set<PermissionAction>([
  'instance:power',
  'instance:snapshot',
  'safety_lock:manage',
  'hnmo:control_destructive',
  'oci:account_write',
]);

export function hasRole(userRole: Role, requiredRole: Role): boolean {
  return ROLE_ORDER[userRole] >= ROLE_ORDER[requiredRole];
}

export function canPerform(userRole: Role, action: PermissionAction): boolean {
  return hasRole(userRole, ACTION_MIN_ROLE[action]);
}

export function requiresStepUp2FA(action: PermissionAction): boolean {
  return STEP_UP_REQUIRED_ACTIONS.has(action);
}

export function requiresTypedConfirmation(action: PermissionAction): boolean {
  return TYPED_TARGET_REQUIRED_ACTIONS.has(action);
}

export function normalizeTargetMatch(given: string | undefined, expected: string): boolean {
  if (!given || !expected) return false;
  return given.trim() === expected.trim();
}
