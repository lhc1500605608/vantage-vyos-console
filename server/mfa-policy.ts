import type { Permission } from '../shared/permissions';
import type { MfaPolicy, Role } from '../shared/types';

export const MFA_POLICIES: readonly MfaPolicy[] = ['optional', 'admins', 'privileged', 'all'];

/** Effective permissions that put a non-admin account into the privileged MFA enforcement tier. */
export const MFA_PRIVILEGED_PERMISSIONS: ReadonlySet<Permission> = new Set<Permission>([
  'changes.apply',
  'compose.deploy',
  'compose.yaml.read',
  'containers.unmanaged.read',
  'containers.unmanaged.logs',
  'containers.unmanaged.operate',
  'containers.unmanaged.admin',
]);

export function isMfaPolicy(value: unknown): value is MfaPolicy {
  return typeof value === 'string' && (MFA_POLICIES as readonly string[]).includes(value);
}

export interface MfaPolicySubject {
  role: Role;
  permissions: readonly Permission[];
  enabled: boolean;
  mfaEnabled: boolean;
}

/**
 * Whether the configured policy requires this account to enroll a primary MFA factor.
 * Recovery codes do not satisfy enrollment; only TOTP or at least one passkey does.
 */
export function isMfaEnrollmentRequired(policy: MfaPolicy, subject: MfaPolicySubject): boolean {
  if (policy === 'optional' || subject.mfaEnabled) return false;
  if (policy === 'all') return subject.enabled;
  if (policy === 'admins') return subject.role === 'admin';
  if (subject.role === 'admin' || subject.role === 'operator') return true;
  return subject.permissions.some((permission) => MFA_PRIVILEGED_PERMISSIONS.has(permission));
}
