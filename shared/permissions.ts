import type { Role } from './types';

export const PERMISSIONS = [
  'containers.managed.operate',
  'containers.unmanaged.read',
  'containers.unmanaged.logs',
  'containers.unmanaged.operate',
  'containers.unmanaged.admin',
  'compose.yaml.read',
  'compose.deploy',
  'changes.apply',
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export interface PermissionMeta {
  id: Permission;
  label: string;
  description: string;
  /** Roles that the administrator may grant this permission to. */
  grantableTo: readonly Role[];
}

export const PERMISSION_META: Record<Permission, PermissionMeta> = {
  'containers.managed.operate': {
    id: 'containers.managed.operate',
    label: '管理托管容器',
    description: '启停、重启 Vantage 托管容器并查看其日志。',
    grantableTo: ['operator', 'viewer'],
  },
  'containers.unmanaged.read': {
    id: 'containers.unmanaged.read',
    label: '查看宿主机非托管容器',
    description: '查看宿主机上非托管容器的运行状态（命令行与宿主路径仍会脱敏）。',
    grantableTo: ['operator', 'viewer'],
  },
  'containers.unmanaged.logs': {
    id: 'containers.unmanaged.logs',
    label: '查看非托管容器日志',
    description: '读取宿主机非托管容器的实时日志。',
    grantableTo: ['operator'],
  },
  'containers.unmanaged.operate': {
    id: 'containers.unmanaged.operate',
    label: '操作非托管容器',
    description: '启停、重启宿主机上的非托管容器。',
    grantableTo: ['operator'],
  },
  'containers.unmanaged.admin': {
    id: 'containers.unmanaged.admin',
    label: '管理非托管容器资源',
    description: '删除非托管容器，并管理宿主机镜像、网络与存储卷。',
    grantableTo: ['operator'],
  },
  'compose.yaml.read': {
    id: 'compose.yaml.read',
    label: '读取 Compose YAML',
    description: '查看 Compose 栈的原始 YAML 定义（可能包含环境变量密钥）。',
    grantableTo: ['operator'],
  },
  'compose.deploy': {
    id: 'compose.deploy',
    label: '部署 Compose 栈',
    description: '部署、重部署与下线 Compose 栈。',
    grantableTo: ['operator'],
  },
  'changes.apply': {
    id: 'changes.apply',
    label: '应用路由器变更',
    description: '应用与确认 VyOS 路由器配置变更（高危）。',
    grantableTo: ['operator'],
  },
};

export function isPermission(value: unknown): value is Permission {
  return typeof value === 'string' && (PERMISSIONS as readonly string[]).includes(value);
}

export function defaultPermissionsForRole(role: Role): Permission[] {
  if (role === 'admin') return [...PERMISSIONS];
  if (role === 'operator') return ['containers.managed.operate'];
  return [];
}

/** Permissions an administrator may explicitly assign to a user of the given role. */
export function grantablePermissionsForRole(role: Role): Permission[] {
  if (role === 'admin') return [...PERMISSIONS];
  return PERMISSIONS.filter((permission) => PERMISSION_META[permission].grantableTo.includes(role));
}

export function sortPermissions(permissions: readonly Permission[]): Permission[] {
  return [...new Set(permissions)].sort();
}

export interface PermissionSubject {
  role: Role;
  permissions?: readonly Permission[] | null;
}

/** Admins implicitly hold every permission; other roles rely on their stored grants. */
export function hasPermission(user: PermissionSubject | null | undefined, permission: Permission): boolean {
  if (!user) return false;
  if (user.role === 'admin') return true;
  return Array.isArray(user.permissions) && user.permissions.includes(permission);
}
