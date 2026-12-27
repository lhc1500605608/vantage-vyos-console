import { z } from 'zod';
import { hashPassword, loadUserMfaFacts, loadUserPermissions, revokeUserSessions } from './auth';
import { withTransaction, type Db } from './db';
import { AppError, errorMessage } from './errors';
import {
  PERMISSIONS,
  defaultPermissionsForRole,
  grantablePermissionsForRole,
  sortPermissions,
  type Permission,
} from '../shared/permissions';
import type { ManagedUser, Role, SessionUser } from '../shared/types';

const roleSchema = z.enum(['admin', 'operator', 'viewer']);
const permissionSchema = z.enum(PERMISSIONS);
const usernameSchema = z
  .string()
  .min(3, '用户名至少需要 3 个字符。')
  .max(32, '用户名不能超过 32 个字符。')
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$/, '用户名只能包含字母、数字或 _ . -，且必须以字母或数字开头。');
const displayNameSchema = z
  .string()
  .trim()
  .min(1, '显示名称不能为空。')
  .max(64, '显示名称不能超过 64 个字符。')
  .refine((value) => !/[\u0000-\u001f\u007f]/.test(value), '显示名称不能包含控制字符。');
const passwordSchema = z
  .string()
  .min(12, '密码至少需要 12 个字符。')
  .max(256, '密码不能超过 256 个字符。');

const createSchema = z
  .object({
    username: usernameSchema,
    displayName: displayNameSchema.optional(),
    password: passwordSchema,
    role: roleSchema,
    permissions: z.array(permissionSchema).max(PERMISSIONS.length).optional(),
  })
  .strict();

const updateSchema = z
  .object({
    role: roleSchema.optional(),
    permissions: z.array(permissionSchema).max(PERMISSIONS.length).optional(),
  })
  .strict()
  .refine((value) => value.role !== undefined || value.permissions !== undefined, {
    message: '至少需要提供 role 或 permissions。',
  });

const resetPasswordSchema = z.object({ password: passwordSchema }).strict();
const statusSchema = z.object({ enabled: z.boolean() }).strict();

interface UserRow {
  id: number;
  username: string;
  password_hash: string;
  display_name: string;
  role: Role;
  created_at: number;
  updated_at: number | null;
  enabled: number;
  totp_enabled: number;
}

function parseInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const parsed = schema.safeParse(input);
  if (!parsed.success) {
    throw new AppError(400, 'VALIDATION_ERROR', parsed.error.issues[0]?.message ?? '请求参数无效。');
  }
  return parsed.data;
}

function normalizeRequestedPermissions(role: Role, requested: readonly Permission[]): Permission[] {
  // A role's default bundle is always a valid explicit set for that role (for example an operator
  // submitting containers.managed.operate together with optional extra grants).
  const allowed = new Set<Permission>([...defaultPermissionsForRole(role), ...grantablePermissionsForRole(role)]);
  for (const permission of requested) {
    if (!allowed.has(permission)) {
      throw new AppError(400, 'VALIDATION_ERROR', `权限 ${permission} 不能授予给 ${role} 角色。`);
    }
  }
  return sortPermissions(requested);
}

/**
 * Multi-user administration backed by SQLite. Callers must already hold the admin role.
 * Passwords are hashed before persistence and are never returned or logged by this service.
 */
export class UserService {
  constructor(private readonly db: Db) {}

  private requireRow(id: number): UserRow {
    const row = this.db
      .prepare('SELECT id, username, password_hash, display_name, role, created_at, updated_at, enabled, totp_enabled FROM users WHERE id = ?')
      .get(id) as UserRow | undefined;
    if (!row) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
    return row;
  }

  private countEnabledAdmins(): number {
    const row = this.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND enabled = 1").get() as { n: number };
    return Number(row.n);
  }

  private sessionCount(userId: number, now: number): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND expires_at >= ?')
      .get(userId, now) as { n: number };
    return Number(row.n);
  }

  private writePermissions(userId: number, permissions: readonly Permission[], grantedBy: number | null, now: number): void {
    this.db.prepare('DELETE FROM user_permissions WHERE user_id = ?').run(userId);
    if (permissions.length === 0) return;
    const insert = this.db.prepare(
      'INSERT INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, ?, ?)',
    );
    for (const permission of sortPermissions(permissions)) insert.run(userId, permission, grantedBy, now);
  }

  private toManagedUser(row: UserRow, now: number): ManagedUser {
    const facts = loadUserMfaFacts(this.db, row.id, row.totp_enabled === 1);
    return {
      id: row.id,
      username: row.username,
      displayName: row.display_name,
      role: row.role,
      enabled: row.enabled === 1,
      permissions: loadUserPermissions(this.db, row.id, row.role),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      sessionCount: this.sessionCount(row.id, now),
      mfaEnabled: facts.mfaEnabled,
      totpEnabled: facts.totpEnabled,
      passkeyCount: facts.passkeyCount,
      recoveryCodesRemaining: facts.recoveryCodesRemaining,
    };
  }

  list(): ManagedUser[] {
    const now = Date.now();
    const rows = this.db
      .prepare('SELECT id, username, password_hash, display_name, role, created_at, updated_at, enabled, totp_enabled FROM users ORDER BY id')
      .all() as unknown as UserRow[];
    return rows.map((row) => this.toManagedUser(row, now));
  }

  get(id: number): ManagedUser {
    return this.toManagedUser(this.requireRow(id), Date.now());
  }

  create(input: unknown, actor: SessionUser): ManagedUser {
    const data = parseInput(createSchema, input);
    const role = data.role;
    const requested = data.permissions === undefined ? defaultPermissionsForRole(role) : data.permissions;
    const validated = normalizeRequestedPermissions(role, requested);
    // Admin permissions are implicit and never stored in user_permissions.
    const effective = role === 'admin' ? [] : validated;
    const now = Date.now();
    const passwordHash = hashPassword(data.password);
    let userId: number;
    try {
      userId = withTransaction(this.db, () => {
        const duplicate = this.db.prepare('SELECT id FROM users WHERE lower(username) = lower(?)').get(data.username);
        if (duplicate) throw new AppError(409, 'USERNAME_EXISTS', '用户名已存在（不区分大小写）。');
        const result = this.db
          .prepare(
            `INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled)
             VALUES(?, ?, ?, ?, ?, ?, 1)`,
          )
          .run(data.username, passwordHash, data.displayName ?? data.username, role, now, now);
        const id = Number(result.lastInsertRowid);
        this.writePermissions(id, effective, actor.id, now);
        return id;
      });
    } catch (error) {
      if (error instanceof AppError) throw error;
      if (/UNIQUE constraint failed: users\.username/i.test(errorMessage(error))) {
        throw new AppError(409, 'USERNAME_EXISTS', '用户名已存在（不区分大小写）。');
      }
      throw error;
    }
    return this.get(userId);
  }

  update(id: number, input: unknown, actor: SessionUser): ManagedUser {
    const data = parseInput(updateSchema, input);
    const now = Date.now();
    withTransaction(this.db, () => {
      const row = this.requireRow(id);
      const newRole = data.role ?? row.role;
      const roleChanged = newRole !== row.role;
      if (roleChanged && row.role === 'admin') {
        if (row.enabled === 1 && this.countEnabledAdmins() <= 1) {
          throw new AppError(409, 'LAST_ADMIN', '不能降级最后一个启用的管理员账号。');
        }
        if (id === actor.id) throw new AppError(409, 'CANNOT_DEMOTE_SELF', '不能降级当前登录的管理员账号。');
      }
      let stored: Permission[];
      if (newRole === 'admin') {
        if (data.permissions !== undefined) normalizeRequestedPermissions(newRole, data.permissions);
        stored = [];
      } else if (data.permissions !== undefined) {
        stored = normalizeRequestedPermissions(newRole, data.permissions);
      } else if (roleChanged) {
        stored = normalizeRequestedPermissions(newRole, defaultPermissionsForRole(newRole));
      } else {
        stored = loadUserPermissions(this.db, row.id, newRole);
      }
      this.db.prepare('UPDATE users SET role = ?, updated_at = ? WHERE id = ?').run(newRole, now, row.id);
      this.writePermissions(row.id, stored, actor.id, now);
      if (roleChanged) revokeUserSessions(this.db, row.id);
    });
    return this.get(id);
  }

  resetPassword(id: number, input: unknown): void {
    const data = parseInput(resetPasswordSchema, input);
    this.requireRow(id);
    const passwordHash = hashPassword(data.password);
    const now = Date.now();
    withTransaction(this.db, () => {
      const result = this.db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(passwordHash, now, id);
      if (Number(result.changes) === 0) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
      revokeUserSessions(this.db, id);
    });
  }

  setStatus(id: number, input: unknown, actor: SessionUser): ManagedUser {
    const data = parseInput(statusSchema, input);
    const now = Date.now();
    withTransaction(this.db, () => {
      const row = this.requireRow(id);
      if (!data.enabled) {
        if (row.enabled !== 1) return;
        if (row.role === 'admin' && this.countEnabledAdmins() <= 1) {
          throw new AppError(409, 'LAST_ADMIN', '不能停用最后一个启用的管理员账号。');
        }
        if (id === actor.id) throw new AppError(409, 'CANNOT_DISABLE_SELF', '不能停用当前登录的管理员账号。');
        this.db.prepare('UPDATE users SET enabled = 0, updated_at = ? WHERE id = ?').run(now, row.id);
        revokeUserSessions(this.db, row.id);
      } else if (row.enabled !== 1) {
        this.db.prepare('UPDATE users SET enabled = 1, updated_at = ? WHERE id = ?').run(now, row.id);
      }
    });
    return this.get(id);
  }
}
