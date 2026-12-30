import { useMemo, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  Clock3,
  KeyRound,
  Pencil,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  UserCog,
  UserPlus,
  UsersRound,
} from 'lucide-react';
import {
  Badge,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  Notice,
  PageHeader,
  Spinner,
  Switch,
} from '../components/ui';
import { api, errorMessage } from '../api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { useDocumentTitle } from '../components/AppShell';
import { AvatarBadge, AvatarPicker, avatarPreviewUrl, type AvatarChange } from '../components/AvatarPicker';
import { cx, formatDateTime } from '../lib/format';
import {
  PERMISSIONS,
  defaultPermissionsForRole,
  grantablePermissionsForRole,
  type Permission,
} from '../../shared/permissions';
import type { ManagedUser, Role } from '../../shared/types';
import '../styles/secondary.css';

interface PermissionInfo {
  label: string;
  description: string;
  highRisk: boolean;
}

const PERMISSION_INFO: Record<Permission, PermissionInfo> = {
  'containers.managed.operate': {
    label: '托管容器操作与日志',
    description: '启停托管容器与 Compose 栈，查看日志。',
    highRisk: false,
  },
  'containers.unmanaged.read': {
    label: '查看非托管容器',
    description: '查看非托管容器列表与状态。',
    highRisk: true,
  },
  'containers.unmanaged.logs': {
    label: '查看非托管日志',
    description: '读取非托管容器日志，可能含敏感信息。',
    highRisk: true,
  },
  'containers.unmanaged.operate': {
    label: '启停非托管容器',
    description: '启停非托管容器，可能影响其他业务。',
    highRisk: true,
  },
  'containers.unmanaged.admin': {
    label: '删除非托管容器/管理镜像网络卷',
    description: '删除非托管容器，管理镜像、网络与卷，可能丢失数据。',
    highRisk: true,
  },
  'compose.yaml.read': {
    label: '读取 Compose 原始 YAML',
    description: '查看 Compose 原始 YAML，可能含明文密钥。',
    highRisk: true,
  },
  'compose.deploy': {
    label: '部署/重部署/下线 Compose',
    description: '部署、重部署或下线 Compose 栈；重部署会短暂中断服务。',
    highRisk: true,
  },
  'changes.apply': {
    label: '应用/确认 VyOS 配置变更',
    description: '应用、确认或回滚路由器配置，影响网络连通性与防火墙。',
    highRisk: true,
  },
};

const PERMISSION_ORDER: readonly Permission[] = PERMISSIONS;

interface RoleInfo {
  label: string;
  tone: string;
  summary: string;
}

const ROLE_META: Record<Role, RoleInfo> = {
  admin: {
    label: '管理员',
    tone: 'violet',
    summary: '拥有全部权限，不可单独取消。',
  },
  operator: {
    label: '操作员',
    tone: 'info',
    summary: '默认可操作托管容器与 Compose 栈。',
  },
  viewer: {
    label: '只读访客',
    tone: 'neutral',
    summary: '默认只读，可按需授予操作权限。',
  },
};

const ROLE_ORDER: readonly Role[] = ['viewer', 'operator', 'admin'];

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function emailError(value: string): string | null {
  if (!value) return null;
  if (value.length > 254 || !EMAIL_PATTERN.test(value)) return '邮箱地址格式无效。';
  return null;
}

function isDefaultForRole(role: Role, permission: Permission): boolean {
  return role === 'admin' || defaultPermissionsForRole(role).includes(permission);
}

/** Permissions the server accepts for a role: role defaults plus explicitly grantable permissions. */
function allowedPermissionsForRole(role: Role): Set<Permission> {
  if (role === 'admin') return new Set(PERMISSIONS);
  return new Set<Permission>([...defaultPermissionsForRole(role), ...grantablePermissionsForRole(role)]);
}

function isAllowedForRole(role: Role, permission: Permission): boolean {
  return role === 'admin' || allowedPermissionsForRole(role).has(permission);
}

/**
 * Checkbox state for a role. Without an explicit list this is the role's default bundle;
 * with a stored list it is the user's current effective permissions.
 */
function initialSelection(role: Role, permissions?: readonly Permission[]): Set<Permission> {
  if (role === 'admin') return new Set<Permission>(PERMISSIONS);
  const allowed = allowedPermissionsForRole(role);
  const source = permissions ?? defaultPermissionsForRole(role);
  return new Set(source.filter((permission) => allowed.has(permission)));
}

function effectiveSelection(role: Role, selected: ReadonlySet<Permission>): Permission[] {
  if (role === 'admin') return [...PERMISSIONS];
  const allowed = allowedPermissionsForRole(role);
  return PERMISSION_ORDER.filter((permission) => allowed.has(permission) && selected.has(permission));
}

function hasHighRiskSelection(role: Role, selected: ReadonlySet<Permission>): boolean {
  if (role === 'admin') return false;
  return effectiveSelection(role, selected).some((permission) => PERMISSION_INFO[permission].highRisk);
}

function PermissionPicker({
  idPrefix,
  role,
  selected,
  disabled,
  onToggle,
}: {
  idPrefix: string;
  role: Role;
  selected: ReadonlySet<Permission>;
  disabled: boolean;
  onToggle: (permission: Permission) => void;
}) {
  return (
    <div className="perm-picker" role="group" aria-label="细粒度权限">
      {PERMISSION_ORDER.map((permission) => {
        const info = PERMISSION_INFO[permission];
        const roleDefault = role !== 'admin' && isDefaultForRole(role, permission);
        const allowed = isAllowedForRole(role, permission);
        const checked = role === 'admin' || (allowed && selected.has(permission));
        const editable = !disabled && role !== 'admin' && allowed;
        const unavailable = role !== 'admin' && !allowed;
        const inputId = `${idPrefix}-perm-${permission.replace(/\./g, '-')}`;
        const descId = `${inputId}-desc`;
        return (
          <label
            key={permission}
            htmlFor={inputId}
            className={cx(
              'perm-option',
              checked && 'is-checked',
              !editable && 'is-locked',
              info.highRisk && 'is-high-risk',
              unavailable && 'is-unavailable',
            )}
            title={
              unavailable
                ? `${ROLE_META[role].label}不可被授予该权限`
                : roleDefault
                  ? '角色默认权限，可取消'
                  : undefined
            }
          >
            <input
              id={inputId}
              type="checkbox"
              name={`${idPrefix}-permissions`}
              value={permission}
              checked={checked}
              disabled={!editable}
              onChange={() => onToggle(permission)}
              aria-describedby={descId}
            />
            <span className="perm-copy">
              <span className="perm-title-row">
                <strong>{info.label}</strong>
                <code className="mono perm-id">{permission}</code>
                {info.highRisk && <Badge tone="danger">高风险</Badge>}
                {roleDefault && <Badge tone="neutral">角色默认</Badge>}
                {unavailable && <Badge tone="neutral">此角色不可授予</Badge>}
              </span>
              <span className="perm-desc" id={descId}>{info.description}</span>
            </span>
          </label>
        );
      })}
    </div>
  );
}

export function UsersPage() {
  useDocumentTitle('用户与权限');
  const { user, logout, refreshUser } = useAuth();
  const toast = useToast();
  const admin = user?.role === 'admin';
  const { data, error, loading, refreshing, refetch, setData } = useApi<{ users: ManagedUser[] }>('/admin/users', {
    enabled: admin,
  });

  const [createOpen, setCreateOpen] = useState(false);
  const [createUsername, setCreateUsername] = useState('');
  const [createDisplayName, setCreateDisplayName] = useState('');
  const [createEmail, setCreateEmail] = useState('');
  const [createAvatar, setCreateAvatar] = useState<AvatarChange>(null);
  const [createPassword, setCreatePassword] = useState('');
  const [createRole, setCreateRole] = useState<Role>('viewer');
  const [createSelected, setCreateSelected] = useState<Set<Permission>>(() => initialSelection('viewer'));
  const [createError, setCreateError] = useState<string | null>(null);
  const [createBusy, setCreateBusy] = useState(false);
  const createBusyRef = useRef(false);

  const [editTarget, setEditTarget] = useState<ManagedUser | null>(null);
  const [editRole, setEditRole] = useState<Role>('viewer');
  const [editSelected, setEditSelected] = useState<Set<Permission>>(() => initialSelection('viewer'));
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editEmail, setEditEmail] = useState('');
  const [editAvatar, setEditAvatar] = useState<AvatarChange>(null);
  const [editError, setEditError] = useState<string | null>(null);
  const [editBusy, setEditBusy] = useState(false);
  const editBusyRef = useRef(false);

  const [resetTarget, setResetTarget] = useState<ManagedUser | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [resetConfirm, setResetConfirm] = useState('');
  const [resetError, setResetError] = useState<string | null>(null);
  const [resetBusy, setResetBusy] = useState(false);
  const resetBusyRef = useRef(false);

  const [mfaTarget, setMfaTarget] = useState<ManagedUser | null>(null);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [mfaBusy, setMfaBusy] = useState(false);
  const mfaBusyRef = useRef(false);

  const [statusBusy, setStatusBusy] = useState<Record<number, boolean>>({});
  const statusBusyRef = useRef<Set<number>>(new Set());

  const users = data?.users ?? [];
  const stats = useMemo(() => {
    const enabled = users.filter((item) => item.enabled).length;
    const admins = users.filter((item) => item.role === 'admin' && item.enabled).length;
    const sessions = users.reduce((total, item) => total + (Number.isFinite(item.sessionCount) ? item.sessionCount : 0), 0);
    return { total: users.length, enabled, disabled: users.length - enabled, admins, sessions };
  }, [users]);

  const applyUser = (updated: ManagedUser) => {
    setData((previous) => previous
      ? { users: previous.users.map((item) => (item.id === updated.id ? updated : item)) }
      : previous);
  };

  const openCreate = () => {
    if (!admin) return;
    setCreateUsername('');
    setCreateDisplayName('');
    setCreateEmail('');
    setCreateAvatar(null);
    setCreatePassword('');
    setCreateRole('viewer');
    setCreateSelected(initialSelection('viewer'));
    setCreateError(null);
    setCreateOpen(true);
  };

  const closeCreate = () => {
    if (createBusyRef.current) return;
    setCreateOpen(false);
    setCreateEmail('');
    setCreateAvatar(null);
    setCreatePassword('');
    setCreateError(null);
  };

  const handleCreateRoleChange = (next: Role) => {
    setCreateRole(next);
    setCreateSelected(initialSelection(next));
    if (createError) setCreateError(null);
  };

  const toggleCreatePermission = (permission: Permission) => {
    if (!isAllowedForRole(createRole, permission)) return;
    setCreateSelected((previous) => {
      const next = new Set(previous);
      if (next.has(permission)) next.delete(permission);
      else next.add(permission);
      return next;
    });
    if (createError) setCreateError(null);
  };

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    if (!admin || createBusyRef.current) return;
    const username = createUsername.trim();
    const displayName = createDisplayName.trim() || username;
    const email = createEmail.trim();
    if (!username) {
      setCreateError('请填写用户名。');
      return;
    }
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$/.test(username)) {
      setCreateError('用户名为 3–32 个字符，以字母或数字开头，可含字母、数字、_ . -。');
      return;
    }
    if ([...displayName].length > 64) {
      setCreateError('显示名称不能超过 64 个字符。');
      return;
    }
    const mailError = emailError(email);
    if (mailError) {
      setCreateError(mailError);
      return;
    }
    if (createPassword.length < 12) {
      setCreateError('初始密码至少 12 个字符。');
      return;
    }
    if (createPassword.length > 256) {
      setCreateError('初始密码不能超过 256 个字符。');
      return;
    }
    createBusyRef.current = true;
    setCreateBusy(true);
    setCreateError(null);
    try {
      const created = await api<ManagedUser>('/admin/users', {
        method: 'POST',
        body: {
          username,
          displayName,
          email,
          ...(createAvatar?.kind === 'set' ? { avatarDataUrl: createAvatar.dataUrl } : {}),
          password: createPassword,
          role: createRole,
          permissions: effectiveSelection(createRole, createSelected),
        },
      });
      setData((previous) => previous
        ? { users: [...previous.users.filter((item) => item.id !== created.id), created].sort((a, b) => a.id - b.id) }
        : previous);
      setCreateOpen(false);
      setCreateUsername('');
      setCreateDisplayName('');
      setCreateEmail('');
      setCreateAvatar(null);
      setCreatePassword('');
      setCreateError(null);
      toast.success(`已创建${ROLE_META[created.role].label}账号“${created.username}”。`, '用户创建成功');
      refetch();
    } catch (err) {
      const message = errorMessage(err);
      setCreateError(message);
      toast.error(message, '创建用户失败');
    } finally {
      createBusyRef.current = false;
      setCreateBusy(false);
    }
  };

  const openEdit = (target: ManagedUser) => {
    if (!admin) return;
    setEditTarget(target);
    setEditRole(target.role);
    setEditSelected(initialSelection(target.role, target.permissions));
    setEditDisplayName(target.displayName);
    setEditEmail(target.email ?? '');
    setEditAvatar(null);
    setEditError(null);
  };

  const closeEdit = () => {
    if (editBusyRef.current) return;
    setEditTarget(null);
    setEditDisplayName('');
    setEditEmail('');
    setEditAvatar(null);
    setEditError(null);
  };

  const handleEditRoleChange = (next: Role) => {
    setEditRole(next);
    const target = editTarget;
    setEditSelected(target && next === target.role ? initialSelection(next, target.permissions) : initialSelection(next));
    if (editError) setEditError(null);
  };

  const toggleEditPermission = (permission: Permission) => {
    if (!isAllowedForRole(editRole, permission)) return;
    setEditSelected((previous) => {
      const next = new Set(previous);
      if (next.has(permission)) next.delete(permission);
      else next.add(permission);
      return next;
    });
    if (editError) setEditError(null);
  };

  const handleEditSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const target = editTarget;
    if (!admin || !target || editBusyRef.current) return;
    const displayName = editDisplayName.trim();
    const email = editEmail.trim();
    if (!displayName) {
      setEditError('请填写显示名称。');
      return;
    }
    if ([...displayName].length > 64) {
      setEditError('显示名称不能超过 64 个字符。');
      return;
    }
    const mailError = emailError(email);
    if (mailError) {
      setEditError(mailError);
      return;
    }
    editBusyRef.current = true;
    setEditBusy(true);
    setEditError(null);
    try {
      const updated = await api<ManagedUser>(`/admin/users/${target.id}/permissions`, {
        method: 'PUT',
        body: {
          role: editRole,
          permissions: effectiveSelection(editRole, editSelected),
          displayName,
          email,
          ...(editAvatar?.kind === 'set'
            ? { avatarDataUrl: editAvatar.dataUrl }
            : editAvatar?.kind === 'remove' ? { avatarDataUrl: '' } : {}),
        },
      });
      applyUser(updated);
      setEditTarget(null);
      setEditAvatar(null);
      if (updated.id === user?.id) await refreshUser().catch(() => undefined);
      const roleChanged = updated.role !== target.role;
      const permissionSummary = updated.role === 'admin'
        ? '全部权限'
        : `${updated.permissions.length} 项权限`;
      toast.success(
        roleChanged
          ? `已将“${updated.username}”调整为${ROLE_META[updated.role].label}，当前有效权限：${permissionSummary}。`
          : `已更新“${updated.username}”的资料与权限：${permissionSummary}。`,
        roleChanged ? '授权已更新' : '用户已更新',
      );
      refetch();
    } catch (err) {
      const message = errorMessage(err);
      setEditError(message);
      toast.error(message, '更新用户失败');
    } finally {
      editBusyRef.current = false;
      setEditBusy(false);
    }
  };

  const openReset = (target: ManagedUser) => {
    if (!admin) return;
    setResetTarget(target);
    setResetPassword('');
    setResetConfirm('');
    setResetError(null);
  };

  const closeReset = () => {
    if (resetBusyRef.current) return;
    setResetTarget(null);
    setResetPassword('');
    setResetConfirm('');
    setResetError(null);
  };

  const handleResetSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const target = resetTarget;
    if (!admin || !target || resetBusyRef.current) return;
    if (resetPassword.length < 12) {
      setResetError('新密码至少需要 12 个字符。');
      return;
    }
    if (resetPassword.length > 256) {
      setResetError('新密码不能超过 256 个字符。');
      return;
    }
    if (resetConfirm !== resetPassword) {
      setResetError('两次输入的密码不一致，请重新确认。');
      return;
    }
    resetBusyRef.current = true;
    setResetBusy(true);
    setResetError(null);
    try {
      await api<{ ok: boolean }>(`/admin/users/${target.id}/reset-password`, {
        method: 'POST',
        body: { password: resetPassword },
      });
      setResetTarget(null);
      setResetPassword('');
      setResetConfirm('');
      toast.success(`已重置“${target.username}”的密码，现有会话已全部撤销。`, '密码已重置');
      refetch();
    } catch (err) {
      const message = errorMessage(err);
      setResetError(message);
      toast.error(message, '重置密码失败');
    } finally {
      resetBusyRef.current = false;
      setResetBusy(false);
    }
  };

  const openResetMfa = (target: ManagedUser) => {
    if (!admin) return;
    setMfaTarget(target);
    setMfaError(null);
  };

  const closeResetMfa = () => {
    if (mfaBusyRef.current) return;
    setMfaTarget(null);
    setMfaError(null);
  };

  const handleResetMfa = async () => {
    const target = mfaTarget;
    if (!admin || !target || mfaBusyRef.current) return;
    mfaBusyRef.current = true;
    setMfaBusy(true);
    setMfaError(null);
    const self = target.id === user?.id;
    try {
      await api<{ ok: boolean; id: number }>(`/admin/users/${target.id}/reset-mfa`, { method: 'POST' });
      setMfaTarget(null);
      setMfaError(null);
      if (self) {
        toast.info(`已重置当前账号“${target.username}”的 MFA，会话已撤销，请重新登录并重新绑定身份验证器。`, 'MFA 已重置');
        await logout();
        return;
      }
      applyUser({ ...target, mfaEnabled: false, sessionCount: 0 });
      toast.success(
        `已重置“${target.username}”的 MFA，原绑定失效，会话已撤销；下次登录需重新绑定身份验证器。`,
        'MFA 已重置',
      );
      refetch();
    } catch (err) {
      const message = errorMessage(err);
      setMfaError(message);
      toast.error(message, '重置 MFA 失败');
    } finally {
      mfaBusyRef.current = false;
      setMfaBusy(false);
    }
  };

  const handleToggleStatus = async (target: ManagedUser, enabled: boolean) => {
    if (!admin || statusBusyRef.current.has(target.id)) return;
    statusBusyRef.current.add(target.id);
    setStatusBusy((previous) => ({ ...previous, [target.id]: true }));
    try {
      const updated = await api<ManagedUser>(`/admin/users/${target.id}/status`, {
        method: 'PUT',
        body: { enabled },
      });
      applyUser(updated);
      toast.success(
        updated.enabled
          ? `账号“${updated.username}”已启用。`
          : `账号“${updated.username}”已停用，现有会话已撤销。`,
        updated.enabled ? '账号已启用' : '账号已停用',
      );
    } catch (err) {
      toast.error(errorMessage(err), enabled ? '启用账号失败' : '停用账号失败');
    } finally {
      statusBusyRef.current.delete(target.id);
      setStatusBusy((previous) => {
        const next = { ...previous };
        delete next[target.id];
        return next;
      });
      refetch();
    }
  };

  if (!admin) {
    return (
      <div className="page users-page">
        <PageHeader
          title="用户与权限"
          description="管理账号、角色与权限。"
        />
        <div className="card users-denied">
          <EmptyState
            icon={ShieldAlert}
            title="403 · 需要管理员权限"
            description="仅管理员可访问此页面。"
            action={<Link to="/" className="btn btn-secondary"><ShieldCheck size={15} /> 返回网络概览</Link>}
          />
        </div>
      </div>
    );
  }

  const createHighRisk = hasHighRiskSelection(createRole, createSelected);
  const editHighRisk = hasHighRiskSelection(editRole, editSelected);
  const editingSelf = Boolean(editTarget && user && editTarget.id === user.id);

  return (
    <div className="page users-page">
      <PageHeader
        title="用户与权限"
        description="管理账号、角色与权限。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing || (loading && !data)}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} /> 刷新
            </button>
            <button type="button" className="btn btn-primary" onClick={openCreate}>
              <UserPlus size={15} /> 新建用户
            </button>
          </>
        }
      />

      {loading && !data && <LoadingState label="正在加载用户…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {error && (
            <Notice tone="warning" compact title="刷新用户列表失败">
              {error} 当前显示的是上次数据，请稍后点击“刷新”重试。
            </Notice>
          )}

          <section className="sec-strip" aria-label="用户与权限概览">
            <span className="sec-stat">
              <span>用户总数</span>
              <strong>{stats.total}<small> 个</small></strong>
              {stats.disabled > 0 && <em>{stats.disabled} 个已停用</em>}
            </span>
            <span className="sec-stat">
              <span>已启用</span>
              <strong>{stats.enabled}<small> 个</small></strong>
            </span>
            <span className="sec-stat">
              <span>已启用管理员</span>
              <strong>{stats.admins}<small> 个</small></strong>
            </span>
            <span className="sec-stat">
              <span>活跃会话</span>
              <strong>{stats.sessions}<small> 个</small></strong>
            </span>
          </section>

          <section className="users-section" aria-labelledby="users-list-title">
            <header className="users-section-head">
              <div className="users-section-title">
                <UsersRound size={17} aria-hidden="true" />
                <h2 id="users-list-title">全部用户</h2>
                <span className="table-count">{users.length} 个账号</span>
              </div>
              <p>权限变更保存后立即生效。</p>
            </header>

            {users.length === 0 ? (
              <div className="card users-empty">
                <EmptyState
                  icon={UsersRound}
                  title="还没有用户"
                  description="创建第一个账号并分配角色与权限。"
                  action={<button type="button" className="btn btn-primary" onClick={openCreate}><UserPlus size={15} /> 新建用户</button>}
                />
              </div>
            ) : (
              <div className="users-grid">
                {users.map((item) => {
                  const roleInfo = ROLE_META[item.role];
                  const granted = item.role === 'admin' ? [] : PERMISSION_ORDER.filter((permission) => item.permissions.includes(permission));
                  const permissionCount = item.role === 'admin' ? PERMISSIONS.length : granted.length;
                  const toggling = Boolean(statusBusy[item.id]);
                  return (
                    <article
                      className={cx('card user-card', !item.enabled && 'is-disabled')}
                      key={item.id}
                      data-user={item.username}
                      data-user-id={item.id}
                      data-role={item.role}
                    >
                      <header className="user-card-head">
                        <AvatarBadge name={item.displayName || item.username} url={item.avatarUrl} className={cx('user-avatar', `role-${item.role}`)} />
                        <div className="user-card-title">
                          <div className="user-name-row">
                            <h3 title={item.displayName}>{item.displayName}</h3>
                            <Badge tone={roleInfo.tone} dot>{roleInfo.label}</Badge>
                            {item.id === user?.id && <Badge tone="info">当前账号</Badge>}
                            <Badge tone={item.mfaEnabled ? 'success' : 'neutral'} dot className="user-mfa-badge">{item.mfaEnabled ? '已启用 MFA' : '未启用'}</Badge>
                          </div>
                          <span className="user-handle mono" title={`用户名 @${item.username}`}>@{item.username}</span>
                        </div>
                        <Badge tone={item.enabled ? 'success' : 'danger'} dot>{item.enabled ? '已启用' : '已停用'}</Badge>
                      </header>

                      <p className="user-role-summary">{roleInfo.summary}</p>

                      <dl className="user-facts">
                        <div>
                          <dt><Activity size={12} aria-hidden="true" /> 活跃会话</dt>
                          <dd><strong>{item.sessionCount}</strong> 个</dd>
                        </div>
                        <div>
                          <dt><Clock3 size={12} aria-hidden="true" /> 创建时间</dt>
                          <dd><time dateTime={new Date(item.createdAt).toISOString()} title={formatDateTime(item.createdAt, true)}>{formatDateTime(item.createdAt)}</time></dd>
                        </div>
                        <div>
                          <dt><Clock3 size={12} aria-hidden="true" /> 最近更新</dt>
                          <dd>{item.updatedAt ? <time dateTime={new Date(item.updatedAt).toISOString()} title={formatDateTime(item.updatedAt, true)}>{formatDateTime(item.updatedAt)}</time> : '—'}</dd>
                        </div>
                      </dl>

                      <div className="user-perms">
                        <div className="user-perms-head">
                          <span>有效权限</span>
                          <em>{permissionCount} / {PERMISSIONS.length} 项</em>
                        </div>
                        {item.role === 'admin' ? (
                          <div className="user-perm-chips">
                            <span className="user-perm-chip is-admin" title="管理员拥有全部权限，不可单独取消"><ShieldCheck size={12} aria-hidden="true" /> 全部权限（管理员）</span>
                          </div>
                        ) : granted.length > 0 ? (
                          <div className="user-perm-chips">
                            {granted.map((permission) => {
                              const info = PERMISSION_INFO[permission];
                              const roleDefault = isDefaultForRole(item.role, permission);
                              return (
                                <span
                                  key={permission}
                                  className={cx('user-perm-chip', info.highRisk && 'is-high-risk', roleDefault && 'is-default')}
                                  title={`${permission}：${info.description}`}
                                >
                                  {info.label}
                                  {roleDefault ? '（角色默认）' : info.highRisk ? '（高风险）' : ''}
                                </span>
                              );
                            })}
                          </div>
                        ) : (
                          <div className="user-perm-chips">
                            <span className="user-perm-chip is-none">未授予额外权限</span>
                          </div>
                        )}
                      </div>

                      <footer className="user-card-foot">
                        <div className="user-card-actions">
                          <button type="button" className="btn btn-secondary btn-sm" onClick={() => openEdit(item)} aria-label={`编辑用户 ${item.username} 的权限与角色`}>
                            <Pencil size={14} /> 编辑权限与角色
                          </button>
                          <button type="button" className="btn btn-ghost btn-sm" onClick={() => openReset(item)} aria-label={`重置用户 ${item.username} 的密码`}>
                            <KeyRound size={14} /> 重置密码
                          </button>
                          {item.mfaEnabled && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm user-mfa-reset-btn"
                              onClick={() => openResetMfa(item)}
                              aria-label={`重置 MFA ${item.username}`}
                            >
                              <ShieldAlert size={14} /> 重置 MFA
                            </button>
                          )}
                        </div>
                        <div className="user-status-toggle">
                          <span>{toggling ? '正在更新…' : item.enabled ? '已启用' : '已停用'}</span>
                          <Switch
                            checked={item.enabled}
                            onChange={(next) => void handleToggleStatus(item, next)}
                            disabled={toggling}
                            loading={toggling}
                            label={`启用账号 ${item.username}`}
                            title={item.enabled ? `停用账号 ${item.username} 并撤销其现有会话` : `重新启用账号 ${item.username}`}
                          />
                        </div>
                      </footer>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}

      <Modal
        open={createOpen}
        onClose={closeCreate}
        title="新建用户"
        subtitle="创建账号并分配角色与权限。"
        icon={<UserPlus size={20} />}
        size="lg"
        closeDisabled={createBusy}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={closeCreate} disabled={createBusy}>取消</button>
            <button type="submit" form="user-create-form" className="btn btn-primary" disabled={createBusy}>
              {createBusy ? <Spinner size={15} /> : <UserPlus size={15} />}
              {createBusy ? '正在创建…' : '创建用户'}
            </button>
          </>
        }
      >
        <form id="user-create-form" className="form-stack user-form" onSubmit={(event) => void handleCreate(event)} noValidate>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">用户名 <em>*</em></span>
              <input
                id="user-create-username"
                className="input mono"
                value={createUsername}
                onChange={(event) => { setCreateUsername(event.target.value); if (createError) setCreateError(null); }}
                placeholder="例如 ops-zhang"
                minLength={3}
                maxLength={32}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                disabled={createBusy}
                data-autofocus
              />
              <span className="field-hint">3–32 个字符，以字母或数字开头，可含字母、数字、_ . -；不区分大小写。</span>
            </label>
            <label className="field">
              <span className="field-label"><span>显示名称</span><code className="user-field-key mono">可选</code></span>
              <input
                id="user-create-display-name"
                className="input"
                value={createDisplayName}
                onChange={(event) => { setCreateDisplayName(event.target.value); if (createError) setCreateError(null); }}
                placeholder="例如 运维张工（留空则使用用户名）"
                maxLength={64}
                autoComplete="off"
                disabled={createBusy}
              />
              <span className="field-hint">最长 64 个字符，留空使用用户名。</span>
            </label>
          </div>

          <div className="form-grid">
            <label className="field">
              <span className="field-label"><span>邮箱</span><code className="user-field-key mono">可选</code></span>
              <input
                id="user-create-email"
                className="input"
                type="email"
                value={createEmail}
                onChange={(event) => { setCreateEmail(event.target.value); if (createError) setCreateError(null); }}
                placeholder="name@example.com"
                maxLength={254}
                autoComplete="off"
                spellCheck={false}
                disabled={createBusy}
              />
              <span className="field-hint">仅用于资料展示，不用于登录。</span>
            </label>
            <div className="field">
              <span className="field-label"><span>头像</span><code className="user-field-key mono">可选</code></span>
              <AvatarPicker
                name={createDisplayName.trim() || createUsername.trim() || '新用户'}
                change={createAvatar}
                onChange={(next) => { setCreateAvatar(next); if (createError) setCreateError(null); }}
                disabled={createBusy}
                small
              />
            </div>
          </div>

          <label className="field">
            <span className="field-label"><span>初始密码 <em>*</em></span><code className="user-field-key mono">password</code></span>
            <input
              id="user-create-password"
              className="input mono"
              type="password"
              value={createPassword}
              onChange={(event) => { setCreatePassword(event.target.value); if (createError) setCreateError(null); }}
              placeholder="至少 12 个字符"
              minLength={12}
              maxLength={256}
              autoComplete="new-password"
              spellCheck={false}
              disabled={createBusy}
              aria-describedby="user-create-password-hint"
            />
            <span className="field-hint" id="user-create-password-hint">至少 12 个字符，创建后不再显示，请安全交付。</span>
          </label>

          <label className="field">
            <span className="field-label"><span>角色 <em>*</em></span><code className="user-field-key mono">role</code></span>
            <select
              id="user-create-role"
              className="select"
              value={createRole}
              onChange={(event) => handleCreateRoleChange(event.target.value as Role)}
              disabled={createBusy}
              aria-describedby="user-create-role-hint"
            >
              {ROLE_ORDER.map((role) => (
                <option key={role} value={role}>{ROLE_META[role].label}（{role}）</option>
              ))}
            </select>
            <span className="field-hint" id="user-create-role-hint">{ROLE_META[createRole].summary}</span>
          </label>

          <div className="user-perm-block">
            <div className="form-section-label">
              <ShieldCheck size={14} /> 细粒度权限 <span>{createRole === 'admin' ? '管理员固定拥有全部权限' : '可逐项调整'}</span>
            </div>
            {createRole === 'admin' ? (
              <p className="user-perm-lead">管理员固定拥有全部权限。</p>
            ) : (
              <p className="user-perm-lead">已预选角色默认权限，可按需调整。</p>
            )}
            <PermissionPicker idPrefix="user-create" role={createRole} selected={createSelected} disabled={createBusy} onToggle={toggleCreatePermission} />
            {createHighRisk && (
              <Notice tone="warning" compact title="已勾选高风险权限">
                高风险权限可能泄露密钥或影响网络配置，请确认确有必要。
              </Notice>
            )}
          </div>

          {createError && <Notice tone="danger" compact>{createError}</Notice>}
        </form>
      </Modal>

      <Modal
        open={Boolean(editTarget)}
        onClose={closeEdit}
        title={editTarget ? `编辑用户 · ${editTarget.displayName}` : '编辑用户'}
        subtitle={editTarget ? `@${editTarget.username} · 修改资料、角色与权限，保存后立即生效。` : undefined}
        icon={<UserCog size={20} />}
        size="lg"
        closeDisabled={editBusy}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={closeEdit} disabled={editBusy}>取消</button>
            <button type="submit" form="user-edit-form" className="btn btn-primary" disabled={editBusy}>
              {editBusy ? <Spinner size={15} /> : <ShieldCheck size={15} />}
              {editBusy ? '正在保存…' : '保存修改'}
            </button>
          </>
        }
      >
        {editTarget && (
          <form id="user-edit-form" className="form-stack user-form" onSubmit={(event) => void handleEditSubmit(event)} noValidate>
            <div className="user-edit-summary">
              <AvatarBadge
                name={editDisplayName.trim() || editTarget.username}
                url={avatarPreviewUrl(editTarget.avatarUrl, editAvatar)}
                className={cx('user-avatar is-small', `role-${editTarget.role}`)}
              />
              <div>
                <strong>{editDisplayName.trim() || editTarget.displayName}</strong>
                <span className="mono">@{editTarget.username} · ID {editTarget.id}</span>
              </div>
              <Badge tone={editTarget.enabled ? 'success' : 'danger'} dot>{editTarget.enabled ? '已启用' : '已停用'}</Badge>
            </div>

            <div className="form-grid">
              <label className="field">
                <span className="field-label"><span>显示名称 <em>*</em></span><code className="user-field-key mono">displayName</code></span>
                <input
                  id="user-edit-display-name"
                  className="input"
                  value={editDisplayName}
                  onChange={(event) => { setEditDisplayName(event.target.value); if (editError) setEditError(null); }}
                  placeholder="显示名称"
                  maxLength={64}
                  autoComplete="off"
                  disabled={editBusy}
                />
                <span className="field-hint">最长 64 个字符。</span>
              </label>
              <label className="field">
                <span className="field-label"><span>邮箱</span><code className="user-field-key mono">可选</code></span>
                <input
                  id="user-edit-email"
                  className="input"
                  type="email"
                  value={editEmail}
                  onChange={(event) => { setEditEmail(event.target.value); if (editError) setEditError(null); }}
                  placeholder="name@example.com"
                  maxLength={254}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={editBusy}
                />
                <span className="field-hint">留空表示不设置邮箱。</span>
              </label>
            </div>

            <div className="field">
              <span className="field-label"><span>头像</span><code className="user-field-key mono">可选</code></span>
              <AvatarPicker
                name={editDisplayName.trim() || editTarget.username}
                currentUrl={editTarget.avatarUrl}
                change={editAvatar}
                onChange={(next) => { setEditAvatar(next); if (editError) setEditError(null); }}
                disabled={editBusy}
              />
            </div>

            <label className="field">
              <span className="field-label"><span>角色 <em>*</em></span><code className="user-field-key mono">role</code></span>
              <select
                id="user-edit-role"
                className="select"
                value={editRole}
                onChange={(event) => handleEditRoleChange(event.target.value as Role)}
                disabled={editBusy}
                aria-describedby="user-edit-role-hint"
              >
                {ROLE_ORDER.map((role) => (
                  <option key={role} value={role}>{ROLE_META[role].label}（{role}）</option>
                ))}
              </select>
              <span className="field-hint" id="user-edit-role-hint">{ROLE_META[editRole].summary}</span>
            </label>

            {editingSelf && editRole !== editTarget.role && (
              <Notice tone="warning" compact>
                不能降级当前登录的管理员账号，请由其他管理员操作。
              </Notice>
            )}
            {editRole !== editTarget.role && (
              <Notice tone="info" compact>
                角色变更后，该用户的现有会话将被撤销，需重新登录。
              </Notice>
            )}

            <div className="user-perm-block">
              <div className="form-section-label">
                <ShieldCheck size={14} /> 细粒度权限 <span>{editRole === 'admin' ? '管理员固定拥有全部权限' : '可逐项调整'}</span>
              </div>
              {editRole === 'admin' ? (
                <p className="user-perm-lead">管理员固定拥有全部权限。</p>
              ) : (
                <p className="user-perm-lead">“角色默认”可取消；“此角色不可授予”的权限无法勾选。</p>
              )}
              <PermissionPicker idPrefix="user-edit" role={editRole} selected={editSelected} disabled={editBusy} onToggle={toggleEditPermission} />
              {editHighRisk && (
                <Notice tone="warning" compact title="已勾选高风险权限">
                  高风险权限可能泄露密钥或影响网络配置，请确认确有必要。
                </Notice>
              )}
            </div>

            {editError && <Notice tone="danger" compact>{editError}</Notice>}
          </form>
        )}
      </Modal>

      <Modal
        open={Boolean(resetTarget)}
        onClose={closeReset}
        title={resetTarget ? `重置密码 · ${resetTarget.displayName}` : '重置密码'}
        subtitle={resetTarget ? `为 @${resetTarget.username} 设置新密码。` : undefined}
        icon={<KeyRound size={20} />}
        size="md"
        closeDisabled={resetBusy}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={closeReset} disabled={resetBusy}>取消</button>
            <button type="submit" form="user-reset-password-form" className="btn btn-primary" disabled={resetBusy}>
              {resetBusy ? <Spinner size={15} /> : <KeyRound size={15} />}
              {resetBusy ? '正在重置…' : '重置密码'}
            </button>
          </>
        }
      >
        {resetTarget && (
          <form id="user-reset-password-form" className="form-stack user-form" onSubmit={(event) => void handleResetSubmit(event)} noValidate>
            <Notice tone="warning" compact title="重置后该用户将被强制重新登录">
              将撤销“{resetTarget.username}”的全部 {resetTarget.sessionCount} 个会话，旧密码立即失效。
            </Notice>
            <label className="field">
              <span className="field-label"><span>新密码 <em>*</em></span><code className="user-field-key mono">password</code></span>
              <input
                id="user-reset-password"
                className="input mono"
                type="password"
                value={resetPassword}
                onChange={(event) => { setResetPassword(event.target.value); if (resetError) setResetError(null); }}
                placeholder="至少 12 个字符"
                minLength={12}
                maxLength={256}
                autoComplete="new-password"
                spellCheck={false}
                disabled={resetBusy}
                aria-describedby="user-reset-password-hint"
                data-autofocus
              />
              <span className="field-hint" id="user-reset-password-hint">至少 12 个字符，请通过安全渠道告知。</span>
            </label>
            <label className="field">
              <span className="field-label"><span>确认新密码 <em>*</em></span><code className="user-field-key mono">confirm</code></span>
              <input
                id="user-reset-password-confirm"
                className="input mono"
                type="password"
                value={resetConfirm}
                onChange={(event) => { setResetConfirm(event.target.value); if (resetError) setResetError(null); }}
                placeholder="再次输入新密码"
                minLength={12}
                maxLength={256}
                autoComplete="new-password"
                spellCheck={false}
                disabled={resetBusy}
              />
              <span className="field-hint">两次输入必须一致。</span>
            </label>
            {resetError && <Notice tone="danger" compact>{resetError}</Notice>}
          </form>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(mfaTarget)}
        onClose={closeResetMfa}
        title={mfaTarget ? `重置 MFA · ${mfaTarget.username}` : '重置 MFA'}
        description={
          mfaTarget
            ? `将清除“${mfaTarget.displayName}”（@${mfaTarget.username}）的验证器绑定，并撤销该账号全部 ${mfaTarget.sessionCount} 个会话。`
            : undefined
        }
        confirmLabel="确认重置 MFA"
        cancelLabel="取消"
        tone="danger"
        busy={mfaBusy}
        onConfirm={() => void handleResetMfa()}
      >
        {mfaTarget && (
          <div className="user-mfa-reset-body">
            <Notice tone="warning" compact title="重置后该用户需要重新绑定身份验证器">
              原绑定立即失效且无法恢复；全部会话将被撤销，用户需重新登录并绑定验证器。
            </Notice>
            {mfaTarget.id === user?.id && (
              <Notice tone="danger" compact title="你正在重置当前登录账号">
                提交后你的会话也会被撤销，需重新登录并重新绑定验证器。
              </Notice>
            )}
            {mfaError && <Notice tone="danger" compact title="重置 MFA 失败">{mfaError}</Notice>}
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}
