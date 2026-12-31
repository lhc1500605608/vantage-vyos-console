import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  LoaderCircle,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api, errorMessage } from '../api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { formatDateTime } from '../lib/format';
import { PERMISSIONS, PERMISSION_META, type Permission } from '../../shared/permissions';
import type { ApiKeyCreateResult, ApiKeyListResult, ApiKeyMetadata, ApiKeyStatus, Role } from '../../shared/types';
import '../styles/api-keys.css';

const KEY_NAME_MAX = 40;

const READ_ONLY_PERMISSIONS: Permission[] = ['containers.unmanaged.read'];
const WRITE_PERMISSIONS = [...PERMISSIONS];

const STATUS_META: Record<ApiKeyStatus, { label: string; tone: 'success' | 'danger' | 'warning' }> = {
  active: { label: '有效', tone: 'success' },
  revoked: { label: '已撤销', tone: 'danger' },
  expired: { label: '已过期', tone: 'warning' },
};

function permissionSummary(key: ApiKeyMetadata): string {
  if (key.role === 'admin') return '全部权限';
  if (key.permissions.length === 0) return '只读';
  return key.permissions.map((permission) => PERMISSION_META[permission]?.label ?? permission).join('、');
}

function permissionScopeLabel(key: ApiKeyMetadata): string {
  if (key.role === 'admin') return '完全权限';
  return key.permissions.length > 0 ? '自定义权限' : '只读';
}

/**
 * Admin-only API key management panel. Keys are created and revoked only from this
 * interactive admin session; an API key itself can never reach these endpoints.
 */
export function ApiKeysPanel() {
  const { user } = useAuth();
  const toast = useToast();
  const isAdmin = user?.role === 'admin';
  const { data, error, loading, refreshing, refetch, setData } = useApi<ApiKeyListResult>(isAdmin ? '/auth/api-keys' : null);

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState('');
  const [fullAccess, setFullAccess] = useState(false);
  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [createBusy, setCreateBusy] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // The plaintext key lives only in component memory between creation and acknowledgement.
  const [issued, setIssued] = useState<ApiKeyCreateResult | null>(null);
  const [copied, setCopied] = useState(false);

  const [revokingId, setRevokingId] = useState<number | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const createBusyRef = useRef(false);
  const revokeBusyRef = useRef(false);
  const nameInputRef = useRef<HTMLInputElement>(null);
  const dismissRef = useRef<HTMLButtonElement>(null);
  const copiedTimerRef = useRef<number | null>(null);

  const keys = data?.apiKeys ?? [];
  const activeCount = keys.filter((item) => item.status === 'active').length;
  const maxActive = data?.maxActive ?? 50;
  const anyBusy = createBusy || revokeBusy;

  useEffect(() => {
    if (!createOpen) return;
    const timer = window.setTimeout(() => nameInputRef.current?.focus(), 40);
    return () => window.clearTimeout(timer);
  }, [createOpen]);

  useEffect(() => {
    if (!issued) return;
    const timer = window.setTimeout(() => dismissRef.current?.focus(), 60);
    return () => window.clearTimeout(timer);
  }, [issued]);

  useEffect(() => {
    if (isAdmin) return;
    setCreateOpen(false);
    setIssued(null);
    setRevokingId(null);
    setCreateError(null);
    setRevokeError(null);
  }, [isAdmin]);

  useEffect(
    () => () => {
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    },
    [],
  );

  const openCreate = () => {
    if (createBusyRef.current || revokeBusyRef.current) return;
    setIssued(null);
    setCopied(false);
    setCreateOpen(true);
    setCreateError(null);
    setRevokingId(null);
    setRevokeError(null);
    setName('');
    setFullAccess(false);
    setPermissions([]);
  };

  const togglePermission = (permission: Permission, checked: boolean) => {
    setPermissions((current) => checked ? [...new Set([...current, permission])] : current.filter((item) => item !== permission));
  };

  const cancelCreate = () => {
    if (createBusyRef.current) return;
    setCreateOpen(false);
    setCreateError(null);
  };

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    if (createBusyRef.current) return;
    const trimmed = name.trim();
    if (!trimmed) {
      setCreateError('请输入 API 密钥名称。');
      nameInputRef.current?.focus();
      return;
    }
    if (trimmed.length > KEY_NAME_MAX) {
      setCreateError(`名称不能超过 ${KEY_NAME_MAX} 个字符。`);
      nameInputRef.current?.focus();
      return;
    }
    createBusyRef.current = true;
    setCreateBusy(true);
    setCreateError(null);
    try {
      const role: Role = fullAccess ? 'admin' : permissions.every((item) => READ_ONLY_PERMISSIONS.includes(item)) ? 'viewer' : 'operator';
      const body = fullAccess ? { name: trimmed, role } : { name: trimmed, role, permissions };
      const result = await api<ApiKeyCreateResult>('/auth/api-keys', { method: 'POST', body });
      if (!result?.token || !result.apiKey) {
        setCreateError('服务响应无效，请重试。');
        return;
      }
      setData((previous) => {
        const base = previous ?? { apiKeys: [], maxActive: 50 };
        return {
          ...base,
          apiKeys: [result.apiKey, ...base.apiKeys.filter((item) => item.id !== result.apiKey.id)],
        };
      });
      setIssued(result);
      setCopied(false);
      setCreateOpen(false);
      setName('');
      setFullAccess(false);
      setPermissions([]);
      setCreateError(null);
      setRevokingId(null);
      setRevokeError(null);
      toast.success('API 密钥已创建，请立即复制并妥善保存。', '密钥已创建');
      refetch();
    } catch (err) {
      setCreateError(errorMessage(err));
    } finally {
      createBusyRef.current = false;
      setCreateBusy(false);
    }
  };

  const copyToken = async () => {
    if (!issued?.token) return;
    const text = issued.token;
    let ok = false;
    try {
      if (window.isSecureContext && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch {
      ok = false;
    }
    if (!ok) {
      // Chrome blocks navigator.clipboard on plain HTTP LAN origins; a selected textarea fallback works there.
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      area.style.pointerEvents = 'none';
      document.body.appendChild(area);
      try {
        area.focus();
        area.select();
        area.setSelectionRange(0, text.length);
        ok = document.execCommand('copy');
      } catch {
        ok = false;
      } finally {
        area.remove();
      }
    }
    if (!ok) {
      toast.error('无法自动复制，请手动选择密钥文本复制。', '复制失败');
      return;
    }
    setCopied(true);
    if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    copiedTimerRef.current = window.setTimeout(() => setCopied(false), 2200);
    toast.info('API 密钥已复制，请妥善保存。');
  };

  const dismissIssued = () => {
    setIssued(null);
    setCopied(false);
    if (copiedTimerRef.current) {
      window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = null;
    }
  };

  const openRevoke = (key: ApiKeyMetadata) => {
    if (anyBusy) return;
    setRevokingId(key.id);
    setRevokeError(null);
    setCreateOpen(false);
    setCreateError(null);
  };

  const cancelRevoke = () => {
    if (revokeBusyRef.current) return;
    setRevokingId(null);
    setRevokeError(null);
  };

  const handleRevoke = async (key: ApiKeyMetadata) => {
    if (revokeBusyRef.current) return;
    revokeBusyRef.current = true;
    setRevokeBusy(true);
    setRevokeError(null);
    try {
      const result = await api<{ ok: boolean; apiKey: ApiKeyMetadata }>(`/auth/api-keys/${key.id}`, { method: 'DELETE' });
      const updated = result?.apiKey;
      if (updated) {
        setData((previous) => previous ? {
          ...previous,
          apiKeys: previous.apiKeys.map((item) => (item.id === updated.id ? updated : item)),
        } : previous);
      }
      setRevokingId(null);
      toast.success(`密钥“${key.name}”已撤销，使用该密钥的请求会立即失效。`, '密钥已撤销');
      refetch();
    } catch (err) {
      setRevokeError(errorMessage(err));
    } finally {
      revokeBusyRef.current = false;
      setRevokeBusy(false);
    }
  };

  if (!isAdmin) return null;

  return (
    <section className="api-keys-panel" aria-labelledby="api-keys-title">
      <header className="ak-head">
        <div className="ak-title">
          <span className="ak-icon" aria-hidden="true"><KeyRound size={18} /></span>
          <div>
            <h2 id="api-keys-title">API 密钥</h2>
            <p>供脚本和自动化调用 Vantage API。密钥只能由管理员在此创建和撤销；密钥本身不能管理账号安全或其他密钥。</p>
          </div>
        </div>
        <div className="ak-head-actions">
          {data && <span className="ak-count" title={`有效密钥上限 ${maxActive} 个`}>有效 {activeCount} / {maxActive}</span>}
          <button
            type="button"
            className="ak-btn secondary"
            onClick={refetch}
            disabled={refreshing || (loading && !data)}
          >
            <RefreshCw size={14} className={refreshing ? 'ak-spin' : undefined} aria-hidden="true" /> 刷新
          </button>
          <button
            type="button"
            className="ak-btn primary"
            onClick={openCreate}
            disabled={anyBusy || !data || createOpen}
          >
            <Plus size={15} aria-hidden="true" /> 创建密钥
          </button>
        </div>
      </header>

      <div className="ak-usage" role="note">
        <ShieldCheck size={15} aria-hidden="true" />
        <p>
          调用时在请求头携带 <code>Authorization: Bearer &lt;密钥&gt;</code> 或 <code>X-API-Key: &lt;密钥&gt;</code>。
          API 密钥不能访问账号安全、用户管理或密钥管理接口。
        </p>
      </div>

      {issued && (
        <div className="ak-reveal" role="status" aria-live="polite">
          <div className="ak-reveal-head">
            <CheckCircle2 size={18} aria-hidden="true" />
            <div>
              <strong>密钥“{issued.apiKey.name}”已创建（{permissionScopeLabel(issued.apiKey)}）</strong>
              <p>请立即复制并妥善保存。关闭后无法再次查看，只能撤销后重新创建。</p>
            </div>
          </div>
          <div className="ak-secret-box">
            <code className="ak-secret-value" aria-label="新 API 密钥">{issued.token}</code>
            <button type="button" className="ak-btn secondary ak-btn-sm" onClick={() => void copyToken()}>
              {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              {copied ? '已复制' : '复制密钥'}
            </button>
          </div>
          <div className="ak-reveal-actions">
            <button ref={dismissRef} type="button" className="ak-btn primary" onClick={dismissIssued}>
              <Check size={15} aria-hidden="true" /> 我已保存，关闭
            </button>
            <span className="ak-reveal-warning">
              <AlertTriangle size={13} aria-hidden="true" /> 密钥仅显示一次，请勿截图或分享。
            </span>
          </div>
        </div>
      )}

      {createOpen && (
        <form className="ak-create" onSubmit={(event) => void handleCreate(event)} noValidate>
          <div className="ak-create-title">
            <strong>创建 API 密钥</strong>
            <p>选择完全权限，或单独勾选需要的权限。</p>
          </div>
          <div className="ak-form-grid">
            <label className="ak-field" htmlFor="api-key-name">
              <span className="ak-label">密钥名称 <em>*</em></span>
              <input
                ref={nameInputRef}
                id="api-key-name"
                className="ak-input"
                type="text"
                name="apiKeyName"
                value={name}
                onChange={(event) => {
                  setName(event.target.value);
                  if (createError) setCreateError(null);
                }}
                onKeyDown={(event) => {
                  if (event.key === 'Escape' && !createBusy) {
                    event.preventDefault();
                    cancelCreate();
                  }
                }}
                placeholder="例如：备份脚本、监控采集"
                maxLength={KEY_NAME_MAX}
                autoComplete="off"
                spellCheck={false}
                disabled={createBusy}
                aria-invalid={Boolean(createError)}
                aria-describedby="api-key-name-hint"
              />
              <span className="ak-hint" id="api-key-name-hint">仅用于在列表中区分密钥，请勿填写密码或口令。</span>
            </label>
            <div className="ak-field">
              <span className="ak-label">访问范围</span>
              <label className="ak-perm-all">
                <input type="checkbox" checked={fullAccess} onChange={(event) => setFullAccess(event.target.checked)} disabled={createBusy} />
                <span><strong>完全权限</strong><small>可调用全部自动化接口，仍不可管理账号与密钥。</small></span>
              </label>
            </div>
          </div>
          {!fullAccess && (
            <div className="ak-perms">
              <div className="ak-perms-head">
                <span className="ak-label">权限</span>
                <div className="ak-perms-presets">
                  <button type="button" className="ak-btn secondary ak-btn-sm" onClick={() => setPermissions([...READ_ONLY_PERMISSIONS])} disabled={createBusy}>只读</button>
                  <button type="button" className="ak-btn secondary ak-btn-sm" onClick={() => setPermissions([...WRITE_PERMISSIONS])} disabled={createBusy}>读写</button>
                  <button type="button" className="ak-btn secondary ak-btn-sm" onClick={() => setPermissions([])} disabled={createBusy}>清空</button>
                </div>
              </div>
              <div className="ak-perm-grid">
                {PERMISSIONS.map((permission) => {
                  const meta = PERMISSION_META[permission];
                  return (
                    <label key={permission} className="ak-perm-item">
                      <input type="checkbox" checked={permissions.includes(permission)} onChange={(event) => togglePermission(permission, event.target.checked)} disabled={createBusy} />
                      <span><strong>{meta.label}</strong><small>{meta.description}</small></span>
                    </label>
                  );
                })}
              </div>
              <span className="ak-hint">未勾选写操作时仅只读；权限创建后不可修改，只能撤销后重建。</span>
            </div>
          )}
          {createError && (
            <div className="ak-alert is-danger" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <div>{createError}</div>
            </div>
          )}
          <div className="ak-actions">
            <button type="submit" className="ak-btn primary" disabled={createBusy}>
              {createBusy ? <LoaderCircle size={15} className="ak-spin" aria-hidden="true" /> : <Plus size={15} aria-hidden="true" />}
              {createBusy ? '正在创建…' : '创建密钥'}
            </button>
            <button type="button" className="ak-btn secondary" onClick={cancelCreate} disabled={createBusy}>取消</button>
          </div>
        </form>
      )}

      {error && data && (
        <div className="ak-alert is-warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <div>刷新失败，当前显示上次列表：{error}</div>
        </div>
      )}

      {loading && !data ? (
        <p className="ak-loading" role="status">
          <LoaderCircle size={15} className="ak-spin" aria-hidden="true" /> 正在读取 API 密钥…
        </p>
      ) : error && !data ? (
        <div className="ak-alert is-danger" role="alert">
          <AlertTriangle size={15} aria-hidden="true" />
          <div>
            <span>无法读取 API 密钥列表：{error}</span>
            <div className="ak-actions ak-retry">
              <button type="button" className="ak-btn secondary ak-btn-sm" onClick={refetch}>
                <RefreshCw size={14} aria-hidden="true" /> 重试
              </button>
            </div>
          </div>
        </div>
      ) : data ? (
        keys.length === 0 ? (
          <div className="ak-empty">
            <span className="ak-empty-icon" aria-hidden="true"><KeyRound size={18} /></span>
            <div>
              <strong>暂无 API 密钥</strong>
              <p>创建密钥后，脚本即可通过请求头调用 Vantage API；每个密钥只显示一次明文。</p>
            </div>
          </div>
        ) : (
          <ul className="ak-list" aria-label="API 密钥列表">
            {keys.map((item) => {
              const status = STATUS_META[item.status] ?? STATUS_META.active;
              const isRevoking = revokingId === item.id;
              return (
                <li key={item.id} className={`ak-row${item.status === 'revoked' ? ' is-revoked' : ''}`}>
                  <div className="ak-row-main">
                    <span className="ak-row-icon" aria-hidden="true"><KeyRound size={17} /></span>
                    <div className="ak-row-info">
                      <div className="ak-row-title">
                        <strong>{item.name}</strong>
                        <span className={`ak-tag is-${status.tone}`}>
                          <span className="ak-dot" aria-hidden="true" />
                          {status.label}
                        </span>
                        <span className="ak-tag">{permissionScopeLabel(item)}</span>
                      </div>
                      <dl className="ak-meta">
                        <div>
                          <dt>密钥前缀</dt>
                          <dd><code>{item.prefix}…</code></dd>
                        </div>
                        <div>
                          <dt>创建时间</dt>
                          <dd>{formatDateTime(item.createdAt, true)}</dd>
                        </div>
                        <div>
                          <dt>最近使用</dt>
                          <dd>{item.lastUsedAt ? formatDateTime(item.lastUsedAt, true) : '尚未使用'}</dd>
                        </div>
                        {item.expiresAt !== null && (
                          <div>
                            <dt>有效期至</dt>
                            <dd>{formatDateTime(item.expiresAt, true)}</dd>
                          </div>
                        )}
                        {item.revokedAt !== null && (
                          <div>
                            <dt>撤销时间</dt>
                            <dd>{formatDateTime(item.revokedAt, true)}</dd>
                          </div>
                        )}
                        <div>
                          <dt>权限</dt>
                          <dd>{permissionSummary(item)}</dd>
                        </div>
                      </dl>
                      {item.status === 'active' && !isRevoking && (
                        <div className="ak-actions">
                          <button
                            type="button"
                            className="ak-btn secondary ak-btn-sm ak-btn-danger-outline"
                            onClick={() => openRevoke(item)}
                            disabled={anyBusy || createOpen}
                            aria-label={`撤销 API 密钥 ${item.name}`}
                          >
                            <Trash2 size={14} aria-hidden="true" /> 撤销
                          </button>
                        </div>
                      )}
                      {isRevoking && (
                        <div className="ak-revoke" role="group" aria-label={`确认撤销 API 密钥 ${item.name}`}>
                          <div className="ak-alert is-danger" role="alert">
                            <AlertTriangle size={15} aria-hidden="true" />
                            <div>
                              <strong>撤销“{item.name}”？</strong>
                              <p>使用该密钥的脚本会立即无法通过验证，且无法恢复；需要继续使用时只能重新创建。</p>
                            </div>
                          </div>
                          {revokeError && (
                            <div className="ak-alert is-danger" role="alert">
                              <AlertTriangle size={15} aria-hidden="true" />
                              <div>{revokeError}</div>
                            </div>
                          )}
                          <div className="ak-actions">
                            <button
                              type="button"
                              className="ak-btn danger"
                              onClick={() => void handleRevoke(item)}
                              disabled={revokeBusy}
                            >
                              {revokeBusy ? <LoaderCircle size={15} className="ak-spin" aria-hidden="true" /> : <Trash2 size={15} aria-hidden="true" />}
                              {revokeBusy ? '正在撤销…' : '确认撤销'}
                            </button>
                            <button type="button" className="ak-btn secondary" onClick={cancelRevoke} disabled={revokeBusy}>取消</button>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )
      ) : null}
    </section>
  );
}
