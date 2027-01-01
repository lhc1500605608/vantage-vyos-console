import { useCallback, useEffect, useState } from 'react';
import { Clock3, KeyRound, Layers, Network, Palette, RotateCcw, Save } from 'lucide-react';
import { Badge, ErrorState, LoadingState, Notice, PageHeader, Spinner } from '../components/ui';
import { AppearanceDialog } from '../components/AppearanceDialog';
import { useDocumentTitle } from '../components/AppShell';
import { useAppearance } from '../context/AppearanceContext';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { api, errorMessage } from '../api';
import { cx } from '../lib/format';
import type { RegistryMode, SystemSettings, SystemSettingsUpdate } from '../../shared/types';
import '../styles/settings.css';

type Theme = 'light' | 'dark';

interface Draft {
  registryMode: RegistryMode;
  custom: string;
  httpProxy: string;
  httpsProxy: string;
  noProxy: string;
  username: string;
  password: string;
  clearCredentials: boolean;
}

const REGISTRY_OPTIONS: { value: RegistryMode; label: string; description: string }[] = [
  {
    value: 'official',
    label: 'Docker 官方',
    description: '不使用镜像加速，直接连接 Docker Hub。',
  },
  {
    value: 'mirror',
    label: '国内镜像',
    description: '通过 DaoCloud 公共镜像加速拉取 Docker Hub 镜像。',
  },
  {
    value: 'custom',
    label: '自定义源',
    description: '使用自建 pull-through cache 或其他可信镜像主机。',
  },
];

function emptyDraft(): Draft {
  return {
    registryMode: 'official',
    custom: '',
    httpProxy: '',
    httpsProxy: '',
    noProxy: '',
    username: '',
    password: '',
    clearCredentials: false,
  };
}

function draftFrom(settings: SystemSettings): Draft {
  return {
    registryMode: settings.registry.mode,
    custom: settings.registry.custom,
    httpProxy: settings.proxy.httpProxy,
    httpsProxy: settings.proxy.httpsProxy,
    noProxy: settings.proxy.noProxy,
    username: settings.proxy.username,
    password: '',
    clearCredentials: false,
  };
}

function currentTheme(): Theme {
  const attribute = document.documentElement.dataset.theme;
  if (attribute === 'dark' || attribute === 'light') return attribute;
  try {
    const stored = localStorage.getItem('vantage-theme');
    if (stored === 'dark' || stored === 'light') return stored;
  } catch {
    // Theme persistence is optional.
  }
  return 'light';
}

export function SettingsPage() {
  useDocumentTitle('系统设置');
  const { user, sessionPolicy, updateSessionPolicy } = useAuth();
  const { config: appearance, serverAvailable: appearanceAvailable } = useAppearance();
  const toast = useToast();
  const { data, error, loading, setData, refetch } = useApi<SystemSettings>('/settings/system');

  const [draft, setDraft] = useState<Draft>(emptyDraft);
  const [initialized, setInitialized] = useState(false);
  const [saving, setSaving] = useState(false);
  const [acking, setAcking] = useState(false);
  const [restartingPodman, setRestartingPodman] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const [theme, setTheme] = useState<Theme>(currentTheme);
  const [idleInput, setIdleInput] = useState<string>(() => String(sessionPolicy?.idleMinutes ?? 30));
  const [savingIdle, setSavingIdle] = useState(false);

  useEffect(() => {
    if (sessionPolicy) setIdleInput(String(sessionPolicy.idleMinutes));
  }, [sessionPolicy]);

  useEffect(() => {
    if (data && !initialized) {
      setDraft(draftFrom(data));
      setInitialized(true);
    }
  }, [data, initialized]);

  useEffect(() => {
    const root = document.documentElement;
    const syncTheme = () => {
      const next = root.dataset.theme;
      if (next === 'light' || next === 'dark') setTheme(next);
    };
    syncTheme();
    const observer = new MutationObserver(syncTheme);
    observer.observe(root, { attributes: true, attributeFilter: ['data-theme'] });
    return () => observer.disconnect();
  }, []);

  const handleThemeChange = useCallback((next: Theme) => {
    setTheme(next);
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('vantage-theme', next);
    } catch {
      // Theme persistence is optional.
    }
    // Keep the shell's topbar theme state in sync when the appearance dialog changes it.
    window.dispatchEvent(new CustomEvent<Theme>('vantage:theme-change', { detail: next }));
  }, []);

  const patch = useCallback((next: Partial<Draft>) => {
    setDraft((previous) => ({ ...previous, ...next }));
    setSaveError(null);
  }, []);

  const patchCredential = (field: 'username' | 'password', value: string) => {
    setDraft((previous) => ({ ...previous, [field]: value, clearCredentials: false }));
    setSaveError(null);
  };

  const toggleClearCredentials = () => {
    setDraft((previous) =>
      previous.clearCredentials
        ? { ...previous, clearCredentials: false, username: data?.proxy.username ?? '' }
        : { ...previous, username: '', password: '', clearCredentials: true },
    );
    setSaveError(null);
  };

  const canEdit = user?.role === 'admin';
  const hasProxy = draft.httpProxy.trim() !== '' || draft.httpsProxy.trim() !== '';
  const passwordConfigured = data?.proxy.passwordConfigured ?? false;
  const credentialsAvailable = data?.credentialsAvailable ?? false;
  const presetMirror = data?.registry.presetMirror || 'docker.m.daocloud.io';

  const customError =
    canEdit && draft.registryMode === 'custom' && draft.custom.trim() === ''
      ? '请填写自定义镜像源主机名。'
      : null;

  let credentialError: string | null = null;
  if (canEdit && hasProxy && !draft.clearCredentials) {
    const username = draft.username.trim();
    if (draft.password !== '' && username === '') {
      credentialError = '填写代理密码时请同时填写用户名。';
    } else if (username !== '' && draft.password === '') {
      if (!passwordConfigured) {
        credentialError = '填写代理用户名时请同时填写代理密码。';
      } else if (username !== data?.proxy.username) {
        credentialError = '修改代理用户名时请同时输入新密码。';
      }
    }
  }

  const effectiveRegistry =
    draft.registryMode === 'official'
      ? 'docker.io'
      : draft.registryMode === 'mirror'
        ? presetMirror
        : draft.custom.trim() || '未填写';

  const credentialDisabled =
    !canEdit || saving || !hasProxy || !credentialsAvailable || draft.clearCredentials;
  const canSave = canEdit && !saving && !customError && !credentialError;

  const resetDraft = () => {
    if (!data) return;
    setDraft(draftFrom(data));
    setSaveError(null);
  };

  const handleSave = async () => {
    if (!canSave) return;
    const payload: SystemSettingsUpdate = {
      registry: {
        mode: draft.registryMode,
        custom: draft.registryMode === 'custom' ? draft.custom.trim() : '',
      },
      proxy: {
        httpProxy: hasProxy ? draft.httpProxy.trim() : '',
        httpsProxy: hasProxy ? draft.httpsProxy.trim() : '',
        noProxy: hasProxy ? draft.noProxy.trim() : '',
        username: hasProxy ? draft.username.trim() : '',
        password: hasProxy ? draft.password : '',
        clearCredentials: hasProxy ? draft.clearCredentials : false,
      },
    };
    setSaving(true);
    setSaveError(null);
    try {
      const saved = await api<SystemSettings>('/settings/system', { method: 'PUT', body: payload });
      setData(saved);
      setDraft(draftFrom(saved));
      toast.success(saved.restartRequired ? '已保存，重启 Podman 服务后生效。' : '系统设置已保存。');
    } catch (saveFailure) {
      setSaveError(errorMessage(saveFailure));
    } finally {
      setSaving(false);
    }
  };

  const handleAckRestart = async () => {
    if (!canEdit || acking) return;
    setAcking(true);
    try {
      const acked = await api<SystemSettings>('/settings/system/proxy/ack', { method: 'POST' });
      setData(acked);
      toast.success('已清除重启提示。');
    } catch (ackFailure) {
      toast.error(errorMessage(ackFailure), '操作失败');
    } finally {
      setAcking(false);
    }
  };

  const parsedIdle = Number(idleInput.trim());
  const idleValid = idleInput.trim() !== '' && Number.isInteger(parsedIdle) && parsedIdle >= 0 && parsedIdle <= 1440;
  const currentIdle = sessionPolicy?.idleMinutes ?? 30;
  const idleDirty = idleValid && parsedIdle !== currentIdle;

  const handleSaveIdle = async (nextMinutes?: number) => {
    if (!canEdit || savingIdle) return;
    const target = nextMinutes !== undefined ? nextMinutes : parsedIdle;
    if (!Number.isInteger(target) || target < 0 || target > 1440) return;
    setSavingIdle(true);
    try {
      const updated = await updateSessionPolicy(target);
      setIdleInput(String(updated.idleMinutes));
      toast.success(updated.idleMinutes === 0 ? '已关闭空闲自动退出。' : `已设置空闲 ${updated.idleMinutes} 分钟后自动退出。`);
    } catch (idleErr) {
      toast.error(errorMessage(idleErr), '保存失败');
    } finally {
      setSavingIdle(false);
    }
  };

  const handleRestartPodman = async () => {
    setRestartingPodman(true);
    try {
      const saved = await api<SystemSettings>('/settings/system/podman/restart', { method: 'POST', body: {} });
      setData(saved);
      toast.success('Podman 服务已重启，镜像源与代理配置已生效。');
    } catch (err) {
      toast.error(errorMessage(err), '重启 Podman 失败');
    } finally {
      setRestartingPodman(false);
    }
  };

  return (
    <div className="page settings-page">
      <PageHeader
        title="系统设置"
        description="外观、会话安全、镜像源与代理。"
      />

      {loading && !data && <LoadingState label="正在读取系统设置…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <div className="settings-stack">
          {!canEdit && (
            <Notice tone="info">当前账号为只读访问，仅管理员可修改系统设置与外观。</Notice>
          )}
          {error && <Notice tone="danger" title="刷新失败">{error}</Notice>}
          {data.restartRequired && (
            <Notice
              tone="warning"
              title="Podman 服务待重启"
              action={
                canEdit ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => void handleRestartPodman()}
                      disabled={restartingPodman || acking}
                    >
                      {restartingPodman ? <Spinner size={14} /> : null}
                      {restartingPodman ? '正在重启…' : '立即重启 Podman'}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => void handleAckRestart()}
                      disabled={acking || restartingPodman}
                    >
                      {acking ? <Spinner size={14} /> : null}
                      {acking ? '正在确认…' : '已手动重启'}
                    </button>
                  </div>
                ) : undefined
              }
            >
              已保存，重启 Podman 服务后生效（<code>vantage-podman.service</code>）。
            </Notice>
          )}
          {saveError && <Notice tone="danger" title="保存失败">{saveError}</Notice>}

          <section className="card settings-card settings-appearance-card" aria-labelledby="settings-appearance-title">
            <div className="settings-appearance-row">
              <span className="settings-card-icon" aria-hidden="true"><Palette size={18} /></span>
              <div className="settings-appearance-copy">
                <h2 id="settings-appearance-title">外观</h2>
                  <div className="settings-badges">
                  <Badge tone={appearance.primaryColor ? 'info' : 'neutral'}>
                    {appearance.primaryColor ? '自定义主题色' : '默认主题色'}
                  </Badge>
                  {(appearance.pageBackground || appearance.loginWallpaper) && (
                    <Badge tone="neutral">已设置背景</Badge>
                  )}
                  <Badge tone="neutral">{theme === 'dark' ? '深色模式' : '浅色模式'}</Badge>
                  {!appearanceAvailable && <Badge tone="warning">外观服务不可用</Badge>}
                </div>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm settings-appearance-button"
                onClick={() => setAppearanceOpen(true)}
              >
                <Palette size={14} aria-hidden="true" />
                {canEdit ? '打开外观设置' : '查看外观'}
              </button>
            </div>
          </section>

          {sessionPolicy && (
            <section className="card settings-card settings-session-card" aria-labelledby="settings-session-title">
              <div className="settings-appearance-row">
                <span className="settings-card-icon" aria-hidden="true"><Clock3 size={18} /></span>
                <div className="settings-appearance-copy">
                  <h2 id="settings-session-title">登录空闲超时</h2>
                  <div className="settings-badges">
                    <Badge tone={currentIdle > 0 ? 'success' : 'warning'} dot>
                      {currentIdle > 0 ? `空闲 ${currentIdle} 分钟自动退出` : '空闲自动退出已关闭'}
                    </Badge>
                    <Badge tone="neutral">最大会话有效期 {sessionPolicy.ttlHours} 小时</Badge>
                  </div>
                </div>
                {canEdit && (
                  <div className="settings-session-controls">
                    <div className="settings-session-presets" role="group" aria-label="空闲超时预设">
                      {[
                        { label: '15 分钟', value: 15 },
                        { label: '30 分钟', value: 30 },
                        { label: '1 小时', value: 60 },
                        { label: '4 小时', value: 240 },
                        { label: '关闭', value: 0 },
                      ].map((preset) => (
                        <button
                          key={preset.value}
                          type="button"
                          className={cx('settings-session-chip', currentIdle === preset.value && !idleDirty && 'is-active')}
                          onClick={() => {
                            setIdleInput(String(preset.value));
                            if (preset.value !== currentIdle) void handleSaveIdle(preset.value);
                          }}
                          disabled={savingIdle}
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                    <div className="settings-session-custom">
                      <input
                        className="input mono settings-idle-input"
                        type="number"
                        min={0}
                        max={1440}
                        step={1}
                        value={idleInput}
                        onChange={(event) => setIdleInput(event.target.value)}
                        aria-label="自定义空闲超时分钟数"
                        aria-invalid={!idleValid}
                        disabled={savingIdle}
                      />
                      <span className="settings-idle-unit">分钟</span>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => void handleSaveIdle()}
                        disabled={savingIdle || !idleDirty}
                      >
                        {savingIdle ? <Spinner size={14} /> : <Save size={14} aria-hidden="true" />}
                        保存
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </section>
          )}

          <div className="settings-grid">
            <section className="card settings-card" aria-labelledby="settings-registry-title">
              <div className="settings-card-head">
                <span className="settings-card-icon" aria-hidden="true"><Layers size={18} /></span>
                <div>
                  <h2 id="settings-registry-title">容器镜像源</h2>
                    </div>
              </div>

              <div className="settings-radio-group" role="radiogroup" aria-label="镜像源模式">
                {REGISTRY_OPTIONS.map((option) => {
                  const active = draft.registryMode === option.value;
                  const code =
                    option.value === 'official'
                      ? 'docker.io'
                      : option.value === 'mirror'
                        ? presetMirror
                        : '自建 / 第三方';
                  return (
                    <label
                      key={option.value}
                      className={cx('settings-radio-card', active && 'is-active', !canEdit && 'is-readonly')}
                    >
                      <input
                        type="radio"
                        className="settings-radio-input"
                        name="settings-registry-mode"
                        value={option.value}
                        checked={active}
                        onChange={() => patch({ registryMode: option.value })}
                        disabled={!canEdit || saving}
                      />
                      <span className="settings-radio-dot" aria-hidden="true" />
                      <span className="settings-radio-copy">
                        <span className="settings-radio-title">
                          <span>{option.label}</span>
                          <code>{code}</code>
                        </span>
                        <span className="settings-radio-desc">{option.description}</span>
                      </span>
                    </label>
                  );
                })}
              </div>

              {draft.registryMode === 'custom' && (
                <div className="field settings-custom-field">
                  <label className="field-label" htmlFor="settings-custom-registry">自定义镜像主机</label>
                  <input
                    id="settings-custom-registry"
                    className="input"
                    type="text"
                    inputMode="url"
                    value={draft.custom}
                    onChange={(event) => patch({ custom: event.target.value })}
                    placeholder="mirror.example.com:5000"
                    spellCheck={false}
                    autoComplete="off"
                    disabled={!canEdit || saving}
                    aria-invalid={Boolean(customError)}
                  />
                  <p className={cx('field-hint', customError && 'settings-field-error')}>
                    {customError ?? '仅填写主机名和可选端口，无需 https://，不要包含路径或凭据。'}
                  </p>
                </div>
              )}

              <div className="settings-summary-row">
                <span>当前来源</span>
                <strong className="mono">{effectiveRegistry}</strong>
              </div>
              <p className="settings-footnote">
                Docker 商店搜索优先使用 Docker Hub，连接失败时自动改用国内目录；镜像源只影响拉取。
              </p>
            </section>

            <section className="card settings-card" aria-labelledby="settings-proxy-title">
              <div className="settings-card-head">
                <span className="settings-card-icon" aria-hidden="true"><Network size={18} /></span>
                <div>
                  <h2 id="settings-proxy-title">容器镜像代理</h2>
                    </div>
              </div>

              <div className="settings-fields-grid">
                <div className="field">
                  <label className="field-label" htmlFor="settings-http-proxy">HTTP 代理</label>
                  <input
                    id="settings-http-proxy"
                    className="input"
                    type="text"
                    inputMode="url"
                    value={draft.httpProxy}
                    onChange={(event) => patch({ httpProxy: event.target.value })}
                    placeholder="http://proxy.example.com:8080"
                    spellCheck={false}
                    autoComplete="off"
                    disabled={!canEdit || saving}
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="settings-https-proxy">HTTPS 代理</label>
                  <input
                    id="settings-https-proxy"
                    className="input"
                    type="text"
                    inputMode="url"
                    value={draft.httpsProxy}
                    onChange={(event) => patch({ httpsProxy: event.target.value })}
                    placeholder="http://proxy.example.com:8080"
                    spellCheck={false}
                    autoComplete="off"
                    disabled={!canEdit || saving}
                  />
                </div>
              </div>
              <p className="field-hint settings-proxy-hint">
                支持 http://、https://、socks5://，不要内嵌账号密码。HTTPS 代理留空时通常沿用 HTTP 代理。
              </p>

              <div className="field settings-noproxy-field">
                <label className="field-label" htmlFor="settings-no-proxy">不代理地址（NO_PROXY）</label>
                <input
                  id="settings-no-proxy"
                  className="input"
                  type="text"
                  value={draft.noProxy}
                  onChange={(event) => patch({ noProxy: event.target.value })}
                  placeholder="localhost,127.0.0.1,.local,10.0.0.0/8"
                  spellCheck={false}
                  autoComplete="off"
                  disabled={!canEdit || saving}
                />
                <p className="field-hint">逗号分隔的主机名、IP、CIDR 或域名后缀。</p>
              </div>

              <div className="settings-credential-box">
                <div className="settings-credential-head">
                  <span className="settings-credential-title">
                    <KeyRound size={15} aria-hidden="true" />
                    代理凭据
                    <Badge tone={passwordConfigured ? 'success' : 'neutral'}>
                      {passwordConfigured ? '已配置密码' : '未配置'}
                    </Badge>
                  </span>
                  {canEdit && (passwordConfigured || draft.username !== '' || draft.clearCredentials) && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={toggleClearCredentials}
                      disabled={saving}
                    >
                      {draft.clearCredentials ? '取消清除' : '清除凭据'}
                    </button>
                  )}
                </div>
                <div className="settings-fields-grid">
                  <div className="field">
                    <label className="field-label" htmlFor="settings-proxy-username">用户名</label>
                    <input
                      id="settings-proxy-username"
                      className="input"
                      type="text"
                      value={draft.username}
                      onChange={(event) => patchCredential('username', event.target.value)}
                      placeholder="可选"
                      spellCheck={false}
                      autoComplete="off"
                      disabled={credentialDisabled}
                    />
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="settings-proxy-password">密码</label>
                    <input
                      id="settings-proxy-password"
                      className="input"
                      type="password"
                      value={draft.password}
                      onChange={(event) => patchCredential('password', event.target.value)}
                      placeholder={
                        draft.clearCredentials
                          ? '保存后清除'
                          : passwordConfigured
                            ? '已保存，留空保持不变'
                            : '可选'
                      }
                      autoComplete="new-password"
                      disabled={credentialDisabled}
                    />
                  </div>
                </div>
                {!credentialsAvailable ? (
                  <p className="settings-field-warning">
                    当前服务未配置有效的 VANTAGE_DATA_KEY，无法新增或修改代理凭据；仅填写代理地址仍可保存。如需移除旧凭据，可使用“清除凭据”。
                  </p>
                ) : (
                  <p className="field-hint">
                    密码使用 VANTAGE_DATA_KEY 加密保存，接口不会回显。
                    {passwordConfigured
                      ? '留空密码将保持已保存的凭据；修改用户名时需同时输入新密码。'
                      : '保存后仅显示是否已配置。'}
                  </p>
                )}
                {!hasProxy && passwordConfigured && (
                  <p className="settings-field-warning">未填写代理地址，保存后将同时清除已保存的代理凭据。</p>
                )}
                {draft.clearCredentials && (
                  <p className="settings-field-warning">保存后将清除已保存的代理用户名和密码。</p>
                )}
                {hasProxy && passwordConfigured && !draft.clearCredentials && draft.username.trim() === '' && (
                  <p className="settings-field-warning">清空用户名并保存将移除已保存的代理凭据。</p>
                )}
                {credentialError && (
                  <p className="settings-field-error" role="alert">{credentialError}</p>
                )}
              </div>
            </section>
          </div>

          {canEdit && (
            <div className="settings-actions">
              <div className="settings-actions-buttons">
                <button type="button" className="btn btn-secondary" onClick={resetDraft} disabled={saving}>
                  <RotateCcw size={15} aria-hidden="true" />
                  重置
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void handleSave()}
                  disabled={!canSave}
                >
                  {saving ? <Spinner size={15} /> : <Save size={15} aria-hidden="true" />}
                  {saving ? '正在保存…' : '保存设置'}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {appearanceOpen && (
        <AppearanceDialog theme={theme} onThemeChange={handleThemeChange} onClose={() => setAppearanceOpen(false)} />
      )}
    </div>
  );
}
