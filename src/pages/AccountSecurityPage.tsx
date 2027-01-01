import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock3,
  Copy,
  Fingerprint,
  KeyRound,
  LifeBuoy,
  LoaderCircle,
  LockKeyhole,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  UserRound,
} from 'lucide-react';
import { api, ApiRequestError, errorMessage } from '../api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { useDocumentTitle } from '../components/AppShell';
import { RecoveryCodesPanel } from '../components/RecoveryCodesPanel';
import { PasskeyPanel } from '../components/PasskeyPanel';
import { ApiKeysPanel } from '../components/ApiKeysPanel';
import { ActiveSessionsPanel } from '../components/ActiveSessionsPanel';
import { AvatarBadge, AvatarPicker, type AvatarChange } from '../components/AvatarPicker';
import { QRCodeSVG } from 'qrcode.react';
import { formatCountdown, formatDateTime, roleLabel } from '../lib/format';
import type { IdentityMfaStatus } from '../lib/passkeys';
import type { MfaDisableResult, MfaEnableResult, MfaSetupResult, SessionUser } from '../../shared/types';
import '../styles/identity.css';

function groupSecret(secret: string): string {
  return (secret.match(/.{1,4}/g) ?? [secret]).join(' ');
}

export function AccountSecurityPage() {
  useDocumentTitle('账户安全');
  const { user, refreshUser } = useAuth();
  const toast = useToast();
  const { data: status, error: statusError, loading: statusLoading, refreshing: statusRefreshing, refetch, setData } = useApi<IdentityMfaStatus>('/auth/mfa');

  const [notice, setNotice] = useState<string | null>(null);
  // Raw enrollment secrets and recovery codes live only in component memory and are dropped on success, acknowledgement, expiry or unmount.
  const [setup, setSetup] = useState<MfaSetupResult | null>(null);
  const [setupBusy, setSetupBusy] = useState(false);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copied, setCopied] = useState<'secret' | 'uri' | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const clockOffsetRef = useRef(0);

  const [enableCode, setEnableCode] = useState('');
  const [enableBusy, setEnableBusy] = useState(false);
  const [enableError, setEnableError] = useState<string | null>(null);

  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');
  const [disableBusy, setDisableBusy] = useState(false);
  const [disableError, setDisableError] = useState<string | null>(null);

  const [profileName, setProfileName] = useState('');
  const [profileEmail, setProfileEmail] = useState('');
  const [avatarChange, setAvatarChange] = useState<AvatarChange>(null);
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);

  const setupBusyRef = useRef(false);
  const enableBusyRef = useRef(false);
  const disableBusyRef = useRef(false);
  const profileBusyRef = useRef(false);
  const enableInputRef = useRef<HTMLInputElement>(null);
  const copiedTimerRef = useRef<number | null>(null);

  const totpEnabled = Boolean(status?.totpEnabled);
  const passkeyCount = status?.passkeyCount ?? 0;
  const recoveryRemaining = status?.recoveryCodesRemaining ?? 0;
  const enrollmentRequired = Boolean(user?.mfaEnrollmentRequired);

  useEffect(() => {
    if (!setup) return;
    const tick = () => setNow(Date.now() + clockOffsetRef.current);
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [setup]);

  const setupRemaining = setup ? Math.max(0, setup.expiresAt - now) : 0;
  const setupExpired = Boolean(setup && setupRemaining <= 0);

  useEffect(() => {
    if (!setup || now < setup.expiresAt) return;
    setSetup(null);
    setEnableCode('');
    setEnableError(null);
    setSetupError('绑定密钥已过期，请重新生成。');
  }, [setup, now]);

  useEffect(
    () => () => {
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    },
    [],
  );

  useEffect(() => {
    setProfileName(user?.displayName ?? '');
    setProfileEmail(user?.email ?? '');
    setAvatarChange(null);
    setProfileError(null);
  }, [user?.id, user?.displayName, user?.email]);

  const profileDirty = Boolean(
    user && (
      profileName.trim() !== (user.displayName ?? '')
      || profileEmail.trim() !== (user.email ?? '')
      || avatarChange !== null
    ),
  );

  const handleProfileSave = async (event: FormEvent) => {
    event.preventDefault();
    if (!user || profileBusyRef.current) return;
    const name = profileName.trim();
    const mail = profileEmail.trim();
    if (!name) {
      setProfileError('请填写显示名称。');
      return;
    }
    if ([...name].length > 64) {
      setProfileError('显示名称不能超过 64 个字符。');
      return;
    }
    if (mail && (mail.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(mail))) {
      setProfileError('邮箱地址格式无效。');
      return;
    }
    const body: Record<string, unknown> = {};
    if (name !== (user.displayName ?? '')) body.displayName = name;
    if (mail !== (user.email ?? '')) body.email = mail;
    if (avatarChange?.kind === 'set') body.avatarDataUrl = avatarChange.dataUrl;
    else if (avatarChange?.kind === 'remove') body.avatarDataUrl = '';
    if (Object.keys(body).length === 0) return;
    profileBusyRef.current = true;
    setProfileBusy(true);
    setProfileError(null);
    try {
      const updated = await api<SessionUser>('/auth/profile', { method: 'PUT', body });
      setProfileName(updated.displayName);
      setProfileEmail(updated.email ?? '');
      setAvatarChange(null);
      await refreshUser().catch(() => undefined);
      toast.success('个人资料已保存。', '已保存');
    } catch (err) {
      setProfileError(errorMessage(err));
    } finally {
      profileBusyRef.current = false;
      setProfileBusy(false);
    }
  };

  const issueRecoveryCodes = (codes: string[], remaining = codes.length) => {
    if (!codes.length) return;
    setRecoveryCodes(codes);
    setData((previous) => previous ? {
      ...previous,
      recoveryCodesRemaining: remaining,
      mfaMethods: previous.mfaMethods?.includes('recovery') ? previous.mfaMethods : [...(previous.mfaMethods ?? []), 'recovery'],
    } : previous);
  };

  const acknowledgeRecoveryCodes = () => {
    setRecoveryCodes(null);
  };

  const syncIdentity = (options?: { mfaDisabled?: boolean }) => {
    if (options?.mfaDisabled) {
      setRecoveryCodes(null);
      setSetup(null);
      setEnableCode('');
      setEnableError(null);
      setSetupError(null);
    }
    refetch();
    void refreshUser().catch(() => undefined);
  };

  const copyText = async (text: string, kind: 'secret' | 'uri') => {
    let ok = false;
    try {
      if (window.isSecureContext && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch { ok = false; }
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
      } catch { ok = false; } finally { area.remove(); }
    }
    if (!ok) {
      toast.error('无法自动复制，请手动选择文本复制。', '复制失败');
      return;
    }
    setCopied(kind);
    if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    copiedTimerRef.current = window.setTimeout(() => setCopied((current) => (current === kind ? null : current)), 2200);
    toast.info(kind === 'secret' ? '绑定密钥已复制，请粘贴到身份验证器。' : '链接已复制，请勿分享。');
  };

  const startSetup = async () => {
    if (setupBusyRef.current || !status?.available || totpEnabled) return;
    setupBusyRef.current = true;
    setSetupBusy(true);
    setSetupError(null);
    setEnableError(null);
    setEnableCode('');
    setNotice(null);
    setCopied(null);
    try {
      const result = await api<MfaSetupResult>('/auth/mfa/setup', { method: 'POST' });
      clockOffsetRef.current = typeof result.serverNow === 'number' ? result.serverNow - Date.now() : 0;
      setNow(Date.now() + clockOffsetRef.current);
      setSetup(result);
      window.setTimeout(() => enableInputRef.current?.focus(), 80);
    } catch (err) {
      setSetup(null);
      setSetupError(errorMessage(err));
      if (err instanceof ApiRequestError && err.code === 'MFA_ALREADY_ENABLED') {
        setData((previous) => previous ? {
          ...previous,
          enabled: true,
          totpEnabled: true,
          mfaMethods: previous.mfaMethods?.includes('totp') ? previous.mfaMethods : [...(previous.mfaMethods ?? []), 'totp'],
        } : previous);
        void refreshUser().catch(() => undefined);
        refetch();
      }
    } finally {
      setupBusyRef.current = false;
      setSetupBusy(false);
    }
  };

  const handleEnable = async (event: FormEvent) => {
    event.preventDefault();
    if (enableBusyRef.current) return;
    if (!setup) {
      setEnableError('请先生成绑定密钥。');
      return;
    }
    if (Date.now() + clockOffsetRef.current >= setup.expiresAt) {
      setSetup(null);
      setEnableCode('');
      setEnableError(null);
      setSetupError('绑定密钥已过期，请重新生成。');
      return;
    }
    const code = enableCode.trim();
    if (!/^\d{6}$/.test(code)) {
      setEnableError('请输入 6 位动态码。');
      enableInputRef.current?.focus();
      return;
    }
    enableBusyRef.current = true;
    setEnableBusy(true);
    setEnableError(null);
    try {
      const result = await api<MfaEnableResult>('/auth/mfa/enable', { method: 'POST', body: { code } });
      setSetup(null);
      setEnableCode('');
      setEnableError(null);
      setSetupError(null);
      setDisablePassword('');
      setDisableCode('');
      setDisableError(null);
      setData((previous) => previous ? {
        ...previous,
        enabled: true,
        totpEnabled: true,
        mfaMethods: previous.mfaMethods?.includes('totp') ? previous.mfaMethods : [...(previous.mfaMethods ?? []), 'totp'],
      } : previous);
      if (result.recoveryCodes?.length) issueRecoveryCodes(result.recoveryCodes, result.recoveryCodes.length);
      setNotice(result.recoveryCodes?.length
        ? '双因素认证已启用，请立即离线保存恢复码；确认保存后将不再显示。'
        : '双因素认证已启用。');
      toast.success('双因素认证已启用，下次登录需动态码。', 'MFA 已启用');
      await refreshUser().catch(() => undefined);
      refetch();
    } catch (err) {
      setEnableCode('');
      if (err instanceof ApiRequestError && err.code === 'MFA_SETUP_EXPIRED') {
        setSetup(null);
        setSetupError('绑定密钥已过期或失效，请重新生成。');
      } else if (err instanceof ApiRequestError && err.code === 'MFA_ALREADY_ENABLED') {
        setSetup(null);
        setData((previous) => previous ? {
          ...previous,
          enabled: true,
          totpEnabled: true,
          mfaMethods: previous.mfaMethods?.includes('totp') ? previous.mfaMethods : [...(previous.mfaMethods ?? []), 'totp'],
        } : previous);
        setNotice('身份验证器（TOTP）已启用。');
        void refreshUser().catch(() => undefined);
        refetch();
      } else {
        setEnableError(errorMessage(err));
        window.setTimeout(() => enableInputRef.current?.focus(), 50);
      }
    } finally {
      enableBusyRef.current = false;
      setEnableBusy(false);
    }
  };

  const handleDisable = async (event: FormEvent) => {
    event.preventDefault();
    if (disableBusyRef.current) return;
    if (!disablePassword) {
      setDisableError('请输入当前账号密码。');
      return;
    }
    const code = disableCode.trim();
    if (!/^\d{6}$/.test(code)) {
      setDisableError('请输入 6 位动态码。');
      return;
    }
    disableBusyRef.current = true;
    setDisableBusy(true);
    setDisableError(null);
    setNotice(null);
    try {
      const result = await api<MfaDisableResult>('/auth/mfa/disable', { method: 'POST', body: { password: disablePassword, code } });
      const stillEnabled = result.enabled === true;
      setDisablePassword('');
      setDisableCode('');
      setDisableError(null);
      setSetup(null);
      setEnableCode('');
      setEnableError(null);
      setSetupError(null);
      setData((previous) => previous ? {
        ...previous,
        enabled: stillEnabled,
        totpEnabled: false,
        recoveryCodesRemaining: stillEnabled ? previous.recoveryCodesRemaining : 0,
        mfaMethods: (previous.mfaMethods ?? []).filter((method) => method !== 'totp' && (stillEnabled || method !== 'recovery')),
      } : previous);
      if (!stillEnabled) setRecoveryCodes(null);
      setNotice(stillEnabled
        ? '身份验证器已停用，通行密钥仍有效。'
        : '身份验证器已停用，恢复码已失效；当前会话保留，之后仅凭密码登录。');
      toast.success(stillEnabled ? '身份验证器已停用。' : '身份验证器已停用，当前会话保留。', stillEnabled ? 'TOTP 已停用' : 'MFA 已停用');
      await refreshUser().catch(() => undefined);
      refetch();
    } catch (err) {
      setDisableCode('');
      if (err instanceof ApiRequestError && err.code === 'MFA_NOT_ENABLED') {
        void refreshUser().catch(() => undefined);
        refetch();
      }
      setDisableError(errorMessage(err));
    } finally {
      disableBusyRef.current = false;
      setDisableBusy(false);
    }
  };

  const overallTone = status?.enabled ? 'is-success' : (status?.available || passkeyCount > 0) ? 'is-muted' : 'is-warning';

  return (
    <div className="page account-security-page identity-account">
      <header className="identity-page-head">
        <div className="identity-page-head-copy">
          <h1>账户安全</h1>
          <p>管理登录验证方式、通行密钥与恢复码。</p>
        </div>
        <div className="identity-page-actions">
          <button type="button" className="id-btn secondary" onClick={refetch} disabled={statusRefreshing || (statusLoading && !status)}>
            <RefreshCw size={15} className={statusRefreshing ? 'identity-spin' : undefined} aria-hidden="true" /> 刷新状态
          </button>
        </div>
      </header>

      {enrollmentRequired && (
        <div className="identity-enforcement" role="alert">
          <AlertTriangle size={20} aria-hidden="true" />
          <div>
            <strong>需要先绑定多因素认证</strong>
            <p>绑定身份验证器或通行密钥后方可使用受保护功能。</p>
          </div>
        </div>
      )}

      {notice && (
        <div className="identity-inline-alert is-success identity-operation-notice" role="status">
          <CheckCircle2 size={16} aria-hidden="true" />
          <div><strong>操作成功</strong><p>{notice}</p></div>
        </div>
      )}

      <div className="identity-account-grid">
        <aside className="identity-account-aside" aria-label="账号与认证方式概览">
          <section className="identity-panel identity-account-summary">
            <div className="identity-account-person">
              <AvatarBadge name={user?.displayName ?? user?.username ?? 'U'} url={user?.avatarUrl} className="identity-avatar" />
              <div className="identity-account-identity">
                <strong>{user?.displayName}</strong>
                <span>@{user?.username} · {user ? roleLabel(user.role) : ''}</span>
              </div>
            </div>
            {status && (
              <div className="identity-account-status">
                <span className={`identity-tag ${overallTone}`}>
                  <span className="identity-status-dot" aria-hidden="true" />
                  {status.enabled ? '已启用 MFA' : '未启用 MFA'}
                </span>
              </div>
            )}

            <div className="identity-overview">
              <h2 className="identity-overview-title">认证方式</h2>
              {status ? (
                <ul className="identity-method-list">
                  <li>
                    <span className="identity-method-icon" aria-hidden="true"><Smartphone size={16} /></span>
                    <div className="identity-method-copy">
                      <strong>身份验证器</strong>
                      <span>TOTP · 6 位动态码</span>
                    </div>
                    <span className={`identity-method-value ${totpEnabled ? 'is-on' : ''}`}>
                      {totpEnabled ? '已启用' : status.available ? '未启用' : '不可用'}
                    </span>
                  </li>
                  <li>
                    <span className="identity-method-icon" aria-hidden="true"><Fingerprint size={16} /></span>
                    <div className="identity-method-copy">
                      <strong>通行密钥</strong>
                      <span>WebAuthn / Passkeys</span>
                    </div>
                    <span className={`identity-method-value ${passkeyCount > 0 ? 'is-on' : ''}`}>{passkeyCount} 个</span>
                  </li>
                  <li>
                    <span className="identity-method-icon" aria-hidden="true"><LifeBuoy size={16} /></span>
                    <div className="identity-method-copy">
                      <strong>恢复码</strong>
                      <span>每枚仅可登录一次</span>
                    </div>
                    <span className={`identity-method-value ${recoveryRemaining === 0 ? 'is-warn' : 'is-on'}`}>剩余 {recoveryRemaining} 个</span>
                  </li>
                </ul>
              ) : statusLoading ? (
                <div className="identity-loading-row" role="status">
                  <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> 正在读取状态…
                </div>
              ) : (
                <p className="identity-overview-empty">暂无法读取认证方式状态。</p>
              )}
            </div>
            <p className="identity-account-policy">
              {enrollmentRequired
                ? '当前要求绑定多因素认证。'
                : '可自行启用多因素认证。'}
            </p>
          </section>
        </aside>

        <div className="identity-account-main">
          <section className="identity-panel identity-section account-profile-section" aria-labelledby="account-profile-title">
            <header className="identity-section-head">
              <div className="identity-section-title">
                <span className="identity-section-icon" aria-hidden="true"><UserRound size={18} /></span>
                <div>
                  <h2 id="account-profile-title">个人资料</h2>
                  <p>显示名称、邮箱与头像，保存后立即生效。</p>
                </div>
              </div>
            </header>
            {user && (
              <form id="account-profile-form" className="account-profile-form" onSubmit={(event) => void handleProfileSave(event)} noValidate>
                <AvatarPicker
                  name={profileName || user.username}
                  currentUrl={user.avatarUrl}
                  change={avatarChange}
                  onChange={(next) => { setAvatarChange(next); if (profileError) setProfileError(null); }}
                  disabled={profileBusy}
                />
                <div className="account-profile-fields">
                  <label className="id-field" htmlFor="profile-display-name">
                    <span className="id-field-label">显示名称 <em>*</em></span>
                    <input
                      id="profile-display-name"
                      className="id-input"
                      name="displayName"
                      value={profileName}
                      onChange={(event) => { setProfileName(event.target.value); if (profileError) setProfileError(null); }}
                      placeholder="例如 陈默"
                      maxLength={64}
                      autoComplete="name"
                      disabled={profileBusy}
                    />
                    <span className="id-field-hint">最长 64 个字符，会显示在控制台与审计记录中。</span>
                  </label>
                  <label className="id-field" htmlFor="profile-email">
                    <span className="id-field-label">邮箱 <span className="account-profile-optional">选填</span></span>
                    <input
                      id="profile-email"
                      className="id-input"
                      type="email"
                      name="email"
                      value={profileEmail}
                      onChange={(event) => { setProfileEmail(event.target.value); if (profileError) setProfileError(null); }}
                      placeholder="name@example.com"
                      maxLength={254}
                      autoComplete="email"
                      spellCheck={false}
                      disabled={profileBusy}
                    />
                    <span className="id-field-hint">仅用于资料展示，不用于登录或找回密码。</span>
                  </label>
                </div>
                {profileError && (
                  <div className="identity-inline-alert is-danger" role="alert">
                    <AlertTriangle size={15} aria-hidden="true" />
                    <div>{profileError}</div>
                  </div>
                )}
                <div className="identity-actions">
                  <button type="submit" className="id-btn primary" disabled={profileBusy || !profileDirty}>
                    {profileBusy ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <Check size={15} aria-hidden="true" />}
                    {profileBusy ? '正在保存…' : '保存资料'}
                  </button>
                </div>
              </form>
            )}
          </section>

          {statusLoading && !status && (
            <div className="identity-panel identity-status-placeholder" role="status">
              <div className="identity-loading-row">
                <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> 正在读取多因素认证状态…
              </div>
              <div className="identity-skeleton-line" />
              <div className="identity-skeleton-line is-short" />
            </div>
          )}
          {statusError && !status && (
            <div className="identity-panel identity-status-placeholder">
              <div className="identity-inline-alert is-danger" role="alert">
                <AlertTriangle size={16} aria-hidden="true" />
                <div className="identity-alert-content">
                  <span>无法读取多因素认证状态：{statusError}</span>
                  <button type="button" className="id-btn secondary id-btn-sm" onClick={refetch}>
                    <RefreshCw size={14} aria-hidden="true" /> 重试
                  </button>
                </div>
              </div>
            </div>
          )}
          {statusError && status && (
            <div className="identity-inline-alert is-warning" role="status">
              <AlertTriangle size={15} aria-hidden="true" />
              <div>刷新失败，当前显示上次状态：{statusError}</div>
            </div>
          )}

          {status && (
            <>
              <section className="identity-panel identity-section identity-totp-section" aria-labelledby="mfa-section-title">
                <header className="identity-section-head">
                  <div className="identity-section-title">
                    <span className="identity-section-icon" aria-hidden="true"><ShieldCheck size={18} /></span>
                    <div>
                      <h2 id="mfa-section-title">身份验证器（TOTP）</h2>
                      <p>每 30 秒生成一个 6 位动态码。</p>
                    </div>
                  </div>
                  <span className={`identity-tag ${totpEnabled ? 'is-success' : status.available ? 'is-muted' : 'is-warning'}`}>
                    <span className="identity-status-dot" aria-hidden="true" />
                    {totpEnabled ? '已启用' : status.available ? '未启用' : '不可用'}
                  </span>
                </header>

                {!status.available && (
                  <div className="identity-inline-alert is-warning" role="note">
                    <AlertTriangle size={15} aria-hidden="true" />
                    <div>
                      <strong>身份验证器服务不可用</strong>
                      <p>身份验证器服务暂不可用，请联系管理员。{totpEnabled ? '通行密钥与恢复码仍可使用。' : '可先添加通行密钥。'}</p>
                    </div>
                  </div>
                )}

                {totpEnabled ? (
                  <div className="identity-totp-enabled">
                    <div className="identity-state-success" role="status">
                      <CheckCircle2 size={18} aria-hidden="true" />
                      <div>
                        <strong>双因素认证已启用</strong>
                        <p>登录和高风险操作需验证动态码，同一动态码仅可使用一次。</p>
                      </div>
                    </div>
                    {status.available && (
                      <form id="mfa-disable-form" className="identity-totp-disable-form" onSubmit={(event) => void handleDisable(event)} noValidate>
                        <div className="identity-form-head">
                          <div className="identity-subtitle"><LockKeyhole size={14} aria-hidden="true" /> 停用身份验证器 <span className="identity-subtitle-note">需要验证当前密码与动态码</span></div>
                          <p>停用后当前会话保留。{passkeyCount > 0 ? '通行密钥仍启用多因素认证。' : '恢复码同时失效，之后仅凭密码登录。'}</p>
                        </div>
                        <div className="identity-form-grid">
                          <label className="id-field" htmlFor="mfa-disable-password">
                            <span className="id-field-label">当前密码 <em>*</em></span>
                            <input
                              id="mfa-disable-password"
                              className="id-input"
                              type="password"
                              name="current-password"
                              value={disablePassword}
                              onChange={(event) => {
                                setDisablePassword(event.target.value);
                                if (disableError) setDisableError(null);
                              }}
                              placeholder="输入当前登录密码"
                              maxLength={256}
                              autoComplete="current-password"
                              spellCheck={false}
                              disabled={disableBusy}
                            />
                          </label>
                          <label className="id-field" htmlFor="mfa-disable-code">
                            <span className="id-field-label">6 位动态验证码 <em>*</em></span>
                            <input
                              id="mfa-disable-code"
                              className="id-input id-mono identity-code-input"
                              type="text"
                              name="totp"
                              value={disableCode}
                              onChange={(event) => {
                                setDisableCode(event.target.value.replace(/\D/g, '').slice(0, 6));
                                if (disableError) setDisableError(null);
                              }}
                              placeholder="000000"
                              inputMode="numeric"
                              pattern="[0-9]*"
                              maxLength={6}
                              autoComplete="one-time-code"
                              spellCheck={false}
                              autoCorrect="off"
                              disabled={disableBusy}
                              aria-describedby="mfa-disable-code-hint"
                            />
                            <span className="id-field-hint" id="mfa-disable-code-hint">输入当前 6 位动态码。</span>
                          </label>
                        </div>
                        {disableError && (
                          <div className="identity-inline-alert is-danger" role="alert">
                            <AlertTriangle size={15} aria-hidden="true" />
                            <div>{disableError}</div>
                          </div>
                        )}
                        <div className="identity-actions">
                          <button type="submit" className="id-btn danger" disabled={disableBusy || !status.available}>
                            {disableBusy ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <ShieldAlert size={15} aria-hidden="true" />}
                            {disableBusy ? '正在停用…' : '停用 MFA'}
                          </button>
                        </div>
                      </form>
                    )}
                  </div>
                ) : status.available ? (
                  <div className="identity-totp-setup">
                    <div className="identity-setup-lead">
                      <div>
                        <strong>{status.enabled ? '添加身份验证器作为备用方式' : '绑定身份验证器'}</strong>
                        <p>
                          {status.enabled
                            ? '已启用多因素认证，可绑定 TOTP 作为备用方式。'
                            : '生成密钥并在身份验证器中添加，然后输入 6 位动态码。'}
                        </p>
                      </div>
                      <button type="button" className="id-btn primary" onClick={() => void startSetup()} disabled={setupBusy}>
                        {setupBusy ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <KeyRound size={15} aria-hidden="true" />}
                        {setupBusy ? '正在生成绑定密钥…' : '生成绑定密钥'}
                      </button>
                    </div>

                    <div className="identity-inline-alert is-info" role="note">
                      <ShieldAlert size={15} aria-hidden="true" />
                      <div><strong>启用后</strong> 登录和高风险操作需验证动态码。</div>
                    </div>

                    {setupError && (
                      <div className="identity-inline-alert is-danger" role="alert">
                        <AlertTriangle size={15} aria-hidden="true" />
                        <div><strong>无法开始或继续绑定</strong><p>{setupError}</p></div>
                      </div>
                    )}

                    {setup && (
                      <div className="identity-setup-steps">
                        <div className="identity-setup-step">
                          <span className="identity-step-index" aria-hidden="true">1</span>
                          <div className="identity-step-body">
                            <div className="identity-step-title">
                              <strong>在身份验证器中添加账号</strong>
                              <span className="identity-secret-timer" title={`有效至 ${formatDateTime(setup.expiresAt, true)}`}>
                                <Clock3 size={12} aria-hidden="true" /> 绑定密钥剩余有效时间 <code className="id-mono">{formatCountdown(setupRemaining)}</code>
                              </span>
                            </div>
                            <p>用身份验证器扫码，或手动输入绑定密钥。</p>
                            <div className="identity-totp-qr" aria-label="MFA TOTP 二维码">
                              <QRCodeSVG value={setup.otpauthUri} size={176} level="M" marginSize={2} />
                              <span>仅显示一次，请勿截图或分享</span>
                            </div>
                            <div className="identity-secret-box">
                              <div className="identity-secret-label">
                                <span>手动绑定密钥（Base32）</span>
                                <button type="button" className="id-btn secondary id-btn-sm" onClick={() => void copyText(setup.secret, 'secret')}>
                                  {copied === 'secret' ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                                  {copied === 'secret' ? '已复制' : '复制密钥'}
                                </button>
                              </div>
                              <code className="mfa-secret-value" aria-label="Base32 绑定密钥">{groupSecret(setup.secret)}</code>
                              <span className="id-field-hint">
                                账号名：<code className="id-mono">{user?.username}</code> · 签发方：Vantage · 算法：SHA-1 · 6 位 · 30 秒
                              </span>
                            </div>
                            <details className="identity-uri-details">
                              <summary>使用 otpauth 链接（可选）</summary>
                              <div className="identity-uri-row">
                                <code className="id-mono identity-uri-value">{setup.otpauthUri}</code>
                                <button type="button" className="id-btn secondary id-btn-sm" onClick={() => void copyText(setup.otpauthUri, 'uri')}>
                                  {copied === 'uri' ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                                  {copied === 'uri' ? '已复制' : '复制链接'}
                                </button>
                              </div>
                              <span className="id-field-hint">与绑定密钥同样敏感，请勿分享。</span>
                            </details>
                            <p className="identity-secret-warning">
                              <ShieldAlert size={13} aria-hidden="true" /> 密钥仅显示一次，请勿截图或转发。
                            </p>
                          </div>
                        </div>

                        <div className="identity-setup-step">
                          <span className="identity-step-index" aria-hidden="true">2</span>
                          <div className="identity-step-body">
                            <form id="mfa-enable-form" className="identity-totp-enable-form" onSubmit={(event) => void handleEnable(event)} noValidate>
                              <div className="identity-step-title"><strong>输入动态码完成验证</strong></div>
                              <p>输入当前 6 位动态码，首次绑定会同时生成恢复码。若提示无效，请校准手机时间或等待下一个动态码。</p>
                              <label className="id-field" htmlFor="mfa-setup-code">
                                <span className="id-field-label">6 位动态验证码 <em>*</em></span>
                                <input
                                  ref={enableInputRef}
                                  id="mfa-setup-code"
                                  className="id-input id-mono identity-code-input"
                                  type="text"
                                  name="totp"
                                  value={enableCode}
                                  onChange={(event) => {
                                    setEnableCode(event.target.value.replace(/\D/g, '').slice(0, 6));
                                    if (enableError) setEnableError(null);
                                  }}
                                  placeholder="000000"
                                  inputMode="numeric"
                                  pattern="[0-9]*"
                                  maxLength={6}
                                  autoComplete="one-time-code"
                                  spellCheck={false}
                                  autoCorrect="off"
                                  disabled={enableBusy || setupExpired}
                                  aria-describedby="mfa-setup-code-hint"
                                />
                                <span className="id-field-hint" id="mfa-setup-code-hint">每 30 秒刷新，每个动态码仅可使用一次。</span>
                              </label>
                              {enableError && (
                                <div className="identity-inline-alert is-danger" role="alert">
                                  <AlertTriangle size={15} aria-hidden="true" />
                                  <div>{enableError}</div>
                                </div>
                              )}
                              <div className="identity-actions">
                                <button type="submit" className="id-btn primary" disabled={enableBusy || setupExpired}>
                                  {enableBusy ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <ShieldCheck size={15} aria-hidden="true" />}
                                  {enableBusy ? '正在启用…' : '确认启用 MFA'}
                                </button>
                              </div>
                            </form>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                ) : null}
              </section>

              <RecoveryCodesPanel
                status={status}
                recoveryCodes={recoveryCodes}
                onIssued={issueRecoveryCodes}
                onAcknowledged={acknowledgeRecoveryCodes}
              />

              <PasskeyPanel
                totpEnabled={totpEnabled}
                passkeyCount={passkeyCount}
                onRecoveryCodesIssued={issueRecoveryCodes}
                onIdentityChanged={syncIdentity}
              />

              <ActiveSessionsPanel />

              <ApiKeysPanel />

              <section className="identity-panel identity-section identity-recovery-guide" aria-labelledby="mfa-recovery-title">
                <header className="identity-section-head">
                  <div className="identity-section-title">
                    <span className="identity-section-icon" aria-hidden="true"><LifeBuoy size={18} /></span>
                    <div>
                      <h2 id="mfa-recovery-title">恢复与重置</h2>
                    </div>
                  </div>
                </header>
                <ul className="identity-guide-list">
                  <li><strong>恢复码：</strong>登录页选“使用恢复码”，每枚仅一次，可在此重新生成。</li>
                  <li><strong>管理员重置：</strong>其他管理员在“用户与权限”重置 MFA，原认证与全部会话失效。</li>
                  <li><strong>无其他管理员：</strong>在服务器轮换管理员引导密码并重启。</li>
                </ul>
                {user?.role === 'admin' && (
                  <div className="identity-actions">
                    <Link to="/admin/users" className="id-btn secondary id-btn-sm">
                      <KeyRound size={14} aria-hidden="true" /> 前往用户与权限管理
                    </Link>
                  </div>
                )}
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
