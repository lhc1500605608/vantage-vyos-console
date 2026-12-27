import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  Check,
  CheckCircle2,
  Clock3,
  Copy,
  KeyRound,
  LifeBuoy,
  LockKeyhole,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Badge, ErrorState, LoadingState, Notice, PageHeader, Spinner } from '../components/ui';
import { api, ApiRequestError, errorMessage } from '../api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { useDocumentTitle } from '../components/AppShell';
import { formatCountdown, formatDateTime, initials, roleLabel } from '../lib/format';
import type { MfaDisableResult, MfaEnableResult, MfaSetupResult, MfaStatus } from '../../shared/types';

function groupSecret(secret: string): string {
  return (secret.match(/.{1,4}/g) ?? [secret]).join(' ');
}

export function AccountSecurityPage() {
  useDocumentTitle('账户安全');
  const { user, refreshUser } = useAuth();
  const toast = useToast();
  const { data: status, error: statusError, loading: statusLoading, refreshing: statusRefreshing, refetch, setData } = useApi<MfaStatus>('/auth/mfa');

  const [notice, setNotice] = useState<string | null>(null);
  // The raw enrollment secret lives only in component state and is dropped on success, expiry or unmount.
  const [setup, setSetup] = useState<MfaSetupResult | null>(null);
  const [setupBusy, setSetupBusy] = useState(false);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [copied, setCopied] = useState<'secret' | 'uri' | null>(null);
  const [now, setNow] = useState(() => Date.now());

  const [enableCode, setEnableCode] = useState('');
  const [enableBusy, setEnableBusy] = useState(false);
  const [enableError, setEnableError] = useState<string | null>(null);

  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');
  const [disableBusy, setDisableBusy] = useState(false);
  const [disableError, setDisableError] = useState<string | null>(null);

  const setupBusyRef = useRef(false);
  const enableBusyRef = useRef(false);
  const disableBusyRef = useRef(false);
  const enableInputRef = useRef<HTMLInputElement>(null);
  const copiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (!setup) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [setup]);

  const setupRemaining = setup ? Math.max(0, setup.expiresAt - now) : 0;
  const setupExpired = Boolean(setup && setupRemaining <= 0);

  useEffect(() => {
    if (!setup || now < setup.expiresAt) return;
    setSetup(null);
    setEnableCode('');
    setEnableError(null);
    setSetupError('绑定密钥已过期，请重新生成绑定密钥。');
  }, [setup, now]);

  useEffect(
    () => () => {
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    },
    [],
  );

  const copyText = async (text: string, kind: 'secret' | 'uri') => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(text);
      setCopied(kind);
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => setCopied((current) => (current === kind ? null : current)), 2200);
      toast.info(kind === 'secret' ? '绑定密钥已复制，请立即粘贴到身份验证器，勿留存于不安全位置。' : 'otpauth 链接已复制，请勿分享给他人。');
    } catch {
      toast.error('无法访问剪贴板，请手动选择并复制。', '复制失败');
    }
  };

  const startSetup = async () => {
    if (setupBusyRef.current || !status?.available || status.enabled) return;
    setupBusyRef.current = true;
    setSetupBusy(true);
    setSetupError(null);
    setEnableError(null);
    setEnableCode('');
    setNotice(null);
    setCopied(null);
    try {
      const result = await api<MfaSetupResult>('/auth/mfa/setup', { method: 'POST' });
      setNow(Date.now());
      setSetup(result);
      window.setTimeout(() => enableInputRef.current?.focus(), 80);
    } catch (err) {
      setSetup(null);
      setSetupError(errorMessage(err));
      if (err instanceof ApiRequestError && err.code === 'MFA_ALREADY_ENABLED') {
        setData((previous) => (previous ? { ...previous, enabled: true } : previous));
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
    if (Date.now() >= setup.expiresAt) {
      setSetup(null);
      setEnableCode('');
      setEnableError(null);
      setSetupError('绑定密钥已过期，请重新生成绑定密钥。');
      return;
    }
    const code = enableCode.trim();
    if (!/^\d{6}$/.test(code)) {
      setEnableError('请输入身份验证器中为 Vantage 生成的 6 位数字动态码。');
      enableInputRef.current?.focus();
      return;
    }
    enableBusyRef.current = true;
    setEnableBusy(true);
    setEnableError(null);
    try {
      await api<MfaEnableResult>('/auth/mfa/enable', { method: 'POST', body: { code } });
      setSetup(null);
      setEnableCode('');
      setEnableError(null);
      setSetupError(null);
      setDisablePassword('');
      setDisableCode('');
      setDisableError(null);
      setData((previous) => (previous ? { ...previous, enabled: true } : previous));
      setNotice('双因素认证已启用。下次登录时输入密码后还需输入身份验证器动态码；应用暂存的高风险变更时也会再次要求当期动态码。');
      toast.success('双因素认证已启用，下次登录及高风险操作需要动态码。', 'MFA 已启用');
      await refreshUser().catch(() => undefined);
      refetch();
    } catch (err) {
      setEnableCode('');
      if (err instanceof ApiRequestError && err.code === 'MFA_SETUP_EXPIRED') {
        setSetup(null);
        setSetupError('绑定密钥已过期或已失效，请重新生成绑定密钥。');
      } else if (err instanceof ApiRequestError && err.code === 'MFA_ALREADY_ENABLED') {
        setSetup(null);
        setData((previous) => (previous ? { ...previous, enabled: true } : previous));
        setNotice('双因素认证已启用。');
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
      setDisableError('请输入身份验证器中的 6 位数字动态码。');
      return;
    }
    disableBusyRef.current = true;
    setDisableBusy(true);
    setDisableError(null);
    setNotice(null);
    try {
      await api<MfaDisableResult>('/auth/mfa/disable', { method: 'POST', body: { password: disablePassword, code } });
      setDisablePassword('');
      setDisableCode('');
      setDisableError(null);
      setSetup(null);
      setEnableCode('');
      setEnableError(null);
      setSetupError(null);
      setData((previous) => (previous ? { ...previous, enabled: false } : previous));
      setNotice('双因素认证已停用，当前会话保持不变。下次登录仅需用户名与密码；如需重新启用，请重新生成绑定密钥。');
      toast.success('双因素认证已停用，当前会话保留。', 'MFA 已停用');
      await refreshUser().catch(() => undefined);
      refetch();
    } catch (err) {
      setDisableCode('');
      if (err instanceof ApiRequestError && err.code === 'MFA_NOT_ENABLED') {
        setSetup(null);
        setData((previous) => (previous ? { ...previous, enabled: false } : previous));
        void refreshUser().catch(() => undefined);
        refetch();
      }
      setDisableError(errorMessage(err));
    } finally {
      disableBusyRef.current = false;
      setDisableBusy(false);
    }
  };

  const statusTone = status ? (status.enabled ? 'success' : status.available ? 'neutral' : 'warning') : 'neutral';

  return (
    <div className="page account-security-page">
      <PageHeader
        eyebrow={<><ShieldCheck size={13} /> ACCOUNT SECURITY · TOTP MFA</>}
        title="账户安全"
        description="管理当前账号的多因素认证（MFA）。启用基于时间的一次性动态码（TOTP）后，登录以及应用暂存的高风险配置变更都需要额外输入身份验证器中显示的 6 位动态码。"
        actions={
          <button type="button" className="btn btn-secondary" onClick={refetch} disabled={statusRefreshing || (statusLoading && !status)}>
            <RefreshCw size={15} className={statusRefreshing ? 'spin' : undefined} /> 刷新状态
          </button>
        }
      />

      {notice && (
        <Notice tone="success" compact title="操作成功">
          {notice}
        </Notice>
      )}

      <section className="card account-security-card security-identity" aria-label="当前账号">
        <span className="account-security-avatar" aria-hidden="true">{initials(user?.displayName ?? user?.username ?? 'U')}</span>
        <div className="account-security-identity">
          <strong>{user?.displayName}</strong>
          <span className="mono">@{user?.username} · {user ? roleLabel(user.role) : ''}</span>
        </div>
        {status && (
          <Badge tone={statusTone} dot>
            {status.enabled ? '已启用 MFA' : status.available ? '未启用 MFA' : 'MFA 不可用'}
          </Badge>
        )}
      </section>

      {statusLoading && !status && <LoadingState label="正在读取多因素认证状态…" rows={2} />}
      {statusError && !status && <ErrorState message={statusError} onRetry={refetch} />}
      {statusError && status && (
        <Notice tone="warning" compact title="刷新 MFA 状态失败">
          {statusError} 当前显示的是上次读取的数据，可稍后点击“刷新状态”重试。
        </Notice>
      )}

      {status && (
        <>
          {!status.available && (
            <Notice tone="warning" title="多因素认证当前不可用">
              管理员尚未在服务端配置有效的数据加密密钥 <code>VANTAGE_DATA_KEY</code>，因此无法加密保存或校验 TOTP 绑定密钥。请联系管理员配置 <code>VANTAGE_DATA_KEY</code> 并重启 Vantage 服务后，再刷新本页启用多因素认证。
            </Notice>
          )}

          <section className="card account-security-card mfa-card" aria-labelledby="mfa-section-title">
            <header className="mfa-card-head">
              <span className="mfa-card-icon" aria-hidden="true"><ShieldCheck size={19} /></span>
              <div className="mfa-card-title">
                <h2 id="mfa-section-title">双因素认证</h2>
                <p>基于时间的一次性密码（TOTP），每 30 秒生成一个新的 6 位动态码，兼容 Google Authenticator、Microsoft Authenticator、1Password、Bitwarden 等身份验证器应用。</p>
              </div>
              <Badge tone={status.enabled ? 'success' : status.available ? 'neutral' : 'warning'} dot>
                {status.enabled ? '已启用' : status.available ? '未启用' : '不可用'}
              </Badge>
            </header>

            {status.enabled ? (
              <div className="mfa-enabled-panel">
                <div className="mfa-status-success" role="status">
                  <CheckCircle2 size={19} aria-hidden="true" />
                  <div>
                    <strong>双因素认证已启用</strong>
                    <p>下次登录时，输入密码后还需输入身份验证器中为 Vantage 生成的 6 位动态码。应用暂存的高风险变更时也会再次要求输入当期动态码（同一动态码仅可使用一次）；确认保留或放弃更改无需重复验证。</p>
                  </div>
                </div>
                {status.available && (
                  <form id="mfa-disable-form" className="form-stack mfa-disable-form" onSubmit={(event) => void handleDisable(event)} noValidate>
                    <div className="form-section-label">
                      <LockKeyhole size={14} /> 停用双因素认证 <span>需要验证当前密码与动态码</span>
                    </div>
                    <p className="mfa-form-lead">停用后当前会话保持登录，之后仅凭密码即可登录控制台。为确认是账号本人操作，请输入当前账号密码与身份验证器中的 6 位动态码。</p>
                    <div className="form-grid">
                      <label className="field">
                        <span className="field-label">当前密码 <em>*</em></span>
                        <input
                          id="mfa-disable-password"
                          className="input"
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
                      <label className="field">
                        <span className="field-label">6 位动态验证码 <em>*</em></span>
                        <input
                          id="mfa-disable-code"
                          className="input mono mfa-code-input"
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
                        <span className="field-hint" id="mfa-disable-code-hint">输入身份验证器中当前显示的 6 位动态码；每个动态码仅可使用一次。</span>
                      </label>
                    </div>
                    {disableError && <Notice tone="danger" compact>{disableError}</Notice>}
                    <div className="mfa-form-actions">
                      <button type="submit" className="btn btn-danger" disabled={disableBusy || !status.available}>
                        {disableBusy ? <Spinner size={15} /> : <ShieldAlert size={15} />}
                        {disableBusy ? '正在停用…' : '停用 MFA'}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            ) : status.available ? (
              <div className="mfa-setup-panel">
                <div className="mfa-setup-lead">
                  <div>
                    <strong>绑定身份验证器</strong>
                    <p>点击“生成绑定密钥”获取一次性显示的 Base32 密钥，将其添加到身份验证器应用，再输入应用生成的 6 位动态码完成启用。</p>
                  </div>
                  <button type="button" className="btn btn-primary" onClick={() => void startSetup()} disabled={setupBusy}>
                    {setupBusy ? <Spinner size={15} /> : <KeyRound size={15} />}
                    {setupBusy ? '正在生成绑定密钥…' : '生成绑定密钥'}
                  </button>
                </div>

                <Notice tone="info" compact title="启用后的影响">
                  下次登录需输入动态码；应用暂存的高风险变更时需再次输入当期动态码（同一动态码不可重复使用）；确认保留或放弃更改无需动态码。
                </Notice>

                {setupError && <Notice tone="danger" compact title="无法开始或继续绑定">{setupError}</Notice>}

                {setup && (
                  <div className="mfa-setup-steps">
                    <div className="mfa-setup-step">
                      <span className="mfa-step-index" aria-hidden="true">1</span>
                      <div className="mfa-step-body">
                        <div className="mfa-step-title">
                          <strong>在身份验证器中添加账号</strong>
                          <span className="mfa-secret-timer" title={`有效至 ${formatDateTime(setup.expiresAt, true)}`}>
                            <Clock3 size={12} aria-hidden="true" /> 绑定密钥剩余有效时间 <code className="mono">{formatCountdown(setupRemaining)}</code>
                          </span>
                        </div>
                        <p>打开身份验证器应用，选择“输入设置密钥”或“手动输入密钥”，输入下方 Base32 绑定密钥，密钥类型选择“基于时间（TOTP）”。绑定密钥仅在本次显示，离开、刷新页面或启用成功后不会保留。</p>
                        <div className="mfa-secret-box">
                          <div className="mfa-secret-label">
                            <span>手动绑定密钥（Base32）</span>
                            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void copyText(setup.secret, 'secret')}>
                              {copied === 'secret' ? <Check size={14} /> : <Copy size={14} />}
                              {copied === 'secret' ? '已复制' : '复制密钥'}
                            </button>
                          </div>
                          <code className="mono mfa-secret-value" aria-label="Base32 绑定密钥">{groupSecret(setup.secret)}</code>
                          <span className="field-hint">
                            账号名：<code className="mono">{user?.username}</code> · 签发方：Vantage · 算法：SHA-1 · 6 位 · 30 秒
                          </span>
                        </div>
                        <details className="mfa-uri-details">
                          <summary>使用 otpauth 链接（可选）</summary>
                          <div className="mfa-uri-row">
                            <code className="mono mfa-uri-value">{setup.otpauthUri}</code>
                            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void copyText(setup.otpauthUri, 'uri')}>
                              {copied === 'uri' ? <Check size={14} /> : <Copy size={14} />}
                              {copied === 'uri' ? '已复制' : '复制链接'}
                            </button>
                          </div>
                          <span className="field-hint">otpauth 链接与绑定密钥同等敏感，请勿分享或留存于不安全位置。</span>
                        </details>
                        <p className="mfa-secret-warning">
                          <ShieldAlert size={13} aria-hidden="true" /> 请勿截图、发送给他人或保存在浏览器中；已绑定的密钥无法再次查看。
                        </p>
                      </div>
                    </div>

                    <div className="mfa-setup-step">
                      <span className="mfa-step-index" aria-hidden="true">2</span>
                      <div className="mfa-step-body">
                        <form id="mfa-enable-form" className="form-stack mfa-enable-form" onSubmit={(event) => void handleEnable(event)} noValidate>
                          <div className="mfa-step-title">
                            <strong>输入动态码完成验证</strong>
                          </div>
                          <p>输入身份验证器应用当前为 Vantage 生成的 6 位动态码。验证通过后双因素认证立即启用。</p>
                          <label className="field" htmlFor="mfa-setup-code">
                            <span className="field-label">6 位动态验证码 <em>*</em></span>
                            <input
                              ref={enableInputRef}
                              id="mfa-setup-code"
                              className="input mono mfa-code-input"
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
                            <span className="field-hint" id="mfa-setup-code-hint">动态码每 30 秒刷新一次，每个动态码仅可使用一次。</span>
                          </label>
                          {enableError && <Notice tone="danger" compact>{enableError}</Notice>}
                          <div className="mfa-form-actions">
                            <button type="submit" className="btn btn-primary" disabled={enableBusy || setupExpired}>
                              {enableBusy ? <Spinner size={15} /> : <ShieldCheck size={15} />}
                              {enableBusy ? '正在启用…' : '确认启用 MFA'}
                            </button>
                          </div>
                        </form>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="mfa-unavailable-note">
                <ShieldAlert size={16} aria-hidden="true" />
                <p>当前无法启用或管理双因素认证。管理员配置有效的 <code>VANTAGE_DATA_KEY</code> 并重启服务后，刷新本页即可开始绑定。</p>
              </div>
            )}
          </section>

          <section className="card account-security-card mfa-recovery" aria-labelledby="mfa-recovery-title">
            <header className="mfa-recovery-head">
              <span className="mfa-recovery-icon" aria-hidden="true"><LifeBuoy size={18} /></span>
              <div>
                <h2 id="mfa-recovery-title">丢失身份验证器或无法获取动态码？</h2>
                <p>恢复流程不会显示或恢复旧的绑定密钥，管理员或支持人员也不会向你索要动态码或绑定密钥。</p>
              </div>
            </header>
            <ul className="mfa-recovery-list">
              <li>
                <strong>由其他管理员重置：</strong>联系另一位管理员在“用户与权限”中对本账号执行“重置 MFA”。系统会立即清除原绑定密钥并撤销该账号的全部现有会话；之后使用密码重新登录，再回到本页重新生成绑定密钥完成绑定。
              </li>
              <li>
                <strong>没有其他可用管理员：</strong>需在服务器上按实时模式的引导密码轮换流程恢复管理员访问，再重新登录并重新绑定身份验证器。重置与轮换操作均写入服务端安全审计，但不会暴露任何旧的 TOTP 密钥。
              </li>
              <li>
                <strong>仍在登录状态：</strong>如果只是更换身份验证器设备且仍能获取当前动态码，可先停用 MFA 再使用新设备重新绑定；若已无法获取动态码，请按上述管理员重置流程处理。
              </li>
            </ul>
            {user?.role === 'admin' && (
              <div className="mfa-recovery-foot">
                <Link to="/admin/users" className="btn btn-secondary btn-sm">
                  <KeyRound size={14} /> 前往用户与权限管理
                </Link>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
