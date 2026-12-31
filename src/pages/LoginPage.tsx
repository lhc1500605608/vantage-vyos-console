import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import {
  ArrowRight,
  Building2,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  LifeBuoy,
  LoaderCircle,
  LockKeyhole,
  Moon,
  Route,
  ShieldCheck,
  Smartphone,
  Sun,
  UserRound,
} from 'lucide-react';
import { SESSION_EXPIRED_STORAGE_KEY, useAuth } from '../context/AuthContext';
import { useAppearance } from '../context/AppearanceContext';
import { useToast } from '../context/ToastContext';
import { AppearanceBackdrop } from '../components/AppearanceBackdrop';
import { api, ApiRequestError, errorMessage } from '../api';
import { formatCountdown, roleLabel } from '../lib/format';
import {
  isCompleteRecoveryCode,
  normalizeRecoveryCodeInput,
  passkeyErrorMessage,
  type MfaMethod,
  type OidcStatus,
  type WebauthnStatus,
} from '../lib/passkeys';
import type { Role } from '../../shared/types';
import { safeInternalPath } from '../../shared/navigation';
import '../styles/identity.css';

const ROLE_ACCENTS: Record<Role, string> = { admin: 'admin', operator: 'operator', viewer: 'viewer' };

const METHOD_LABELS: Record<MfaMethod, string> = {
  totp: '身份验证器动态码',
  passkey: '通行密钥',
  recovery: '恢复码',
};

type MfaStage = 'totp' | 'recovery' | 'passkey';

interface MfaChallengeState {
  token: string;
  expiresAt: number;
  methods: MfaMethod[];
}

function initialMfaStage(methods: MfaMethod[]): MfaStage {
  if (methods.includes('totp')) return 'totp';
  if (methods.includes('recovery')) return 'recovery';
  return 'passkey';
}

export function LoginPage() {
  const {
    user,
    meta,
    loading,
    loadError,
    login,
    completeMfaLogin,
    completeRecoveryLogin,
    completePasskeyLogin,
    loginWithPasskey,
    reload,
  } = useAuth();
  const toast = useToast();
  const { config: appearance } = useAppearance();
  const location = useLocation();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ssoError, setSsoError] = useState(() => new URLSearchParams(location.search).has('sso_error'));
  const [sessionExpiredNotice, setSessionExpiredNotice] = useState(() => {
    try {
      const expired = sessionStorage.getItem(SESSION_EXPIRED_STORAGE_KEY) === '1';
      if (expired) sessionStorage.removeItem(SESSION_EXPIRED_STORAGE_KEY);
      return expired;
    } catch {
      return false;
    }
  });
  const [webauthnEnabled, setWebauthnEnabled] = useState(false);
  const [oidc, setOidc] = useState<{ label: string } | null>(null);
  const [challenge, setChallenge] = useState<MfaChallengeState | null>(null);
  const [mfaStage, setMfaStage] = useState<MfaStage>('totp');
  const [totpCode, setTotpCode] = useState('');
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpSubmitting, setTotpSubmitting] = useState(false);
  const [recoveryCode, setRecoveryCode] = useState('');
  const [recoveryError, setRecoveryError] = useState<string | null>(null);
  const [recoverySubmitting, setRecoverySubmitting] = useState(false);
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  const [passkeySubmitting, setPasskeySubmitting] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const totpBusyRef = useRef(false);
  const recoveryBusyRef = useRef(false);
  const passkeyBusyRef = useRef(false);
  const totpInputRef = useRef<HTMLInputElement>(null);
  const recoveryInputRef = useRef<HTMLInputElement>(null);
  const usernameRef = useRef<HTMLInputElement>(null);
  const [theme, setTheme] = useState<'light' | 'dark'>(() => (document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'));

  useEffect(() => {
    setSsoError(new URLSearchParams(location.search).has('sso_error'));
  }, [location.search]);

  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;
    const loadCapabilities = async () => {
      const [webauthnResult, oidcResult] = await Promise.allSettled([
        api<WebauthnStatus>('/auth/webauthn/status', { signal: controller.signal }),
        api<OidcStatus>('/auth/oidc/status', { signal: controller.signal }),
      ]);
      if (cancelled) return;
      if (webauthnResult.status === 'fulfilled') setWebauthnEnabled(webauthnResult.value?.enabled === true);
      if (oidcResult.status === 'fulfilled' && oidcResult.value?.enabled === true) {
        const rawLabel = typeof oidcResult.value.label === 'string' ? oidcResult.value.label.trim().slice(0, 40) : '';
        setOidc({ label: rawLabel || '企业 SSO' });
      } else {
        setOidc(null);
      }
    };
    void loadCapabilities();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, []);

  useEffect(() => {
    if (!challenge) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [challenge]);

  useEffect(() => {
    if (!challenge) return;
    const timer = window.setTimeout(() => {
      if (mfaStage === 'totp') totpInputRef.current?.focus();
      else if (mfaStage === 'recovery') recoveryInputRef.current?.focus();
    }, 70);
    return () => window.clearTimeout(timer);
  }, [challenge, mfaStage]);

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('vantage-theme', next);
    } catch {
      // Ignore storage errors.
    }
  };

  if (user) {
    if (user.mfaEnrollmentRequired) return <Navigate to="/account/security" replace />;
    const state = location.state as { from?: unknown } | null;
    const candidate = safeInternalPath(state?.from);
    const target = candidate === '/login' ? '/' : candidate;
    return <Navigate to={target} replace />;
  }

  const resetMfaState = () => {
    setChallenge(null);
    setMfaStage('totp');
    setTotpCode('');
    setTotpError(null);
    setRecoveryCode('');
    setRecoveryError(null);
    setPasskeyError(null);
  };

  const handleInvalidChallenge = () => {
    resetMfaState();
    setError('验证已失效，请重新登录。');
    window.setTimeout(() => usernameRef.current?.focus(), 70);
  };

  const doLogin = async (name: string, secret: string, demoKey?: string) => {
    if (!name.trim() || !secret) {
      setError('请输入用户名和密码。');
      return;
    }
    setSubmitting(demoKey ?? 'form');
    setError(null);
    setSsoError(false);
    setSessionExpiredNotice(false);
    try {
      const result = await login(name.trim(), secret);
      if (result.status === 'mfa_required') {
        // Drop the password from component state; only the opaque challenge stays in memory.
        setPassword('');
        setShowPassword(false);
        setTotpCode('');
        setTotpError(null);
        setRecoveryCode('');
        setRecoveryError(null);
        setPasskeyError(null);
        setNow(Date.now());
        setMfaStage(initialMfaStage(result.methods));
        setChallenge({ token: result.challengeToken, expiresAt: result.expiresAt, methods: result.methods });
        return;
      }
      toast.success(`欢迎回来，${result.user.displayName}。`, '登录成功');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(null);
    }
  };

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    void doLogin(username, password);
  };

  const handlePasskeyLogin = async () => {
    if (submitting) return;
    setSubmitting('passkey');
    setError(null);
    setSsoError(false);
    try {
      const loggedIn = await loginWithPasskey();
      toast.success(`欢迎回来，${loggedIn.displayName}。`, '登录成功');
    } catch (err) {
      setError(passkeyErrorMessage(err));
    } finally {
      setSubmitting(null);
    }
  };

  const handleSsoLogin = () => {
    if (submitting || !oidc) return;
    setError(null);
    setSsoError(false);
    try {
      window.location.assign('/api/auth/oidc/start');
    } catch {
      setError('无法跳转单点登录，请重试或使用本地账号。');
    }
  };

  const backToCredentials = () => {
    if (totpBusyRef.current || recoveryBusyRef.current || passkeyBusyRef.current) return;
    resetMfaState();
    setPassword('');
    setError(null);
    setSsoError(false);
    window.setTimeout(() => usernameRef.current?.focus(), 70);
  };

  const switchMfaStage = (stage: MfaStage) => {
    if (totpBusyRef.current || recoveryBusyRef.current || passkeyBusyRef.current) return;
    setMfaStage(stage);
    setTotpError(null);
    setRecoveryError(null);
    setPasskeyError(null);
  };

  const handleTotpSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!challenge || mfaStage !== 'totp' || totpBusyRef.current || recoveryBusyRef.current || passkeyBusyRef.current) return;
    if (Date.now() >= challenge.expiresAt) {
      setTotpError('验证已超时，请重新登录。');
      return;
    }
    const code = totpCode.trim();
    if (!/^\d{6}$/.test(code)) {
      setTotpError('请输入 6 位动态码。');
      totpInputRef.current?.focus();
      return;
    }
    totpBusyRef.current = true;
    setTotpSubmitting(true);
    setTotpError(null);
    setPasskeyError(null);
    try {
      const loggedIn = await completeMfaLogin(challenge.token, code);
      resetMfaState();
      toast.success(`欢迎回来，${loggedIn.displayName}。`, '登录成功');
    } catch (err) {
      setTotpCode('');
      if (err instanceof ApiRequestError && err.code === 'MFA_CHALLENGE_INVALID') {
        handleInvalidChallenge();
      } else {
        setTotpError(errorMessage(err));
        window.setTimeout(() => totpInputRef.current?.focus(), 40);
      }
    } finally {
      totpBusyRef.current = false;
      setTotpSubmitting(false);
    }
  };

  const handleRecoverySubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!challenge || mfaStage !== 'recovery' || totpBusyRef.current || recoveryBusyRef.current || passkeyBusyRef.current) return;
    if (Date.now() >= challenge.expiresAt) {
      setRecoveryError('验证已超时，请重新登录。');
      return;
    }
    const code = normalizeRecoveryCodeInput(recoveryCode);
    if (!isCompleteRecoveryCode(code)) {
      setRecoveryError('请输入 12 位恢复码（XXXX-XXXX-XXXX）。');
      recoveryInputRef.current?.focus();
      return;
    }
    recoveryBusyRef.current = true;
    setRecoverySubmitting(true);
    setRecoveryError(null);
    setPasskeyError(null);
    try {
      const loggedIn = await completeRecoveryLogin(challenge.token, code);
      resetMfaState();
      toast.success(`欢迎回来，${loggedIn.displayName}。`, '登录成功');
    } catch (err) {
      setRecoveryCode('');
      if (err instanceof ApiRequestError && err.code === 'MFA_CHALLENGE_INVALID') {
        handleInvalidChallenge();
      } else {
        setRecoveryError(errorMessage(err));
        window.setTimeout(() => recoveryInputRef.current?.focus(), 40);
      }
    } finally {
      recoveryBusyRef.current = false;
      setRecoverySubmitting(false);
    }
  };

  const handlePasskeyVerify = async () => {
    if (!challenge || totpBusyRef.current || recoveryBusyRef.current || passkeyBusyRef.current) return;
    if (Date.now() >= challenge.expiresAt) {
      setPasskeyError('验证已超时，请重新登录。');
      return;
    }
    passkeyBusyRef.current = true;
    setPasskeySubmitting(true);
    setPasskeyError(null);
    try {
      const loggedIn = await completePasskeyLogin(challenge.token);
      resetMfaState();
      toast.success(`欢迎回来，${loggedIn.displayName}。`, '登录成功');
    } catch (err) {
      if (err instanceof ApiRequestError && err.code === 'MFA_CHALLENGE_INVALID') {
        handleInvalidChallenge();
      } else {
        setPasskeyError(passkeyErrorMessage(err));
      }
    } finally {
      passkeyBusyRef.current = false;
      setPasskeySubmitting(false);
    }
  };

  const methods = challenge?.methods ?? [];
  const hasTotp = methods.includes('totp');
  const hasRecovery = methods.includes('recovery');
  const hasPasskey = methods.includes('passkey');
  const mfaBusy = totpSubmitting || recoverySubmitting || passkeySubmitting;
  const totpRemaining = challenge ? Math.max(0, challenge.expiresAt - now) : 0;
  const challengeExpired = Boolean(challenge && totpRemaining <= 0);

  return (
    <div className="login-page identity-login">
      <AppearanceBackdrop image={appearance.loginWallpaper} layer="login" />
      <button type="button" className="identity-theme-toggle" onClick={toggleTheme} aria-label="切换外观主题" title="切换外观主题">
        {theme === 'dark' ? <Sun size={17} aria-hidden="true" /> : <Moon size={17} aria-hidden="true" />}
      </button>

      <main className="identity-login-main">
        <div className="login-box identity-auth-card">
          <div className="login-heading">
            <div className="login-brand">
              <span className="identity-brand-mark" aria-hidden="true"><Route size={19} strokeWidth={2.1} /></span>
              <div className="login-brand-copy">
                <strong className="login-brand-name">Vantage</strong>
                <span className="login-brand-sub">VyOS 网络运营控制台</span>
              </div>
              {meta?.mode === 'demo' && (
                <span className="login-context is-demo">
                  <i className="login-context-dot" aria-hidden="true" />
                  演示模式
                </span>
              )}
            </div>
            <h2>{challenge ? '双因素验证' : '登录控制台'}</h2>
            {!challenge && <p className="login-subtitle">验证身份以管理路由、策略与容器服务</p>}
            {challenge && (
              <div className="identity-mfa-methods" aria-label="可用验证方式">
                <span className="identity-mfa-methods-label">可用方式</span>
                <div className="identity-mfa-method-tags">
                  {methods.map((method) => (
                    <span key={method} className="identity-tag is-muted">{METHOD_LABELS[method]}</span>
                  ))}
                </div>
              </div>
            )}
          </div>

          {loading && (
            <div className="identity-login-loading" role="status">
              <LoaderCircle size={18} className="identity-spin" aria-hidden="true" />
              <span>正在连接控制台…</span>
            </div>
          )}

          {!loading && loadError && (
            <div className="identity-inline-alert is-danger identity-load-error" role="alert">
              <ShieldCheck size={16} aria-hidden="true" />
              <div className="identity-alert-content">
                <div>
                  <strong>无法连接控制台服务</strong>
                  <p>{loadError}</p>
                </div>
                <button type="button" className="id-btn secondary id-btn-sm login-retry" onClick={() => void reload()}>
                  重新连接
                </button>
              </div>
            </div>
          )}

          {!loading && !loadError && !challenge && (
            <>
              <form className="login-form" onSubmit={handleSubmit} noValidate>
                {sessionExpiredNotice && !error && (
                  <div className="identity-inline-alert is-info" role="status">
                    <LockKeyhole size={15} aria-hidden="true" />
                    <div>登录已超时自动退出，请重新验证身份。</div>
                  </div>
                )}
                {ssoError && (
                  <div className="login-error" role="alert">单点登录未完成，请重试或使用本地账号登录。</div>
                )}
                <div className="id-field">
                  <label className="id-field-label" htmlFor="login-username">用户名</label>
                  <span className="id-input-wrap">
                    <span className="id-input-icon" aria-hidden="true"><UserRound size={16} /></span>
                    <input
                      ref={usernameRef}
                      id="login-username"
                      data-autofocus
                      className="id-input"
                      type="text"
                      name="username"
                      value={username}
                      onChange={(event) => setUsername(event.target.value)}
                      placeholder="输入用户名"
                      autoComplete="username"
                      spellCheck={false}
                      disabled={Boolean(submitting)}
                    />
                  </span>
                </div>
                <div className="id-field">
                  <label className="id-field-label" htmlFor="login-password">密码</label>
                  <span className="id-input-wrap has-action">
                    <span className="id-input-icon" aria-hidden="true"><LockKeyhole size={16} /></span>
                    <input
                      id="login-password"
                      className="id-input"
                      type={showPassword ? 'text' : 'password'}
                      name="password"
                      value={password}
                      onChange={(event) => setPassword(event.target.value)}
                      placeholder="输入密码"
                      autoComplete="current-password"
                      disabled={Boolean(submitting)}
                    />
                    <button
                      type="button"
                      className="id-input-action"
                      onClick={() => setShowPassword((value) => !value)}
                      aria-label={showPassword ? '隐藏密码' : '显示密码'}
                      disabled={Boolean(submitting)}
                    >
                      {showPassword ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
                    </button>
                  </span>
                </div>

                {error && (
                  <div className="login-error" role="alert">
                    {error}
                  </div>
                )}

                <button type="submit" className="id-btn primary id-btn-block login-submit" disabled={Boolean(submitting)}>
                  {submitting === 'form' ? <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> : <ShieldCheck size={16} aria-hidden="true" />}
                  {submitting === 'form' ? '正在验证…' : '登录'}
                  {!submitting && <ArrowRight size={16} className="login-submit-trail" aria-hidden="true" />}
                </button>
              </form>

              {(webauthnEnabled || oidc) && (
                <div className="identity-login-alt">
                  <div className="identity-login-alt-label">其他登录方式</div>
                  <div className="identity-login-alt-buttons">
                    {webauthnEnabled && (
                      <button
                        type="button"
                        className="id-btn secondary id-btn-block login-alt-button login-passkey-button"
                        onClick={() => void handlePasskeyLogin()}
                        disabled={Boolean(submitting)}
                      >
                        {submitting === 'passkey' ? <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> : <Fingerprint size={16} aria-hidden="true" />}
                        {submitting === 'passkey' ? '正在等待通行密钥验证…' : '使用通行密钥登录'}
                      </button>
                    )}
                    {oidc && (
                      <button
                        type="button"
                        className="id-btn secondary id-btn-block login-alt-button login-sso-button"
                        onClick={handleSsoLogin}
                        disabled={Boolean(submitting)}
                      >
                        <Building2 size={16} aria-hidden="true" />
                        {`使用 ${oidc.label} 登录`}
                      </button>
                    )}
                  </div>
                </div>
              )}

              {meta?.mode === 'demo' && meta.demoAccounts && (
                <div className="demo-login">
                  <div className="demo-login-label">快捷登录</div>
                  <div className="demo-accounts">
                    {meta.demoAccounts.map((account) => (
                      <button
                        key={account.username}
                        type="button"
                        className={`demo-account demo-${ROLE_ACCENTS[account.role]}`}
                        onClick={() => void doLogin(account.username, account.password, account.username)}
                        disabled={Boolean(submitting)}
                        data-testid={`demo-login-${account.username}`}
                      >
                        <span className="demo-account-avatar" aria-hidden="true">{account.displayName.slice(0, 1)}</span>
                        <span className="demo-account-copy">
                          <strong>{roleLabel(account.role)} · {account.displayName}</strong>
                          <span className="id-mono">{account.username} / {account.password}</span>
                        </span>
                        {submitting === account.username ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <ArrowRight size={15} className="demo-account-arrow" aria-hidden="true" />}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}

          {!loading && !loadError && challenge && (
            <div className="login-mfa">
              {challengeExpired && (
                <div className="login-error" role="alert">
                  验证已超时，请重新登录。
                </div>
              )}

              {mfaStage === 'totp' && hasTotp && (
                <form className="login-form login-mfa-form" onSubmit={(event) => void handleTotpSubmit(event)} noValidate>
                  <div className="identity-mfa-intro">
                    <span className="identity-mfa-intro-icon" aria-hidden="true"><Smartphone size={18} /></span>
                    <div>
                      <strong>身份验证器动态码</strong>
                      <p>打开身份验证器，输入当前 6 位动态码。</p>
                    </div>
                  </div>
                  <div className="id-field">
                    <label className="id-field-label" htmlFor="login-totp-code">6 位动态码</label>
                    <span className="id-input-wrap">
                      <span className="id-input-icon" aria-hidden="true"><KeyRound size={16} /></span>
                      <input
                        ref={totpInputRef}
                        id="login-totp-code"
                        data-autofocus
                        className="id-input id-mono login-mfa-code"
                        type="text"
                        name="totp"
                        value={totpCode}
                        onChange={(event) => {
                          setTotpCode(event.target.value.replace(/\D/g, '').slice(0, 6));
                          if (totpError) setTotpError(null);
                          if (passkeyError) setPasskeyError(null);
                        }}
                        placeholder="000000"
                        inputMode="numeric"
                        pattern="[0-9]*"
                        maxLength={6}
                        autoComplete="one-time-code"
                        autoFocus
                        spellCheck={false}
                        autoCorrect="off"
                        aria-describedby="login-totp-hint"
                        aria-invalid={Boolean(totpError) || challengeExpired}
                        disabled={mfaBusy || challengeExpired}
                      />
                    </span>
                  </div>
                  <p className="login-mfa-hint" id="login-totp-hint">
                    {challengeExpired ? (
                      <>验证已过期，请重新登录。</>
                    ) : (
                      <>剩余 <strong className="id-mono">{formatCountdown(totpRemaining)}</strong>；动态码每 30 秒刷新，请勿泄露给他人。</>
                    )}
                  </p>
                  {totpError && !challengeExpired && (
                    <div className="login-error" role="alert">{totpError}</div>
                  )}
                  <button type="submit" className="id-btn primary id-btn-block login-submit" disabled={mfaBusy || challengeExpired}>
                    {totpSubmitting ? <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> : <ShieldCheck size={16} aria-hidden="true" />}
                    {totpSubmitting ? '正在验证动态码…' : '验证并登录'}
                    {!mfaBusy && <ArrowRight size={16} className="login-submit-trail" aria-hidden="true" />}
                  </button>
                </form>
              )}

              {mfaStage === 'recovery' && hasRecovery && (
                <form className="login-form login-mfa-form" onSubmit={(event) => void handleRecoverySubmit(event)} noValidate>
                  <div className="identity-mfa-intro">
                    <span className="identity-mfa-intro-icon" aria-hidden="true"><LifeBuoy size={18} /></span>
                    <div>
                      <strong>一次性恢复码</strong>
                      <p>输入一枚未使用的 12 位恢复码（XXXX-XXXX-XXXX）。</p>
                    </div>
                  </div>
                  <div className="id-field">
                    <label className="id-field-label" htmlFor="login-recovery-code">恢复码</label>
                    <span className="id-input-wrap">
                      <span className="id-input-icon" aria-hidden="true"><KeyRound size={16} /></span>
                      <input
                        ref={recoveryInputRef}
                        id="login-recovery-code"
                        data-autofocus
                        className="id-input id-mono login-mfa-code is-recovery"
                        type="text"
                        name="recoveryCode"
                        value={recoveryCode}
                        onChange={(event) => {
                          setRecoveryCode(normalizeRecoveryCodeInput(event.target.value));
                          if (recoveryError) setRecoveryError(null);
                          if (passkeyError) setPasskeyError(null);
                        }}
                        placeholder="XXXX-XXXX-XXXX"
                        inputMode="text"
                        autoCapitalize="characters"
                        maxLength={14}
                        autoComplete="one-time-code"
                        autoFocus
                        spellCheck={false}
                        autoCorrect="off"
                        aria-describedby="login-recovery-hint"
                        aria-invalid={Boolean(recoveryError) || challengeExpired}
                        disabled={mfaBusy || challengeExpired}
                      />
                    </span>
                  </div>
                  <p className="login-mfa-hint" id="login-recovery-hint">每枚恢复码仅可使用一次。</p>
                  {recoveryError && !challengeExpired && (
                    <div className="login-error" role="alert">{recoveryError}</div>
                  )}
                  <button type="submit" className="id-btn primary id-btn-block login-submit" disabled={mfaBusy || challengeExpired}>
                    {recoverySubmitting ? <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> : <LifeBuoy size={16} aria-hidden="true" />}
                    {recoverySubmitting ? '正在验证恢复码…' : '使用恢复码登录'}
                    {!mfaBusy && <ArrowRight size={16} className="login-submit-trail" aria-hidden="true" />}
                  </button>
                </form>
              )}

              {mfaStage === 'passkey' && hasPasskey && (
                <div className="login-mfa-passkey-only">
                  <div className="identity-mfa-intro">
                    <span className="identity-mfa-intro-icon" aria-hidden="true"><Fingerprint size={18} /></span>
                    <div>
                      <strong>通行密钥验证</strong>
                      <p>请使用已注册的通行密钥，按浏览器或系统提示完成验证。</p>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="id-btn primary id-btn-block login-submit login-passkey-verify"
                    onClick={() => void handlePasskeyVerify()}
                    disabled={mfaBusy || challengeExpired}
                  >
                    {passkeySubmitting ? <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> : <Fingerprint size={16} aria-hidden="true" />}
                    {passkeySubmitting ? '正在等待通行密钥验证…' : '使用通行密钥验证'}
                  </button>
                </div>
              )}

              {passkeyError && !challengeExpired && (
                <div className="login-error" role="alert">{passkeyError}</div>
              )}

              {((hasPasskey && mfaStage !== 'passkey') || (mfaStage === 'recovery' && hasTotp) || (hasRecovery && (mfaStage === 'totp' || mfaStage === 'passkey'))) && (
                <div className="login-mfa-alt">
                  {hasPasskey && (
                    <button
                      type="button"
                      className="id-btn secondary id-btn-block login-alt-button login-passkey-verify-alt"
                      onClick={() => void handlePasskeyVerify()}
                      disabled={mfaBusy || challengeExpired}
                    >
                      {passkeySubmitting ? <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> : <Fingerprint size={16} aria-hidden="true" />}
                      {passkeySubmitting ? '正在等待通行密钥验证…' : '使用通行密钥验证'}
                    </button>
                  )}
                  {mfaStage === 'recovery' && hasTotp && (
                    <button
                      type="button"
                      className="id-btn secondary id-btn-block login-alt-button"
                      onClick={() => switchMfaStage('totp')}
                      disabled={mfaBusy || challengeExpired}
                    >
                      <KeyRound size={16} aria-hidden="true" /> 使用身份验证器动态码
                    </button>
                  )}
                  {(mfaStage === 'totp' || mfaStage === 'passkey') && hasRecovery && (
                    <button
                      type="button"
                      className="id-btn secondary id-btn-block login-alt-button"
                      onClick={() => switchMfaStage('recovery')}
                      disabled={mfaBusy || challengeExpired}
                    >
                      <LifeBuoy size={16} aria-hidden="true" /> 使用恢复码
                    </button>
                  )}
                </div>
              )}

              <button type="button" className="id-btn secondary id-btn-block login-totp-back" onClick={backToCredentials} disabled={mfaBusy}>
                返回登录
              </button>
            </div>
          )}

          <div className="login-footnote">
            <LockKeyhole size={12} aria-hidden="true" />
            <span>会话受安全 Cookie 保护，操作全程审计</span>
          </div>
        </div>
      </main>
    </div>
  );
}
