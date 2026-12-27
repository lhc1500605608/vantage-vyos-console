import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import {
  ArrowRight,
  Eye,
  EyeOff,
  FlaskConical,
  KeyRound,
  LockKeyhole,
  Moon,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Sun,
  UserRound,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ApiRequestError, errorMessage } from '../api';
import { Notice, Spinner } from '../components/ui';
import { formatCountdown, roleLabel } from '../lib/format';
import type { Role } from '../../shared/types';
import { safeInternalPath } from '../../shared/navigation';

function LoginShowcase() {
  return (
    <section className="login-showcase" aria-label="产品介绍">
      <div className="showcase-grid" aria-hidden="true" />
      <div className="showcase-glow showcase-glow-a" aria-hidden="true" />
      <div className="showcase-glow showcase-glow-b" aria-hidden="true" />

      <div className="showcase-brand">
        <span className="brand-mark">
          <svg viewBox="0 0 36 36" width="36" height="36">
            <rect width="36" height="36" rx="11" fill="url(#loginBrandGradient)" />
            <defs>
              <linearGradient id="loginBrandGradient" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
                <stop stopColor="#d7fa7d" />
                <stop offset="1" stopColor="#54d4a4" />
              </linearGradient>
            </defs>
            <path d="M9.5 23.5c5.3-.6 4.1-10.7 10.6-10.7h5.3" fill="none" stroke="#0c241c" strokeWidth="2.8" strokeLinecap="round" />
            <circle cx="9.5" cy="23.5" r="3" fill="#0c241c" />
            <circle cx="25.7" cy="12.8" r="3" fill="#0c241c" />
            <circle cx="17.8" cy="17.8" r="1.9" fill="#0c241c" />
          </svg>
        </span>
        <div>
          <strong>Vantage</strong>
          <span>VYOS NETWORK CONSOLE</span>
        </div>
      </div>

      <div className="showcase-copy">
        <div className="showcase-kicker">
          <Sparkles size={14} />
          <span>为 VyOS 而生的可视化网络控制台</span>
        </div>
        <h1>
          看清每一段流量，
          <br />
          掌控<span>每一次变更</span>。
        </h1>
        <p>把 OpenWrt 的直观、iKuai 的全面与企业级的安全审计，<br />带到 VyOS 的终端世界里。</p>
      </div>

      <div className="showcase-visual" aria-hidden="true">
        <div className="visual-chip chip-throughput">
          <span className="chip-label">实时吞吐</span>
          <strong>684.2 <small>Mbps</small></strong>
          <svg width="112" height="24" viewBox="0 0 112 24">
            <path d="M2 19 C 14 18, 17 11, 30 13 S 48 20, 60 12 S 78 4, 89 8 S 101 6, 110 3" fill="none" stroke="#c8f16a" strokeWidth="2.2" strokeLinecap="round" />
          </svg>
        </div>
        <div className="visual-chip chip-blocked">
          <span className="chip-icon"><ShieldCheck size={16} /></span>
          <div>
            <span className="chip-label">威胁拦截</span>
            <strong>已阻断 <small>C2 外联</small></strong>
          </div>
          <span className="chip-live-dot" />
        </div>

        <svg className="topology-svg" viewBox="0 0 560 330">
          <defs>
            <radialGradient id="gatewayGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#77e2b7" stopOpacity="0.7" />
              <stop offset="100%" stopColor="#77e2b7" stopOpacity="0" />
            </radialGradient>
            <linearGradient id="gatewayFill" x1="0" y1="0" x2="1" y2="1">
              <stop stopColor="#d7fa7d" />
              <stop offset="1" stopColor="#4ed0a1" />
            </linearGradient>
          </defs>
          <g className="topo-lines">
            <path d="M429 128 C 380 137, 340 154, 303 167" className="topo-base" />
            <path d="M429 128 C 380 137, 340 154, 303 167" className="topo-flow" />
            <path d="M237 201 C 202 230, 170 258, 130 274" className="topo-base" />
            <path d="M237 201 C 202 230, 170 258, 130 274" className="topo-flow topo-delay-1" />
            <path d="M270 218 C 271 234, 279 250, 281 264" className="topo-base" />
            <path d="M270 218 C 271 234, 279 250, 281 264" className="topo-flow topo-delay-2" />
            <path d="M300 200 C 341 224, 385 258, 428 271" className="topo-base" />
            <path d="M300 200 C 341 224, 385 258, 428 271" className="topo-flow topo-delay-3" />
          </g>
          <circle cx="268" cy="178" r="84" fill="url(#gatewayGlow)" />
          <circle cx="268" cy="178" r="59" fill="none" stroke="rgba(200,241,106,.15)" strokeWidth="1" strokeDasharray="3 6" />
          <circle cx="268" cy="178" r="38" fill="url(#gatewayFill)" />
          <path d="M268 160l14 6v11c0 10-6 17-14 21-8-4-14-11-14-21v-11l14-6z" fill="#0c231c" />
          <path d="M261.5 179.5l4.5 4.5 8.5-9" fill="none" stroke="#c8f16a" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
          {/* WAN */}
          <circle cx="451" cy="116" r="27" fill="rgba(255,255,255,.065)" stroke="rgba(255,255,255,.17)" />
          <path d="M440 117a12 12 0 0122 0M451 111v7M445 119h14" stroke="#b9d8ca" strokeWidth="1.6" fill="none" strokeLinecap="round" />
          <text x="451" y="157" textAnchor="middle" className="topo-label">WAN · 主线路</text>
          <text x="451" y="172" textAnchor="middle" className="topo-sublabel">203.0.113.42</text>
          {/* Client nodes */}
          <g>
            <circle cx="112" cy="285" r="21" fill="rgba(255,255,255,.065)" stroke="rgba(255,255,255,.15)" />
            <rect x="104" y="279" width="16" height="11" rx="2" stroke="#b9d8ca" strokeWidth="1.5" fill="none" />
            <path d="M109 294h6" stroke="#b9d8ca" strokeWidth="1.5" strokeLinecap="round" />
            <text x="112" y="323" textAnchor="middle" className="topo-sublabel">办公网 · 10.10.10.0/24</text>
          </g>
          <g>
            <circle cx="281" cy="285" r="21" fill="rgba(255,255,255,.065)" stroke="rgba(255,255,255,.15)" />
            <rect x="273" y="276" width="16" height="18" rx="3" stroke="#b9d8ca" strokeWidth="1.5" fill="none" />
            <circle cx="281" cy="290" r="1.2" fill="#b9d8ca" />
            <text x="281" y="323" textAnchor="middle" className="topo-sublabel">访客与 IoT · 10.20.30.0/24</text>
          </g>
          <g>
            <circle cx="448" cy="284" r="21" fill="rgba(255,255,255,.065)" stroke="rgba(255,255,255,.15)" />
            <rect x="438" y="277" width="20" height="7" rx="1.5" stroke="#b9d8ca" strokeWidth="1.5" fill="none" />
            <rect x="438" y="286" width="20" height="7" rx="1.5" stroke="#b9d8ca" strokeWidth="1.5" fill="none" />
            <circle cx="441.5" cy="280.5" r="1" fill="#b9d8ca" />
            <circle cx="441.5" cy="289.5" r="1" fill="#b9d8ca" />
            <text x="448" y="322" textAnchor="middle" className="topo-sublabel">DMZ · 172.16.30.0/24</text>
          </g>
          <g>
            <rect x="202" y="62" width="132" height="22" rx="11" fill="rgba(200,241,106,.1)" stroke="rgba(200,241,106,.22)" />
            <circle cx="216" cy="73" r="3" fill="#c8f16a" />
            <text x="226" y="77" className="topo-label topo-label-light">edge-gw-01 · 在线</text>
          </g>
        </svg>
      </div>

      <div className="showcase-features">
        <div>
          <span>01</span>
          <strong>全链路流量审计</strong>
          <p>会话、应用、域名与风险标签统一检索与导出。</p>
        </div>
        <div>
          <span>02</span>
          <strong>高级防火墙与封禁</strong>
          <p>规则可视化编排，终端隔离与威胁源一键封禁。</p>
        </div>
        <div>
          <span>03</span>
          <strong>可回滚的安全变更</strong>
          <p>暂存、差异预览、限时确认，超时自动回滚。</p>
        </div>
      </div>
    </section>
  );
}

const ROLE_ACCENTS: Record<Role, string> = { admin: 'admin', operator: 'operator', viewer: 'viewer' };

interface MfaChallengeState {
  token: string;
  expiresAt: number;
}

export function LoginPage() {
  const { user, meta, loading, loadError, login, completeMfaLogin, reload } = useAuth();
  const toast = useToast();
  const location = useLocation();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [challenge, setChallenge] = useState<MfaChallengeState | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpSubmitting, setTotpSubmitting] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const totpBusyRef = useRef(false);
  const totpInputRef = useRef<HTMLInputElement>(null);
  const usernameRef = useRef<HTMLInputElement>(null);
  const [theme, setTheme] = useState<'light' | 'dark'>(() => (document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'));

  useEffect(() => {
    if (!challenge) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [challenge]);

  useEffect(() => {
    if (!challenge) return;
    const timer = window.setTimeout(() => totpInputRef.current?.focus(), 70);
    return () => window.clearTimeout(timer);
  }, [challenge]);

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
    const state = location.state as { from?: unknown } | null;
    const candidate = safeInternalPath(state?.from);
    const target = candidate === '/login' ? '/' : candidate;
    return <Navigate to={target} replace />;
  }

  const doLogin = async (name: string, secret: string, demoKey?: string) => {
    if (!name.trim() || !secret) {
      setError('请输入用户名和密码。');
      return;
    }
    setSubmitting(demoKey ?? 'form');
    setError(null);
    try {
      const result = await login(name.trim(), secret);
      if (result.status === 'mfa_required') {
        // Drop the password from component state; only the opaque challenge is kept in memory.
        setPassword('');
        setShowPassword(false);
        setTotpCode('');
        setTotpError(null);
        setNow(Date.now());
        setChallenge({ token: result.challengeToken, expiresAt: result.expiresAt });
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

  const backToCredentials = () => {
    if (totpBusyRef.current) return;
    setChallenge(null);
    setTotpCode('');
    setTotpError(null);
    setPassword('');
    setError(null);
    window.setTimeout(() => usernameRef.current?.focus(), 70);
  };

  const handleTotpSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!challenge || totpBusyRef.current) return;
    if (Date.now() >= challenge.expiresAt) {
      setTotpError('验证已超时，请返回登录重新输入用户名和密码。');
      return;
    }
    const code = totpCode.trim();
    if (!/^\d{6}$/.test(code)) {
      setTotpError('请输入身份验证器中的 6 位数字动态码。');
      totpInputRef.current?.focus();
      return;
    }
    totpBusyRef.current = true;
    setTotpSubmitting(true);
    setTotpError(null);
    try {
      const loggedIn = await completeMfaLogin(challenge.token, code);
      setChallenge(null);
      setTotpCode('');
      toast.success(`欢迎回来，${loggedIn.displayName}。`, '登录成功');
    } catch (err) {
      setTotpCode('');
      if (err instanceof ApiRequestError && err.code === 'MFA_CHALLENGE_INVALID') {
        setChallenge(null);
        setTotpError(null);
        setError('动态码验证已失效或过期，请重新输入用户名和密码登录。');
        window.setTimeout(() => usernameRef.current?.focus(), 70);
      } else {
        setTotpError(errorMessage(err));
        window.setTimeout(() => totpInputRef.current?.focus(), 40);
      }
    } finally {
      totpBusyRef.current = false;
      setTotpSubmitting(false);
    }
  };

  const totpRemaining = challenge ? Math.max(0, challenge.expiresAt - now) : 0;
  const totpExpired = Boolean(challenge && totpRemaining <= 0);

  return (
    <div className="login-page">
      <LoginShowcase />
      <section className="login-panel">
        <button type="button" className="login-theme-toggle" onClick={toggleTheme} aria-label="切换外观主题" title="切换外观主题">
          {theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
        </button>
        <div className="login-box">
          <div className="login-mobile-brand">
            <span className="brand-mark">
              <svg viewBox="0 0 36 36" width="34" height="34">
                <rect width="36" height="36" rx="11" fill="url(#loginMobileBrandGradient)" />
                <defs>
                  <linearGradient id="loginMobileBrandGradient" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
                    <stop stopColor="#d7fa7d" />
                    <stop offset="1" stopColor="#54d4a4" />
                  </linearGradient>
                </defs>
                <path d="M9.5 23.5c5.3-.6 4.1-10.7 10.6-10.7h5.3" fill="none" stroke="#0c241c" strokeWidth="2.8" strokeLinecap="round" />
                <circle cx="9.5" cy="23.5" r="3" fill="#0c241c" />
                <circle cx="25.7" cy="12.8" r="3" fill="#0c241c" />
              </svg>
            </span>
            <strong>Vantage</strong>
          </div>

          <div className="login-heading">
            <div className="eyebrow">{challenge ? 'TWO-FACTOR VERIFICATION · TOTP' : 'SECURE ACCESS'}</div>
            <h2>{challenge ? '双因素验证' : '登录控制台'}</h2>
            <p>
              {challenge
                ? '该账号已启用双因素认证（TOTP）。请输入身份验证器中显示的 6 位动态码以完成登录。'
                : meta?.mode === 'live'
                  ? '当前为实时设备模式。请使用部署时配置的管理员账号登录。'
                  : '进入 edge-gw-01 的网络运营工作台。'}
            </p>
          </div>

          {loading && (
            <div className="login-loading">
              <Spinner size={20} />
              <span>正在准备工作台…</span>
            </div>
          )}

          {!loading && loadError && (
            <Notice tone="danger" title="无法连接控制台服务">
              {loadError}
              <button type="button" className="btn btn-secondary btn-sm login-retry" onClick={() => void reload()}>
                重新连接
              </button>
            </Notice>
          )}

          {!loading && !loadError && !challenge && (
            <>
              <form className="login-form" onSubmit={handleSubmit} noValidate>
                <label className="field">
                  <span className="field-label">用户名</span>
                  <span className="input-with-icon">
                    <UserRound size={16} />
                    <input
                      ref={usernameRef}
                      data-autofocus
                      type="text"
                      name="username"
                      value={username}
                      onChange={(event) => setUsername(event.target.value)}
                      placeholder="输入管理员用户名"
                      autoComplete="username"
                      spellCheck={false}
                      disabled={Boolean(submitting)}
                    />
                  </span>
                </label>
                <label className="field">
                  <span className="field-label">密码</span>
                  <span className="input-with-icon">
                    <LockKeyhole size={16} />
                    <input
                      type={showPassword ? 'text' : 'password'}
                      name="password"
                      value={password}
                      onChange={(event) => setPassword(event.target.value)}
                      placeholder="输入登录密码"
                      autoComplete="current-password"
                      disabled={Boolean(submitting)}
                    />
                    <button
                      type="button"
                      className="input-icon-button"
                      onClick={() => setShowPassword((value) => !value)}
                      aria-label={showPassword ? '隐藏密码' : '显示密码'}
                      tabIndex={-1}
                    >
                      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </span>
                </label>

                {error && (
                  <div className="login-error" role="alert">
                    {error}
                  </div>
                )}

                <button type="submit" className="btn btn-primary login-submit" disabled={Boolean(submitting)}>
                  {submitting === 'form' ? <Spinner size={16} /> : <ShieldCheck size={16} />}
                  {submitting === 'form' ? '正在验证身份…' : '安全登录'}
                  {!submitting && <ArrowRight size={16} className="login-submit-arrow" />}
                </button>
              </form>

              {meta?.mode === 'demo' && meta.demoAccounts && (
                <div className="demo-login">
                  <div className="demo-divider">
                    <span>演示环境 · 快捷登录</span>
                  </div>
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
                        <span className="demo-account-avatar">{account.displayName.slice(0, 1)}</span>
                        <span className="demo-account-copy">
                          <strong>{roleLabel(account.role)} · {account.displayName}</strong>
                          <span className="mono">{account.username} / {account.password}</span>
                        </span>
                        {submitting === account.username ? <Spinner size={15} /> : <ArrowRight size={15} className="demo-account-arrow" />}
                      </button>
                    ))}
                  </div>
                  <p className="demo-login-hint">
                    <FlaskConical size={13} />
                    演示账号仅用于本地体验，所有数据均为模拟；不会连接真实网络设备。
                  </p>
                </div>
              )}
            </>
          )}

          {!loading && !loadError && challenge && (
            <form className="login-form login-totp-form" onSubmit={(event) => void handleTotpSubmit(event)} noValidate>
              <div className="login-totp-intro">
                <span className="login-totp-icon" aria-hidden="true"><Smartphone size={18} /></span>
                <div>
                  <strong>身份验证器动态码</strong>
                  <p>打开 Google Authenticator、Microsoft Authenticator 等身份验证器应用，输入为 Vantage 账号生成的 6 位动态码。动态码每 30 秒刷新一次，每个动态码仅可使用一次。</p>
                </div>
              </div>
              <label className="field" htmlFor="login-totp-code">
                <span className="field-label">6 位动态验证码</span>
                <span className="input-with-icon login-totp-input">
                  <KeyRound size={16} />
                  <input
                    ref={totpInputRef}
                    id="login-totp-code"
                    data-autofocus
                    type="text"
                    name="totp"
                    value={totpCode}
                    onChange={(event) => {
                      setTotpCode(event.target.value.replace(/\D/g, '').slice(0, 6));
                      if (totpError) setTotpError(null);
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
                    aria-invalid={Boolean(totpError) || totpExpired}
                    disabled={totpSubmitting || totpExpired}
                  />
                </span>
              </label>
              <p className="login-totp-hint" id="login-totp-hint">
                {totpExpired ? (
                  <>验证窗口已过期，请返回登录重新输入用户名和密码。</>
                ) : (
                  <>验证窗口剩余 <strong className="mono">{formatCountdown(totpRemaining)}</strong>；动态码或绑定密钥请勿透露给任何人。</>
                )}
              </p>

              {totpExpired ? (
                <div className="login-error" role="alert">
                  验证已超时，请返回登录重新输入用户名和密码。
                </div>
              ) : totpError ? (
                <div className="login-error" role="alert">
                  {totpError}
                </div>
              ) : null}

              <button type="submit" className="btn btn-primary login-submit" disabled={totpSubmitting || totpExpired}>
                {totpSubmitting ? <Spinner size={16} /> : <ShieldCheck size={16} />}
                {totpSubmitting ? '正在验证动态码…' : '验证并登录'}
                {!totpSubmitting && <ArrowRight size={16} className="login-submit-arrow" />}
              </button>
              <button type="button" className="btn btn-secondary login-totp-back" onClick={backToCredentials} disabled={totpSubmitting}>
                返回登录
              </button>
            </form>
          )}

          <div className="login-footnote">
            <LockKeyhole size={12} />
            <span>会话由 HttpOnly Cookie、CSRF 校验与操作审计保护</span>
          </div>
        </div>
      </section>
    </div>
  );
}
