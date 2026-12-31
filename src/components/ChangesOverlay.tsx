import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Clock3,
  FileCheck2,
  Fingerprint,
  History,
  Layers,
  LockKeyhole,
  ShieldAlert,
  ShieldCheck,
  Timer,
  XCircle,
} from 'lucide-react';
import { Drawer, Modal, Notice, Segmented, Spinner, EmptyState } from './ui';
import { useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { api, ApiRequestError, errorMessage } from '../api';
import { CHANGE_STATUS_META, RISK_META, cx, formatCountdown, formatDateTime, timeAgo } from '../lib/format';
import {
  getPasskeyAssertion,
  passkeyErrorMessage,
  type IdentityMfaStatus,
  type PasskeyListResult,
  type PasskeyLoginOptionsResult,
} from '../lib/passkeys';
import type { ChangeRecord, WebAuthnStepUpResult } from '../../shared/types';
import '../styles/changes-inline.css';

interface StepUpMethods {
  loaded: boolean;
  totp: boolean;
  passkey: boolean;
}

function DiffBlock({ diff }: { diff: string }) {
  return (
    <pre className="diff-block" aria-label="配置差异">
      {diff.split('\n').map((line, index) => {
        const first = line.charAt(0);
        const kind = first === '+' ? 'add' : first === '-' ? 'del' : first === '~' ? 'mod' : 'plain';
        return (
          <span key={index} className={`diff-line diff-${kind}`}>
            {line || ' '}
          </span>
        );
      })}
    </pre>
  );
}

function RiskBadge({ risk }: { risk: ChangeRecord['risk'] }) {
  const meta = RISK_META[risk];
  return <span className={`badge badge-${meta.tone}`}>{meta.label}</span>;
}

export function ChangesConfirmBanner() {
  const { state, busyId, confirm, refresh } = useChanges();
  const { user } = useAuth();
  const toast = useToast();
  const pending = state?.pendingConfirm ?? null;
  const [now, setNow] = useState(() => Date.now());
  const expiredFor = useRef<string | null>(null);

  useEffect(() => {
    if (!pending) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [pending]);

  useEffect(() => {
    if (!pending) {
      expiredFor.current = null;
      return;
    }
    const remaining = (pending.confirmDeadline ?? 0) - now;
    if (remaining <= 0 && expiredFor.current !== pending.id) {
      expiredFor.current = pending.id;
      const timeout = window.setTimeout(() => void refresh(true), 1100);
      return () => window.clearTimeout(timeout);
    }
  }, [pending, now, refresh]);

  if (!pending) return null;
  const remaining = Math.max(0, (pending.confirmDeadline ?? Date.now()) - now);
  const urgent = remaining <= 15_000;
  const isAdmin = user?.role === 'admin';
  const busy = busyId === pending.id;

  const handleConfirm = async () => {
    try {
      const result = await confirm(pending.id);
      if (result.warnings?.length) toast.warning(result.warnings.join('；'), '配置已保留，但请注意');
      else toast.success('更改已确认保留，并已保存到启动配置。', '配置已生效');
    } catch (error) {
      toast.error(errorMessage(error), '确认失败');
      void refresh();
    }
  };

  return (
    <div className="confirm-banner-wrap">
      <div className={cx('confirm-banner', urgent && 'is-urgent')} role="status" aria-live="polite">
        <span className="confirm-banner-icon">
          {remaining > 0 ? <Timer size={19} /> : <XCircle size={19} />}
        </span>
        <div className="confirm-banner-copy">
          <strong>{remaining > 0 ? '更改已生效，等待确认保留' : '确认超时，正在自动回滚'}</strong>
          <span>
            {pending.title}
            {remaining > 0 ? ' · 未确认将由 VyOS 自动回滚' : ' · 正在恢复应用前的配置'}
          </span>
        </div>
        <span className={cx('confirm-countdown', urgent && 'is-urgent')} aria-label={`剩余 ${Math.ceil(remaining / 1000)} 秒`}>
          {formatCountdown(remaining)}
        </span>
        {isAdmin ? (
          <button type="button" className="btn btn-confirm" onClick={handleConfirm} disabled={busy || remaining <= 0}>
            {busy ? <Spinner size={15} /> : <CheckCircle2 size={15} />}
            {remaining > 0 ? '保留更改' : '回滚中…'}
          </button>
        ) : (
          <span className="confirm-banner-role">等待管理员确认</span>
        )}
      </div>
    </div>
  );
}

export function ChangesOverlay() {
  const { state, loading, busyId, drawerOpen, setDrawerOpen, applyTarget, requestApply, cancelApply, discard, apply, refresh } = useChanges();
  const { user, refreshUser } = useAuth();
  const toast = useToast();
  const [tab, setTab] = useState<'staged' | 'history'>('staged');
  const [submitting, setSubmitting] = useState(false);
  const [discardTarget, setDiscardTarget] = useState<ChangeRecord | null>(null);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [stepUpMethods, setStepUpMethods] = useState<StepUpMethods>({ loaded: false, totp: false, passkey: false });
  const [activeMfaMethod, setActiveMfaMethod] = useState<'totp' | 'passkey' | null>(null);
  const mfaInputRef = useRef<HTMLInputElement>(null);
  const passkeyButtonRef = useRef<HTMLButtonElement>(null);
  const inlineConfirmRef = useRef<HTMLDivElement>(null);
  const applyTriggerRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const applyBusyRef = useRef(false);
  const role = user?.role;
  const isAdmin = role === 'admin';
  const pending = state?.pendingConfirm ?? null;
  const staged = state?.staged ?? [];
  const history = state?.history ?? [];
  // MFA-enabled accounts must confirm high-risk apply with a fresh TOTP code or a passkey assertion; the server stays authoritative.
  const requiresMfa = Boolean(user?.mfaEnabled) || mfaRequired;
  const applyTargetId = applyTarget?.id ?? null;
  const confirmSeconds = state?.confirmSeconds ?? 90;

  // Moving the inline confirmation to another change discards any proof, error or pending lookup from the previous one.
  useEffect(() => {
    setMfaRequired(false);
    setMfaCode('');
    setMfaError(null);
    setActiveMfaMethod(null);
    setStepUpMethods({ loaded: false, totp: false, passkey: false });
  }, [applyTargetId]);

  useEffect(() => {
    if (!applyTargetId || !requiresMfa) return;
    let cancelled = false;
    const controller = new AbortController();
    setStepUpMethods({ loaded: false, totp: false, passkey: false });
    void Promise.allSettled([
      api<IdentityMfaStatus>('/auth/mfa', { signal: controller.signal }),
      api<PasskeyListResult>('/auth/webauthn/credentials', { signal: controller.signal }),
    ]).then(([mfaResult, credentialResult]) => {
      if (cancelled) return;
      const mfaInfo = mfaResult.status === 'fulfilled' ? mfaResult.value : null;
      const credentialInfo = credentialResult.status === 'fulfilled' ? credentialResult.value : null;
      const passkey = credentialInfo
        ? Boolean(credentialInfo.available && credentialInfo.credentials?.length)
        : Boolean(mfaInfo?.mfaMethods?.includes('passkey'));
      const totp = mfaInfo ? Boolean(mfaInfo.totpEnabled) : true;
      setStepUpMethods({ loaded: true, totp, passkey });
    });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [applyTargetId, requiresMfa]);

  useEffect(() => {
    if (!applyTargetId || !requiresMfa || !stepUpMethods.loaded) return;
    const timer = window.setTimeout(() => {
      if (stepUpMethods.totp) mfaInputRef.current?.focus();
      else if (stepUpMethods.passkey) passkeyButtonRef.current?.focus();
      else inlineConfirmRef.current?.focus({ preventScroll: true });
    }, 90);
    return () => window.clearTimeout(timer);
  }, [applyTargetId, requiresMfa, stepUpMethods.loaded, stepUpMethods.totp, stepUpMethods.passkey]);

  useEffect(() => {
    if (!applyTargetId) return;
    const timer = window.setTimeout(() => {
      inlineConfirmRef.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }, 120);
    return () => window.clearTimeout(timer);
  }, [applyTargetId]);

  useEffect(() => {
    if (!applyTargetId || requiresMfa) return;
    const timer = window.setTimeout(() => {
      inlineConfirmRef.current?.focus({ preventScroll: true });
    }, 140);
    return () => window.clearTimeout(timer);
  }, [applyTargetId, requiresMfa]);

  // Esc dismisses the inline confirmation first (returning focus to its trigger); a second Esc closes the drawer through its own handler.
  useEffect(() => {
    if (!applyTargetId) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      event.preventDefault();
      event.stopPropagation();
      if (applyBusyRef.current) return;
      cancelApply();
      window.setTimeout(() => applyTriggerRefs.current.get(applyTargetId)?.focus({ preventScroll: true }), 0);
    };
    document.addEventListener('keydown', onKeyDown, true);
    return () => document.removeEventListener('keydown', onKeyDown, true);
  }, [applyTargetId, cancelApply]);

  // Close an orphaned confirmation when the change leaves the staged queue (applied, discarded or rolled back elsewhere).
  useEffect(() => {
    if (!applyTargetId || submitting || !state) return;
    if (!state.staged.some((change) => change.id === applyTargetId)) cancelApply();
  }, [applyTargetId, submitting, state, cancelApply]);

  const canDiscard = (change: ChangeRecord) => role === 'admin' || (role === 'operator' && change.actorId === user?.id);

  const openApplyConfirm = (change: ChangeRecord) => {
    if (applyBusyRef.current || pending) return;
    setTab('staged');
    requestApply(change);
    setDrawerOpen(true);
  };

  const dismissApplyConfirm = () => {
    if (applyBusyRef.current) return;
    const id = applyTargetId;
    cancelApply();
    if (id) window.setTimeout(() => applyTriggerRefs.current.get(id)?.focus({ preventScroll: true }), 0);
  };

  const handleTabChange = (next: 'staged' | 'history') => {
    if (applyBusyRef.current) return;
    if (next !== 'staged') cancelApply();
    setTab(next);
  };

  const handleDrawerClose = () => {
    if (applyBusyRef.current) return;
    cancelApply();
    setDrawerOpen(false);
  };

  const openDiscardConfirm = (change: ChangeRecord) => {
    if (applyBusyRef.current) return;
    if (applyTargetId) cancelApply();
    setDiscardTarget(change);
  };

  const handleDiscard = async () => {
    if (!discardTarget) return;
    setSubmitting(true);
    try {
      await discard(discardTarget.id);
      toast.info('已放弃更改，路由器配置未受影响。');
      setDiscardTarget(null);
    } catch (error) {
      toast.error(errorMessage(error), '放弃失败');
    } finally {
      setSubmitting(false);
    }
  };

  const handleApply = async () => {
    if (!applyTarget || applyBusyRef.current) return;
    const mfaStep = requiresMfa;
    const code = mfaCode.trim();
    if (mfaStep) {
      if (!stepUpMethods.loaded) return;
      if (!stepUpMethods.totp) {
        setMfaError(stepUpMethods.passkey
          ? '未启用动态码，请使用通行密钥验证。'
          : '没有可用的验证方式，请先在“账户安全”中设置。');
        return;
      }
      if (!/^\d{6}$/.test(code)) {
        setMfaError('请输入 6 位动态码。');
        mfaInputRef.current?.focus();
        return;
      }
    }
    applyBusyRef.current = true;
    setSubmitting(true);
    setActiveMfaMethod(mfaStep ? 'totp' : null);
    setMfaError(null);
    try {
      await apply(applyTarget.id, mfaStep ? { totpCode: code } : undefined);
      setMfaCode('');
      setMfaError(null);
      setMfaRequired(false);
      toast.success(`“${applyTarget.title}”已生效，请在 ${state?.confirmSeconds ?? 90} 秒内确认保留。`, '更改已应用');
      cancelApply();
      setDrawerOpen(false);
      setTab('staged');
    } catch (error) {
      // A submitted TOTP step is consumed even when the apply itself fails, so never reuse the code.
      if (mfaStep) setMfaCode('');
      if (error instanceof ApiRequestError && error.code === 'MFA_REQUIRED') {
        setMfaRequired(true);
        setMfaError('高风险操作需双因素验证，请输入动态码或使用通行密钥。');
        void refreshUser().catch(() => undefined);
        return;
      }
      if (mfaStep && error instanceof ApiRequestError && ['MFA_INVALID_CODE', 'MFA_UNAVAILABLE', 'MFA_NOT_ENABLED'].includes(error.code)) {
        if (error.code === 'MFA_NOT_ENABLED') void refreshUser().catch(() => undefined);
        setMfaError(errorMessage(error));
        window.setTimeout(() => mfaInputRef.current?.focus(), 60);
        return;
      }
      toast.error(errorMessage(error), '应用失败');
      void refresh();
    } finally {
      applyBusyRef.current = false;
      setSubmitting(false);
      setActiveMfaMethod(null);
    }
  };

  const handlePasskeyApply = async () => {
    if (!applyTarget || applyBusyRef.current) return;
    if (!stepUpMethods.loaded || !stepUpMethods.passkey) {
      setMfaError('未绑定通行密钥，请使用动态码验证。');
      return;
    }
    let proofIssued = false;
    applyBusyRef.current = true;
    setSubmitting(true);
    setActiveMfaMethod('passkey');
    setMfaError(null);
    try {
      const optionsResult = await api<PasskeyLoginOptionsResult>('/auth/webauthn/step-up/options', { method: 'POST', body: {} });
      if (!optionsResult?.challengeId || !optionsResult.options) {
        setMfaError('验证服务响应异常，请重试。');
        return;
      }
      const response = await getPasskeyAssertion(optionsResult.options);
      const proof = await api<WebAuthnStepUpResult>('/auth/webauthn/step-up/verify', {
        method: 'POST',
        body: { challengeId: optionsResult.challengeId, response },
      });
      const passkeyToken = typeof proof?.passkeyToken === 'string' ? proof.passkeyToken.trim() : '';
      if (!passkeyToken) {
        setMfaError('通行密钥验证未完成，请重新验证。');
        return;
      }
      proofIssued = true;
      await apply(applyTarget.id, { passkeyToken });
      setMfaCode('');
      setMfaError(null);
      setMfaRequired(false);
      toast.success(`“${applyTarget.title}”已生效，请在 ${state?.confirmSeconds ?? 90} 秒内确认保留。`, '更改已应用');
      cancelApply();
      setDrawerOpen(false);
      setTab('staged');
    } catch (error) {
      if (!proofIssued) {
        if (error instanceof ApiRequestError && error.code === 'MFA_REQUIRED') {
          setMfaRequired(true);
          setMfaError('高风险操作需双因素验证，请重新验证。');
          void refreshUser().catch(() => undefined);
          return;
        }
        if (error instanceof ApiRequestError && ['MFA_NOT_ENABLED', 'WEBAUTHN_UNAVAILABLE', 'UNAUTHENTICATED'].includes(error.code)) {
          void refreshUser().catch(() => undefined);
        }
        setMfaError(passkeyErrorMessage(error));
        return;
      }
      // The action token is single-use and may already be consumed; always ask for a fresh verification on retry.
      if (error instanceof ApiRequestError && ['MFA_REQUIRED', 'MFA_PASSKEY_INVALID', 'MFA_INVALID_CODE', 'MFA_UNAVAILABLE', 'MFA_NOT_ENABLED'].includes(error.code)) {
        if (error.code === 'MFA_REQUIRED') setMfaRequired(true);
        if (error.code === 'MFA_NOT_ENABLED') void refreshUser().catch(() => undefined);
        setMfaError(errorMessage(error));
        void refresh();
        return;
      }
      toast.error(errorMessage(error), '应用失败');
      void refresh();
    } finally {
      applyBusyRef.current = false;
      setSubmitting(false);
      setActiveMfaMethod(null);
    }
  };

  const historyView = useMemo(() => history, [history]);

  return (
    <>
      {drawerOpen &&
        createPortal(
          <Drawer
            open={drawerOpen}
            onClose={handleDrawerClose}
            variant="sheet"
            title="变更中心"
            subtitle="更改先暂存，应用后限时确认保留"
            icon={<History size={18} />}
            width={660}
            headerExtra={
              <div className="changes-sheet-toolbar">
                <Segmented
                  ariaLabel="变更列表视图"
                  value={tab}
                  onChange={handleTabChange}
                  options={[
                    { value: 'staged', label: '待应用', count: staged.length },
                    { value: 'history', label: '历史记录', count: history.length },
                  ]}
                  className="segmented-sm"
                />
                <div className="changes-sheet-meta">
                  <span className="changes-meta-chip">
                    <Clock3 size={12} aria-hidden="true" />
                    {confirmSeconds}s 自动回滚保护
                  </span>
                  {pending && (
                    <span className="changes-meta-chip is-pending">
                      <Timer size={12} aria-hidden="true" />
                      1 项待确认
                    </span>
                  )}
                </div>
              </div>
            }
          >
            {user?.mfaEnabled && (
              <div className="change-mfa-indicator" role="note">
                <ShieldCheck size={15} aria-hidden="true" />
                <span>
                  <strong>高风险操作保护已开启</strong>
                  应用更改需动态码或通行密钥验证，确认保留无需验证。
                </span>
              </div>
            )}
            {tab === 'staged' ? (
              <div className="change-list">
                {pending && (
                  <Notice tone="warning" compact>
                    有更改待确认保留，请先在页面顶部完成确认，再应用其他更改。
                  </Notice>
                )}
                {loading && staged.length === 0 && (
                  <div className="inline-loading">
                    <Spinner size={16} /> 正在读取变更队列…
                  </div>
                )}
                {!loading && staged.length === 0 && (
                  <EmptyState
                    icon={FileCheck2}
                    title="没有待应用的更改"
                    description="页面上的修改会先暂存在这里，应用后才生效。"
                  />
                )}
                {staged.map((change) => {
                  const busy = busyId === change.id;
                  const confirming = applyTargetId === change.id;
                  return (
                    <article key={change.id} className={cx('change-card', confirming && 'is-confirming')}>
                      <div className="change-card-head">
                        <div className="change-title-row">
                          <RiskBadge risk={change.risk} />
                          <span className="change-time">{timeAgo(change.createdAt)}</span>
                        </div>
                        <h3>{change.title}</h3>
                        <p>{change.summary}</p>
                        <div className="change-meta">
                          <span>{change.actorName} 暂存</span>
                          <span className="meta-sep">·</span>
                          <span>{change.operationsCount} 项配置操作</span>
                        </div>
                      </div>
                      <DiffBlock diff={change.diff} />
                      <div className="change-actions">
                        {canDiscard(change) ? (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => openDiscardConfirm(change)}
                            disabled={busy || submitting}
                          >
                            放弃更改
                          </button>
                        ) : (
                          <span className="change-readonly-note">{role === 'operator' ? '由其他操作员暂存' : '只读访客仅可查看'}</span>
                        )}
                        {isAdmin ? (
                          <button
                            ref={(node) => {
                              if (node) applyTriggerRefs.current.set(change.id, node);
                              else applyTriggerRefs.current.delete(change.id);
                            }}
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => openApplyConfirm(change)}
                            disabled={Boolean(pending) || busy || submitting}
                            aria-expanded={confirming}
                            aria-controls={confirming ? 'change-inline-confirm' : undefined}
                            title={pending ? '请先确认当前生效的更改' : undefined}
                          >
                            应用更改
                          </button>
                        ) : (
                          <span className="change-readonly-note">应用需管理员权限</span>
                        )}
                      </div>
                      {confirming && (
                        <div
                          ref={inlineConfirmRef}
                          id="change-inline-confirm"
                          className="change-inline-confirm"
                          role="region"
                          aria-label={`确认应用：${change.title}`}
                          tabIndex={-1}
                        >
                          <div className="change-inline-head">
                            <span className="change-inline-icon" aria-hidden="true">
                              {requiresMfa ? <LockKeyhole size={16} /> : <AlertTriangle size={16} />}
                            </span>
                            <div className="change-inline-heading">
                              <strong>{requiresMfa ? '高风险操作 · 验证并应用' : '应用此变更？'}</strong>
                              <p className="change-inline-note">
                                <strong>{confirmSeconds} 秒提交确认保护</strong>：应用后立即生效，超时未确认将自动回滚。
                              </p>
                            </div>
                          </div>
                          {change.risk !== 'low' && (
                            <div className="change-inline-risk">
                              <Clock3 size={14} aria-hidden="true" />
                              <span>风险等级：{RISK_META[change.risk].label}。如涉及远程管理链路，请确保仍有可恢复的控制通道。</span>
                            </div>
                          )}
                          {requiresMfa && (
                            <form
                              id="changes-mfa-form"
                              className="changes-mfa"
                              onSubmit={(event) => {
                                event.preventDefault();
                                void handleApply();
                              }}
                              noValidate
                            >
                              {!stepUpMethods.loaded ? (
                                <div className="changes-mfa-loading" role="status">
                                  <Spinner size={15} /> 正在检查验证方式…
                                </div>
                              ) : (
                                <>
                                  {stepUpMethods.totp && (
                                    <label className="field" htmlFor="changes-mfa-code">
                                      <span className="field-label">身份验证器动态码</span>
                                      <input
                                        ref={mfaInputRef}
                                        id="changes-mfa-code"
                                        data-autofocus={stepUpMethods.totp ? true : undefined}
                                        className="input mono changes-mfa-input"
                                        type="text"
                                        name="totpCode"
                                        value={mfaCode}
                                        onChange={(event) => {
                                          setMfaCode(event.target.value.replace(/\D/g, '').slice(0, 6));
                                          if (mfaError) setMfaError(null);
                                        }}
                                        placeholder="000000"
                                        inputMode="numeric"
                                        pattern="[0-9]*"
                                        maxLength={6}
                                        autoComplete="one-time-code"
                                        aria-label="变更确认动态码"
                                        aria-invalid={Boolean(mfaError)}
                                        spellCheck={false}
                                        autoCorrect="off"
                                        disabled={submitting}
                                      />
                                    </label>
                                  )}
                                  {stepUpMethods.passkey && stepUpMethods.totp && (
                                    <div className="changes-mfa-passkey-alt">
                                      <button
                                        id="changes-mfa-passkey-button"
                                        type="button"
                                        className="btn btn-secondary changes-mfa-passkey-button"
                                        onClick={() => void handlePasskeyApply()}
                                        disabled={submitting}
                                      >
                                        {submitting && activeMfaMethod === 'passkey' ? <Spinner size={15} /> : <Fingerprint size={15} />}
                                        {submitting && activeMfaMethod === 'passkey' ? '正在验证通行密钥…' : '验证通行密钥并应用'}
                                      </button>
                                      <p className="changes-mfa-passkey-hint">或使用通行密钥验证，仅对本次应用有效。</p>
                                    </div>
                                  )}
                                  {stepUpMethods.passkey && !stepUpMethods.totp && (
                                    <div className="changes-mfa-passkey-note">
                                      <Fingerprint size={16} aria-hidden="true" />
                                      <span>使用通行密钥验证身份，请按浏览器或系统提示完成验证。</span>
                                    </div>
                                  )}
                                  {!stepUpMethods.totp && !stepUpMethods.passkey && (
                                    <div className="changes-mfa-unavailable" role="note">
                                      <ShieldAlert size={16} aria-hidden="true" />
                                      <span>没有可用的验证方式，请先在“账户安全”中绑定。</span>
                                    </div>
                                  )}
                                </>
                              )}
                              {mfaError && (
                                <div className="changes-mfa-error" role="alert">
                                  {mfaError}
                                </div>
                              )}
                            </form>
                          )}
                          <div className="change-inline-actions">
                            <button type="button" className="btn btn-secondary btn-sm" onClick={dismissApplyConfirm} disabled={submitting}>
                              取消
                            </button>
                            {requiresMfa ? (
                              !stepUpMethods.loaded ? (
                                <button type="button" className="btn btn-primary btn-sm" disabled>
                                  <Spinner size={15} /> 正在检查验证方式…
                                </button>
                              ) : stepUpMethods.totp ? (
                                <button type="submit" form="changes-mfa-form" className="btn btn-primary btn-sm" disabled={submitting}>
                                  {submitting && activeMfaMethod === 'totp' ? <Spinner size={15} /> : <ShieldCheck size={15} />}
                                  {submitting && activeMfaMethod === 'totp' ? '正在验证并应用…' : '验证并应用'}
                                </button>
                              ) : stepUpMethods.passkey ? (
                                <button
                                  ref={passkeyButtonRef}
                                  id="changes-mfa-passkey-button"
                                  type="button"
                                  className="btn btn-primary btn-sm changes-mfa-passkey-button changes-mfa-passkey-submit"
                                  onClick={() => void handlePasskeyApply()}
                                  disabled={submitting}
                                >
                                  {submitting && activeMfaMethod === 'passkey' ? <Spinner size={15} /> : <Fingerprint size={15} />}
                                  {submitting && activeMfaMethod === 'passkey' ? '正在验证并应用…' : '验证通行密钥并应用'}
                                </button>
                              ) : (
                                <button type="button" className="btn btn-primary btn-sm" disabled>
                                  <ShieldAlert size={15} /> 暂无可用验证方式
                                </button>
                              )
                            ) : (
                              <button type="button" className="btn btn-primary btn-sm" onClick={handleApply} disabled={submitting}>
                                {submitting ? <Spinner size={15} /> : <ShieldAlert size={15} />}
                                {submitting ? '正在应用…' : '确认应用'}
                              </button>
                            )}
                          </div>
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            ) : (
              <div className="change-list">
                {historyView.length === 0 && (
                  <EmptyState icon={History} title="暂无变更历史" description="应用、放弃或回滚的更改会记录在这里。" />
                )}
                {historyView.map((change) => {
                  const status = CHANGE_STATUS_META[change.status];
                  return (
                    <article key={change.id} className="history-card">
                      <div className="history-card-top">
                        <span className={`badge badge-${status.tone}`}>{status.label}</span>
                        <span className="change-time">{formatDateTime(change.resolvedAt ?? change.confirmedAt ?? change.appliedAt ?? change.createdAt)}</span>
                      </div>
                      <h3>{change.title}</h3>
                      <p>{change.summary}</p>
                      <div className="change-meta">
                        <span>{change.actorName}</span>
                        {change.confirmDeadline && change.status === 'reverted' && (
                          <>
                            <span className="meta-sep">·</span>
                            <span>自动回滚保护</span>
                          </>
                        )}
                      </div>
                      {change.note && (
                        <div className={cx('history-note', change.status === 'reverted' && 'is-reverted')}>
                          {change.note}
                        </div>
                      )}
                      <details className="history-diff">
                        <summary>查看配置差异</summary>
                        <DiffBlock diff={change.diff} />
                      </details>
                    </article>
                  );
                })}
              </div>
            )}
          </Drawer>,
          document.body,
        )}

      {staged.length > 0 && !drawerOpen && !applyTarget && (
        <div className="change-dock" role="region" aria-label="待应用更改">
          <span className="dock-icon">
            <Layers size={18} />
          </span>
          <div className="dock-copy">
            <strong>{staged.length} 项更改等待应用</strong>
            <span>{staged[0].title}</span>
          </div>
          <div className="dock-actions">
            {isAdmin && staged.length === 1 && (
              <button
                type="button"
                className="dock-btn dock-btn-accent"
                onClick={() => openApplyConfirm(staged[0])}
                disabled={Boolean(pending)}
                title={pending ? '请先确认当前生效的更改' : undefined}
              >
                应用更改
              </button>
            )}
            <button type="button" className={cx('dock-btn', !(isAdmin && staged.length === 1) && 'dock-btn-accent')} onClick={() => setDrawerOpen(true)}>
              {staged.length === 1 ? '查看差异' : '查看并应用'}
            </button>
          </div>
        </div>
      )}

      <Modal
        open={Boolean(discardTarget)}
        onClose={() => { if (!submitting) setDiscardTarget(null); }}
        title="放弃这项更改？"
        subtitle="仅从暂存队列移除，不影响路由器。"
        icon={<AlertTriangle size={20} />}
        size="sm"
        closeDisabled={submitting}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setDiscardTarget(null)} disabled={submitting}>
              保留
            </button>
            <button type="button" className="btn btn-danger" onClick={handleDiscard} disabled={submitting}>
              {submitting && <Spinner size={15} />}
              放弃更改
            </button>
          </>
        }
      >
        {discardTarget && (
          <div className="discard-summary">
            <strong>{discardTarget.title}</strong>
            <p>{discardTarget.summary}</p>
          </div>
        )}
      </Modal>
    </>
  );
}
