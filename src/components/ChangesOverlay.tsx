import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Clock3,
  FileCheck2,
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
import { ApiRequestError, errorMessage } from '../api';
import { CHANGE_STATUS_META, RISK_META, cx, formatCountdown, formatDateTime, timeAgo } from '../lib/format';
import type { ChangeRecord } from '../../shared/types';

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
  const { user, mode, refreshUser } = useAuth();
  const toast = useToast();
  const [tab, setTab] = useState<'staged' | 'history'>('staged');
  const [submitting, setSubmitting] = useState(false);
  const [discardTarget, setDiscardTarget] = useState<ChangeRecord | null>(null);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaError, setMfaError] = useState<string | null>(null);
  const mfaInputRef = useRef<HTMLInputElement>(null);
  const applyBusyRef = useRef(false);
  const role = user?.role;
  const isAdmin = role === 'admin';
  const pending = state?.pendingConfirm ?? null;
  const staged = state?.staged ?? [];
  const history = state?.history ?? [];
  // MFA-enabled accounts must confirm high-risk apply with a fresh TOTP; the server stays authoritative.
  const requiresMfa = Boolean(user?.mfaEnabled) || mfaRequired;
  const applyTargetId = applyTarget?.id ?? null;

  useEffect(() => {
    setMfaRequired(false);
    setMfaCode('');
    setMfaError(null);
  }, [applyTargetId]);

  useEffect(() => {
    if (!applyTarget || !requiresMfa) return;
    const timer = window.setTimeout(() => mfaInputRef.current?.focus(), 90);
    return () => window.clearTimeout(timer);
  }, [applyTarget, requiresMfa]);

  const canDiscard = (change: ChangeRecord) => role === 'admin' || (role === 'operator' && change.actorId === user?.id);

  const handleDiscard = async () => {
    if (!discardTarget) return;
    setSubmitting(true);
    try {
      await discard(discardTarget.id);
      toast.info('已放弃暂存的更改，路由器配置未受影响。');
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
    if (mfaStep && !/^\d{6}$/.test(code)) {
      setMfaError('请输入身份验证器中的 6 位数字动态码。');
      mfaInputRef.current?.focus();
      return;
    }
    applyBusyRef.current = true;
    setSubmitting(true);
    setMfaError(null);
    try {
      await apply(applyTarget.id, mfaStep ? code : undefined);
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
        setMfaError('此高风险操作需要身份验证器动态码，请输入当前 6 位动态码后重试。');
        void refreshUser().catch(() => undefined);
        window.setTimeout(() => mfaInputRef.current?.focus(), 60);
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
    }
  };

  const historyView = useMemo(() => history, [history]);

  return (
    <>
      {drawerOpen &&
        createPortal(
          <Drawer
            open={drawerOpen}
            onClose={() => setDrawerOpen(false)}
            title="变更中心"
            subtitle="更改先暂存，由管理员应用并在限时内确认保留"
            icon={<History size={19} />}
            width={488}
            headerExtra={
              <Segmented
                ariaLabel="变更列表视图"
                value={tab}
                onChange={setTab}
                options={[
                  { value: 'staged', label: '待应用', count: staged.length },
                  { value: 'history', label: '历史记录', count: history.length },
                ]}
              />
            }
          >
            {user?.mfaEnabled && (
              <div className="change-mfa-indicator" role="note">
                <ShieldCheck size={15} aria-hidden="true" />
                <span>
                  <strong>高风险操作保护已开启</strong>
                  应用更改时需输入身份验证器动态码；确认保留无需重复验证。
                </span>
              </div>
            )}
            {tab === 'staged' ? (
              <div className="change-list">
                {pending && (
                  <Notice tone="warning" compact>
                    有一项更改正在等待确认保留。请先在页面顶部完成确认，之后才能应用其他更改。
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
                    description="在防火墙、路由或终端页面执行的修改会先出现在这里，应用前不会影响路由器。"
                  />
                )}
                {staged.map((change) => {
                  const busy = busyId === change.id;
                  return (
                    <article key={change.id} className="change-card">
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
                            onClick={() => setDiscardTarget(change)}
                            disabled={busy || submitting}
                          >
                            放弃更改
                          </button>
                        ) : (
                          <span className="change-readonly-note">{role === 'operator' ? '由其他操作员暂存' : '只读访客仅可查看'}</span>
                        )}
                        {isAdmin ? (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => requestApply(change)}
                            disabled={Boolean(pending) || busy || submitting}
                            title={pending ? '请先确认当前生效中的更改' : undefined}
                          >
                            应用更改
                          </button>
                        ) : (
                          <span className="change-readonly-note">应用需管理员权限</span>
                        )}
                      </div>
                    </article>
                  );
                })}
              </div>
            ) : (
              <div className="change-list">
                {historyView.length === 0 && (
                  <EmptyState icon={History} title="暂无变更历史" description="应用、放弃或回滚的更改会保留在这里，方便追溯。" />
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
                onClick={() => requestApply(staged[0])}
                disabled={Boolean(pending)}
                title={pending ? '请先确认当前生效中的更改' : undefined}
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
        open={Boolean(applyTarget)}
        onClose={cancelApply}
        title={requiresMfa ? '高风险操作 · 验证并应用' : '应用此变更？'}
        subtitle={requiresMfa ? '应用配置更改受双因素认证保护，请输入身份验证器动态码' : '配置将在路由器上立即生效，请先确认差异内容'}
        icon={requiresMfa ? <LockKeyhole size={20} /> : <AlertTriangle size={20} />}
        closeDisabled={submitting}
        size="md"
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={cancelApply} disabled={submitting}>
              取消
            </button>
            {requiresMfa ? (
              <button type="submit" form="changes-mfa-form" className="btn btn-primary" disabled={submitting}>
                {submitting ? <Spinner size={15} /> : <ShieldCheck size={15} />}
                {submitting ? '正在验证并应用…' : '验证并应用'}
              </button>
            ) : (
              <button type="button" className="btn btn-primary" onClick={handleApply} disabled={submitting}>
                {submitting ? <Spinner size={15} /> : <ShieldAlert size={15} />}
                {submitting ? '正在应用…' : '确认应用'}
              </button>
            )}
          </>
        }
      >
        {applyTarget && (
          <div className="apply-modal">
            <div className="apply-summary">
              <div className="change-title-row">
                <RiskBadge risk={applyTarget.risk} />
                <span className="change-time">{applyTarget.actorName} 暂存于 {formatDateTime(applyTarget.createdAt)}</span>
              </div>
              <h3>{applyTarget.title}</h3>
              <p>{applyTarget.summary}</p>
            </div>
            <DiffBlock diff={applyTarget.diff} />
            <Notice tone="warning" title={`${state?.confirmSeconds ?? 90} 秒提交确认保护`}>
              应用后配置立即生效，并在 {state?.confirmSeconds ?? 90} 秒内等待你确认保留。若超时未确认，VyOS 会自动回滚到应用前的配置。
              {mode === 'demo' && <span className="notice-extra">演示环境会在本地模拟相同的提交、确认与自动回滚流程。</span>}
            </Notice>
            {applyTarget.risk !== 'low' && (
              <div className="apply-risk-hint">
                <Clock3 size={14} />
                <span>该变更被标记为{RISK_META[applyTarget.risk].label}。如果涉及远程管理链路，请确保仍保有可恢复的控制通道。</span>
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
                <div className="changes-mfa-head">
                  <span className="changes-mfa-icon" aria-hidden="true"><LockKeyhole size={17} /></span>
                  <div>
                    <strong>高风险操作 · 双因素验证</strong>
                    <p>当前账号已启用 MFA。应用此配置变更前，请输入身份验证器中显示的 6 位动态码；动态码一经提交即失效，不可重复使用。</p>
                  </div>
                </div>
                <label className="field" htmlFor="changes-mfa-code">
                  <span className="field-label">身份验证器动态码</span>
                  <input
                    ref={mfaInputRef}
                    id="changes-mfa-code"
                    data-autofocus={requiresMfa ? true : undefined}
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
                {mfaError && (
                  <div className="changes-mfa-error" role="alert">
                    {mfaError}
                  </div>
                )}
              </form>
            )}
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(discardTarget)}
        onClose={() => { if (!submitting) setDiscardTarget(null); }}
        title="放弃这项更改？"
        subtitle="仅从暂存队列移除，不会对路由器产生任何影响。"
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
