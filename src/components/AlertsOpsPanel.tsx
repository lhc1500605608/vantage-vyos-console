import { useCallback, useEffect, useState } from 'react';
import {
  Bell,
  CheckCircle2,
  Clock3,
  RefreshCw,
  Send,
  ShieldAlert,
  TriangleAlert,
} from 'lucide-react';
import { api, ApiRequestError, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { formatDateTime } from '../lib/format';
import { Badge, EmptyState, LoadingState, Notice, Spinner } from './ui';
import type { AlertDelivery, AlertStatusView, AlertTestResult } from '../../shared/types';

type NoticeTone = 'info' | 'warning' | 'danger' | 'success';

interface ActionNotice {
  tone: NoticeTone;
  title: string;
  message: string;
}

/** The API slices recentDeliveries to 50; the ops card shows the newest 10 and says how many exist. */
const MAX_VISIBLE_DELIVERIES = 10;

function severityTone(severity: string): string {
  if (severity === 'critical') return 'critical';
  if (severity === 'warning') return 'warning';
  if (severity === 'info') return 'info';
  return 'neutral';
}

function severityLabel(severity: string): string {
  if (severity === 'critical') return '严重';
  if (severity === 'warning') return '警告';
  if (severity === 'info') return '信息';
  return severity || '未知级别';
}

function deliveryTone(status: string): string {
  if (status === 'delivered') return 'success';
  if (status === 'pending') return 'warning';
  if (status === 'failed') return 'danger';
  return 'neutral';
}

function deliveryLabel(status: string): string {
  if (status === 'delivered') return '已送达';
  if (status === 'pending') return '排队中';
  if (status === 'failed') return '失败';
  return status || '未知';
}

function deliveryTiming(delivery: AlertDelivery): string {
  // Pending deliveries show both the latest error and when the next retry is due.
  if (delivery.status === 'pending') {
    const parts: string[] = [];
    if (delivery.lastError) parts.push(delivery.lastError);
    if (delivery.nextAttemptAt !== null && delivery.nextAttemptAt !== undefined) parts.push(`下次重试 ${formatDateTime(delivery.nextAttemptAt, true)}`);
    if (parts.length > 0) return parts.join(' · ');
  }
  if (delivery.lastError) return delivery.lastError;
  if (delivery.deliveredAt !== null && delivery.deliveredAt !== undefined) return `送达 ${formatDateTime(delivery.deliveredAt, true)}`;
  if (delivery.nextAttemptAt !== null && delivery.nextAttemptAt !== undefined) return `下次重试 ${formatDateTime(delivery.nextAttemptAt, true)}`;
  if (delivery.attemptedAt !== null && delivery.attemptedAt !== undefined) return `尝试于 ${formatDateTime(delivery.attemptedAt, true)}`;
  return '—';
}

interface GuarddSummary {
  tone: 'success' | 'warning' | 'neutral' | 'danger';
  badge: string;
  detail: string;
  /** True only when the most recent guardd status sample succeeded. */
  live: boolean;
}

/** Map the E1 signals fields to truthful status copy; older backends without the new keys degrade cleanly. */
function guarddSummary(signals: AlertStatusView['signals']): GuarddSummary {
  const readable = signals.guarddStatusReadable === true;
  const hasNewFields = signals.guarddSupported !== undefined
    || signals.guarddSource !== undefined
    || signals.lastGuardCheckAt !== undefined
    || signals.lastGuardSuccessAt !== undefined
    || signals.guarddLastError !== undefined
    || signals.observedState !== undefined;
  if (readable) {
    return {
      tone: 'success',
      live: true,
      badge: 'guardd 只读状态直连（guardd_direct）',
      detail: '最新 guardd 事务状态来自 API socket 的只读查询；不修改 guardd，不发送 apply/confirm/rollback。',
    };
  }
  if (!hasNewFields) {
    return {
      tone: 'warning',
      live: false,
      badge: 'guardd 直接状态不可读（旧版后端）',
      detail: '当前后端未提供 guardd 直连状态字段，已回退为变更/审计信号（数据库回退）。',
    };
  }
  if (signals.guarddLastError === 'disabled') {
    return {
      tone: 'neutral',
      live: false,
      badge: 'guardd 直连状态未启用',
      detail: '未启用 guardd 直连状态（ALERT_GUARD_SOCKET=off 或未配置）：使用变更/审计信号（数据库回退）。',
    };
  }
  if (signals.guarddLastError === 'unsupported_status' || signals.guarddSupported === false) {
    return {
      tone: 'neutral',
      live: false,
      badge: '旧版 guardd 暂不支持只读状态',
      detail: '已降级为变更/审计信号（数据库回退）；不会把无法确认的 guardd 状态显示为正常或已恢复。',
    };
  }
  return {
    tone: 'warning',
    live: false,
    badge: 'guardd 状态暂不可读（降级）',
    detail: `本次未能直连 guardd 状态（${signals.guarddLastError || 'unreachable'}）：使用变更/审计信号（数据库回退）；最近一次观测不代表实时状态，也不视为已恢复。`,
  };
}

function guardStateTone(state: string): string {
  switch ((state || '').toUpperCase()) {
    case 'RESCUE_HOLD':
      return 'critical';
    case 'ROLLED_BACK':
      return 'warning';
    case 'COMMITTED':
      return 'success';
    case 'PREPARED':
    case 'APPLIED':
    case 'PROBATION':
      return 'info';
    default:
      return 'neutral';
  }
}

function timeOrDash(ts: number | null | undefined): string {
  return ts !== null && ts !== undefined ? formatDateTime(ts, true) : '—';
}

function describeTestResult(result: AlertTestResult): { notice: ActionNotice; toast: { kind: 'success' | 'warning' | 'error'; message: string; title: string } } {
  if (result.delivered) {
    const message = `测试告警已送达${result.httpStatus !== null && result.httpStatus !== undefined ? `（HTTP ${result.httpStatus}）` : ''}，共尝试 ${result.attempts} 次。`;
    return {
      notice: {
        tone: 'success',
        title: '测试告警已送达',
        message: `事件 ${result.eventId} · ${formatDateTime(result.createdAt, true)} · ${message}`,
      },
      toast: { kind: 'success', message, title: '测试告警已送达' },
    };
  }
  if (result.status === 'pending') {
    return {
      notice: {
        tone: 'warning',
        title: '测试告警待重试',
        message: `事件 ${result.eventId} 当前状态 pending（排队重试），已尝试 ${result.attempts} 次；将按重试策略自动重试。${result.lastError ? `最近错误：${result.lastError}` : ''}`,
      },
      toast: {
        kind: 'warning',
        message: `测试告警已进入重试队列（pending）${result.lastError ? `：${result.lastError}` : ''}。`,
        title: '测试告警待重试',
      },
    };
  }
  const reason = result.lastError ?? '投递失败';
  return {
    notice: {
      tone: 'danger',
      title: '测试告警未送达',
      message: `事件 ${result.eventId} 状态 ${result.status}，已尝试 ${result.attempts} 次${result.httpStatus !== null && result.httpStatus !== undefined ? `，HTTP ${result.httpStatus}` : ''}；错误：${reason}。`,
    },
    toast: {
      kind: 'error',
      message: `测试告警未送达：${reason}${result.httpStatus !== null && result.httpStatus !== undefined ? `（HTTP ${result.httpStatus}）` : ''}`,
      title: '测试告警失败',
    },
  };
}

/**
 * Admin-only production ops alert panel (A1: GET /api/alerts/status, POST /api/alerts/test, POST /api/alerts/check).
 * The parent only mounts this for administrators, so non-admin sessions never request admin endpoints.
 */
export function AlertsOpsPanel({
  backendSupportsAlerts = true,
  refreshToken = 0,
}: {
  /**
   * The Go API advertises `meta.features`; the legacy Node demo server omits it and has no
   * /api/alerts routes. Without this gate every /system visit would issue a guaranteed 404.
   */
  backendSupportsAlerts?: boolean;
  /** Bumped by the page-level Refresh button so alert status reloads together with the rest of the page. */
  refreshToken?: number;
}) {
  const toast = useToast();
  // A manual "重新检测" (re-probe) is the only way an unsupported legacy backend is ever contacted;
  // the resulting 404 is handled as "未启用/不可用" without breaking the page.
  const [probeRequested, setProbeRequested] = useState(false);
  const shouldFetch = backendSupportsAlerts || probeRequested;
  const [status, setStatus] = useState<AlertStatusView | null>(null);
  const [loading, setLoading] = useState<boolean>(shouldFetch);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [testBusy, setTestBusy] = useState(false);
  const [checkBusy, setCheckBusy] = useState(false);
  const [actionNotice, setActionNotice] = useState<ActionNotice | null>(null);

  const fetchStatus = useCallback(async (background: boolean) => {
    if (background) setRefreshing(true);
    try {
      const view = await api<AlertStatusView>('/alerts/status');
      setStatus(view);
      setError(null);
      setErrorStatus(null);
    } catch (err) {
      if (err instanceof ApiRequestError) {
        setErrorStatus(err.status);
        setError(
          err.status === 404
            ? '当前后端未提供告警状态接口（/api/alerts/status 返回 404）：告警模块未启用或后端版本较旧。'
            : err.status === 403
              ? '当前账号无权读取生产运维告警状态（仅管理员可访问）。'
              : err.message,
        );
      } else {
        setErrorStatus(0);
        setError(errorMessage(err));
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (!shouldFetch) {
      setLoading(false);
      return;
    }
    void fetchStatus(false);
  }, [shouldFetch, fetchStatus]);

  // Poll while the endpoint is usable; a legacy backend (404) or a permission error is not retried in a loop.
  useEffect(() => {
    if (!shouldFetch || errorStatus === 404 || errorStatus === 403) return;
    const timer = window.setInterval(() => {
      void fetchStatus(true);
    }, 20000);
    return () => window.clearInterval(timer);
  }, [shouldFetch, errorStatus, fetchStatus]);

  useEffect(() => {
    if (!shouldFetch || !refreshToken) return;
    void fetchStatus(true);
  }, [refreshToken, shouldFetch, fetchStatus]);

  const retryProbe = () => {
    setError(null);
    setLoading(true);
    if (!shouldFetch) {
      setProbeRequested(true);
    } else {
      void fetchStatus(false);
    }
  };

  const handleTest = async () => {
    if (testBusy || checkBusy) return;
    setTestBusy(true);
    setActionNotice(null);
    try {
      const result = await api<AlertTestResult>('/alerts/test', { method: 'POST' });
      const { notice, toast: toastSpec } = describeTestResult(result);
      setActionNotice(notice);
      if (toastSpec.kind === 'success') toast.success(toastSpec.message, toastSpec.title);
      else if (toastSpec.kind === 'warning') toast.warning(toastSpec.message, toastSpec.title);
      else toast.error(toastSpec.message, toastSpec.title);
      await fetchStatus(true);
    } catch (err) {
      if (err instanceof ApiRequestError && (err.status === 503 || err.code === 'ALERTS_NOT_CONFIGURED')) {
        const message = err.message || '未配置外发告警 Webhook（ALERT_WEBHOOK_URL），无法发送测试告警。';
        setActionNotice({
          tone: 'warning',
          title: '未配置外发告警（HTTP 503）',
          message: `${message} 请在 root API 环境（如 deploy/go/api.env）配置 ALERT_WEBHOOK_URL 后重启 API；控制台不接收任意 Webhook 地址。`,
        });
        toast.error(message, '未配置外发告警');
        // Refresh so the card reflects the still-unconfigured state (enabled=false).
        void fetchStatus(true);
      } else {
        const message = errorMessage(err);
        setActionNotice({ tone: 'danger', title: '发送测试告警失败', message });
        toast.error(message, '发送测试告警失败');
      }
    } finally {
      setTestBusy(false);
    }
  };

  const handleCheck = async () => {
    if (checkBusy || testBusy) return;
    setCheckBusy(true);
    setActionNotice(null);
    try {
      const view = await api<AlertStatusView>('/alerts/check', { method: 'POST' });
      setStatus(view);
      setError(null);
      setErrorStatus(null);
      setActionNotice({
        tone: 'success',
        title: '已立即采样',
        message: `主机健康与变更信号已采样${view.lastCheckAt !== null && view.lastCheckAt !== undefined ? `（${formatDateTime(view.lastCheckAt, true)}）` : ''}，告警状态已更新。`,
      });
      toast.success('已立即采样主机健康与变更信号，告警状态已更新。', '采样完成');
      void fetchStatus(true);
    } catch (err) {
      const message = errorMessage(err);
      setActionNotice({ tone: 'danger', title: '立即采样失败', message });
      toast.error(message, '立即采样失败');
    } finally {
      setCheckBusy(false);
    }
  };

  const enabled = Boolean(status?.enabled && status?.configured);
  const busy = testBusy || checkBusy;
  const guarddInfo = status ? guarddSummary(status.signals) : null;
  const observedState = status?.signals.observedState ?? null;

  return (
    <section className="card alerts-ops-card" aria-label="生产运维告警" data-alerts-state={status ? (enabled ? 'enabled' : 'disabled') : shouldFetch && errorStatus === 404 ? 'unavailable' : 'unknown'}>
      <div className="card-head">
        <div>
          <div className="card-title"><Bell size={16} />生产运维告警</div>
          <div className="card-sub">外发 Webhook 通道、主机阈值与变更/回滚信号（仅管理员可查看）</div>
        </div>
        <div className="alerts-head-actions">
          {status && (
            <Badge tone={enabled ? 'success' : 'neutral'} dot>{enabled ? '告警已启用' : '外发通道未配置'}</Badge>
          )}
          {shouldFetch && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void fetchStatus(true)}
              disabled={loading || refreshing || busy}
              title="刷新告警状态与投递历史"
            >
              <RefreshCw size={14} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
          )}
        </div>
      </div>

      <div className="card-body alerts-ops-body">
        {!shouldFetch && !status && (
          <EmptyState
            compact
            icon={Bell}
            title="告警状态不可用（旧版后端或未启用告警模块）"
            description={
              <>
                当前后端未声明告警能力（/api/alerts 管理接口仅由新版 Go API 提供）。配置 <code>ALERT_WEBHOOK_URL</code> 并使用包含告警模块的 Go API 后，这里会显示外发通道、阈值、队列与投递历史；旧后端不会被反复探测。
              </>
            }
            action={
              <button type="button" className="btn btn-secondary btn-sm" onClick={retryProbe}>
                <RefreshCw size={14} /> 重新检测
              </button>
            }
          />
        )}

        {shouldFetch && loading && !status && (
          <LoadingState label="正在读取生产运维告警状态…" rows={3} />
        )}

        {shouldFetch && !loading && !status && error && (
          errorStatus === 404 ? (
            <EmptyState
              compact
              icon={Bell}
              title="告警模块未启用或后端版本较旧"
              description={
                <>
                  {error} 这不会影响设备、服务、审计与配置快照等既有功能；告警未启用时不会外发任何通知。
                </>
              }
              action={
                <button type="button" className="btn btn-secondary btn-sm" onClick={retryProbe}>
                  <RefreshCw size={14} /> 重新检测
                </button>
              }
            />
          ) : (
            <Notice tone="danger" title="读取告警状态失败" compact>
              {error}
              <div className="alerts-retry-row">
                <button type="button" className="btn btn-secondary btn-sm" onClick={retryProbe}>
                  <RefreshCw size={14} /> 重试
                </button>
              </div>
            </Notice>
          )
        )}

        {status && (
          <>
            {error && (
              <Notice tone="warning" compact title="刷新告警状态失败">
                {error} 已保留上次读取的状态，可能不是最新。
              </Notice>
            )}

            {!enabled && (
              <Notice tone="info" compact title="外发告警未配置">
                未设置 <code>ALERT_WEBHOOK_URL</code>（或告警模块被停用）时，后台不采样也不外发。控制台不接受任意 Webhook 地址输入，也不回显密钥；请在 root API 环境（如 <code>deploy/go/api.env</code>）配置后重启 API。
              </Notice>
            )}

            <dl className="alerts-facts">
              <div className="alerts-fact alerts-fact-channel">
                <dt>外发通道</dt>
                <dd>
                  <div className="alerts-channel-row">
                    <Badge tone="neutral">{(status.channel.type || 'webhook').toUpperCase()}</Badge>
                    <code className="mono alerts-channel-url" title="URL 已在服务端脱敏">{status.channel.url || '未配置'}</code>
                    <Badge tone={status.channel.signing ? 'success' : 'neutral'} dot>
                      {status.channel.signing ? 'HMAC 签名已配置' : '未配置签名'}
                    </Badge>
                    {status.channel.hasQuery && <Badge tone="warning">原 URL 含查询参数（已隐藏）</Badge>}
                  </div>
                  <span className="alerts-channel-note">
                    URL 始终脱敏为 <code>scheme://host/…</code>，不显示路径与查询令牌；签名密钥不回显。通道由 root API 环境变量 <code>ALERT_WEBHOOK_URL</code> / <code>ALERT_WEBHOOK_SECRET</code> 决定。
                  </span>
                </dd>
              </div>
              <div className="alerts-fact">
                <dt>实例 / 主机</dt>
                <dd>{status.instance || '未设置'} · <span className="mono">{status.hostname || '未设置'}</span></dd>
              </div>
              <div className="alerts-fact">
                <dt>最低告警级别</dt>
                <dd>{severityLabel(status.minSeverity)} <code className="mono">{status.minSeverity || '—'}</code></dd>
              </div>
              <div className="alerts-fact">
                <dt>主机阈值</dt>
                <dd>内存 ≥ {status.thresholds.memoryPercent}% · 磁盘 ≥ {status.thresholds.diskPercent}% · 温度 ≥ {status.thresholds.temperatureC} °C</dd>
              </div>
              <div className="alerts-fact">
                <dt>冷却 / 超时 / 采样间隔</dt>
                <dd>冷却 {status.cooldownSeconds} 秒 · 超时 {status.timeoutMs} ms · 每 {status.intervalSeconds} 秒采样</dd>
              </div>
              <div className="alerts-fact">
                <dt>重试策略</dt>
                <dd>起始 {status.retry.baseSeconds} 秒 · 上限 {status.retry.maxSeconds} 秒 · 最多 {status.retry.maxAttempts} 次</dd>
              </div>
              <div className="alerts-fact">
                <dt>后台 worker</dt>
                <dd className="alerts-inline-badges">
                  <Badge tone={status.workerRunning ? 'success' : 'neutral'} dot>{status.workerRunning ? 'worker 运行中' : 'worker 未运行'}</Badge>
                </dd>
              </div>
              <div className="alerts-fact">
                <dt>最近采样</dt>
                <dd className="mono">{status.lastCheckAt !== null && status.lastCheckAt !== undefined ? formatDateTime(status.lastCheckAt, true) : '尚未采样'}</dd>
              </div>
              <div className="alerts-fact">
                <dt>投递队列</dt>
                <dd className="alerts-queue-row">
                  <span className={status.queue.pending > 0 ? 'alerts-queue is-pending' : 'alerts-queue'}><em>待投递</em><strong>{status.queue.pending}</strong></span>
                  <span className={status.queue.failed > 0 ? 'alerts-queue is-failed' : 'alerts-queue'}><em>失败</em><strong>{status.queue.failed}</strong></span>
                </dd>
              </div>
            </dl>

            <div className="alerts-actions">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleCheck()}
                disabled={busy}
                title="立即采样主机健康与变更/回滚信号并更新告警状态"
              >
                {checkBusy ? <Spinner size={14} /> : <RefreshCw size={14} />}
                立即采样
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handleTest()}
                disabled={busy}
                title="真实尝试向已配置的 Webhook 投递一条测试告警并记录审计日志"
              >
                {testBusy ? <Spinner size={14} /> : <Send size={14} />}
                发送测试告警
              </button>
              <span className="alerts-action-hint">
                “立即采样”运行一次主机健康与变更信号检查；“发送测试告警”会真实尝试向已配置 Webhook 投递测试事件（不发送任意 URL，服务端记录审计日志）。
              </span>
            </div>

            {actionNotice && (
              <Notice tone={actionNotice.tone} compact title={actionNotice.title}>
                {actionNotice.message}
              </Notice>
            )}

            <div className="alerts-columns">
              <section className="alerts-panel" aria-label="当前活动告警条件">
                <div className="alerts-panel-head">
                  <h4><TriangleAlert size={14} aria-hidden="true" />当前活动条件</h4>
                  <span className="alerts-panel-count">{status.activeConditions.length} 条</span>
                </div>
                {status.activeConditions.length === 0 ? (
                  <p className="alerts-empty">当前没有活动告警条件。</p>
                ) : (
                  <ul className="alerts-condition-list">
                    {status.activeConditions.map((condition) => (
                      <li key={condition.key} className="alerts-condition-row">
                        <div className="alerts-condition-top">
                          <Badge tone={severityTone(condition.severity)} dot>{severityLabel(condition.severity)}</Badge>
                          <strong>{condition.title}</strong>
                          <code className="mono alerts-condition-key">{condition.key}</code>
                        </div>
                        {condition.message && <p className="alerts-condition-msg">{condition.message}</p>}
                        <div className="alerts-condition-meta">
                          <span>持续自 {condition.activeSince !== null && condition.activeSince !== undefined ? formatDateTime(condition.activeSince, true) : '—'}</span>
                          <span>最近通知 {condition.lastNotifiedAt !== null && condition.lastNotifiedAt !== undefined ? formatDateTime(condition.lastNotifiedAt, true) : '尚未通知'}</span>
                          <Badge tone={condition.notified ? 'success' : 'info'}>{condition.notified ? '已通知' : '待通知'}</Badge>
                          {condition.lastEventId && <code className="mono alerts-event-id" title={condition.lastEventId}>{condition.lastEventId}</code>}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="alerts-panel alerts-signal-panel" aria-label="guardd 状态与变更告警信号">
                <div className="alerts-panel-head">
                  <h4><ShieldAlert size={14} aria-hidden="true" />guardd 状态与变更/回滚信号</h4>
                </div>
                <div className="alerts-guardd-head">
                  <Badge tone={guarddInfo?.tone ?? 'neutral'} dot>{guarddInfo?.badge ?? 'guardd 状态未知'}</Badge>
                  {status.signals.guarddSource && (
                    <code className="mono alerts-guardd-source" title="guardd_direct = 直连只读查询；database_fallback = 变更/审计信号回退">{status.signals.guarddSource}</code>
                  )}
                </div>
                <p className="alerts-guardd-detail">{guarddInfo?.detail}</p>

                {(status.signals.lastGuardCheckAt !== undefined || status.signals.lastGuardSuccessAt !== undefined) && (
                  <div className="alerts-guardd-times">
                    <span>最近采样尝试 <strong className="mono">{timeOrDash(status.signals.lastGuardCheckAt)}</strong></span>
                    <span>最近成功观测 <strong className="mono">{timeOrDash(status.signals.lastGuardSuccessAt)}</strong></span>
                  </div>
                )}

                {observedState ? (
                  <div className="alerts-guard-state" data-guardd-live={guarddInfo?.live ? 'true' : 'false'}>
                    <div className="alerts-guard-state-head">
                      <span>{guarddInfo?.live ? 'guardd 当前事务状态（直连只读）' : '最近一次观测（非实时）'}</span>
                      <Badge tone={guardStateTone(observedState.state)} dot>
                        <span className="mono">{observedState.state || '未知状态'}</span>
                      </Badge>
                    </div>
                    <dl className="alerts-guard-fields">
                      <div><dt>活动事务</dt><dd>{observedState.active ? <Badge tone="warning">active</Badge> : <span>无活动事务</span>}</dd></div>
                      <div><dt>事务 ID</dt><dd className="mono">{observedState.txId || '—'}</dd></div>
                      <div><dt>发起来源</dt><dd className="mono">{observedState.origin || '—'}</dd></div>
                      <div><dt>重试次数</dt><dd className="mono">{observedState.retries}</dd></div>
                      <div><dt>观测时间</dt><dd className="mono">{timeOrDash(observedState.observedAt)}</dd></div>
                      {observedState.confirmMinutes > 0 && <div><dt>确认窗口</dt><dd className="mono">{observedState.confirmMinutes} 分钟</dd></div>}
                      {observedState.remainingSeconds > 0 && <div><dt>剩余确认时间</dt><dd className="mono">{observedState.remainingSeconds} 秒</dd></div>}
                      {observedState.deadline !== null && observedState.deadline !== undefined && <div><dt>截止时间</dt><dd className="mono">{formatDateTime(observedState.deadline, true)}</dd></div>}
                      {observedState.createdAt !== null && observedState.createdAt !== undefined && <div><dt>创建时间</dt><dd className="mono">{formatDateTime(observedState.createdAt, true)}</dd></div>}
                      {observedState.appliedAt !== null && observedState.appliedAt !== undefined && <div><dt>应用时间</dt><dd className="mono">{formatDateTime(observedState.appliedAt, true)}</dd></div>}
                    </dl>
                    {observedState.operationSummary && (
                      <p className="alerts-guard-line"><span>操作摘要</span>{observedState.operationSummary}</p>
                    )}
                    {observedState.reason && (
                      <p className="alerts-guard-line"><span>原因</span>{observedState.reason}</p>
                    )}
                    {observedState.error && (
                      <p className="alerts-guard-line is-error"><span>错误</span>{observedState.error}</p>
                    )}
                    {!guarddInfo?.live && (
                      <p className="alerts-guard-stale">
                        当前无法直连 guardd：以上为最近一次成功观测（{timeOrDash(observedState.observedAt)}），不代表当前实时状态，也不视为已恢复正常。
                      </p>
                    )}
                  </div>
                ) : (
                  <p className="alerts-guard-nostate">
                    {guarddInfo?.live ? 'guardd 直连正常，但尚未返回事务状态。' : '尚无 guardd 事务状态可展示；不会推断为正常或已恢复。'}
                  </p>
                )}

                <p className="alerts-signal-note">
                  {status.signals.note || '变更告警只读推导自持久化变更记录与审计日志，不修改 guardd。'}
                </p>
                <div className="alerts-signal-sources">
                  <span>{guarddInfo?.live ? '只读通知来源（guardd 直连 + 数据库回退）' : '只读通知来源（数据库回退）'}</span>
                  {status.signals.sources.length === 0 ? (
                    <em>未提供</em>
                  ) : (
                    status.signals.sources.map((source) => <code key={source} className="mono">{source}</code>)
                  )}
                </div>
                <p className="alerts-signal-foot">
                  guardd 直连与数据库回滚信号在去重窗口内会合并重复回滚告警；guardd 状态回到 IDLE 不发送恢复告警。本卡片只读展示告警配置、条件与投递结果：不修改 guardd、不执行 VyOS 命令、不向未配置的地址投递；通知只来自上面的只读来源、guardd 状态与主机阈值采样。
                </p>
              </section>
            </div>

            <section className="alerts-deliveries" aria-label="最近投递记录">
              <div className="alerts-panel-head">
                <h4><Clock3 size={14} aria-hidden="true" />最近投递历史</h4>
                <span className="alerts-panel-count">
                  {status.recentDeliveries.length > MAX_VISIBLE_DELIVERIES
                    ? `显示最近 ${MAX_VISIBLE_DELIVERIES} / 共 ${status.recentDeliveries.length} 条`
                    : `共 ${status.recentDeliveries.length} 条`}
                </span>
              </div>
              {status.recentDeliveries.length === 0 ? (
                <p className="alerts-empty">暂无投递记录。发送测试告警或触发活动条件后，投递与重试结果会显示在这里。</p>
              ) : (
                <div className="table-wrap alerts-table-wrap">
                  <table className="data-table alerts-table">
                    <thead>
                      <tr>
                        <th style={{ width: 150 }}>记录时间</th>
                        <th>告警 / 事件</th>
                        <th style={{ width: 82 }}>级别</th>
                        <th style={{ width: 92 }}>状态</th>
                        <th style={{ width: 60 }}>尝试</th>
                        <th style={{ width: 66 }}>HTTP</th>
                        <th>错误 / 重试 / 送达</th>
                      </tr>
                    </thead>
                    <tbody>
                      {status.recentDeliveries.slice(0, MAX_VISIBLE_DELIVERIES).map((delivery, index) => (
                        <tr key={`${delivery.eventId}-${index}`}>
                          <td><span className="cell-muted audit-time">{formatDateTime(delivery.createdAt, true)}</span></td>
                          <td>
                            <div className="alerts-delivery-copy">
                              <strong>{delivery.title || delivery.event || '未命名事件'}</strong>
                              <span className="mono">{delivery.event || '—'}</span>
                              {delivery.message && <em title={delivery.message}>{delivery.message}</em>}
                            </div>
                          </td>
                          <td><Badge tone={severityTone(delivery.severity)}>{severityLabel(delivery.severity)}</Badge></td>
                          <td>
                            <Badge tone={deliveryTone(delivery.status)} dot>{deliveryLabel(delivery.status)}</Badge>
                          </td>
                          <td><span className="mono">{delivery.attempts}</span></td>
                          <td><span className="mono cell-muted">{delivery.httpStatus !== null && delivery.httpStatus !== undefined ? delivery.httpStatus : '—'}</span></td>
                          <td>
                            <span className={delivery.lastError ? 'alerts-delivery-error' : 'cell-muted'}>
                              {deliveryTiming(delivery)}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {status.queue.failed > 0 && (
              <p className="alerts-queue-foot">
                <CheckCircle2 size={13} aria-hidden="true" />
                当前有 {status.queue.failed} 条投递处于失败状态，将按重试策略继续重试；详情见上方投递历史中的错误列。
              </p>
            )}
          </>
        )}
      </div>
    </section>
  );
}
