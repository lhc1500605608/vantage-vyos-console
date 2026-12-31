import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  Bell,
  CheckCircle2,
  Clock3,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  Settings2,
  ShieldAlert,
  Trash2,
  TriangleAlert,
} from 'lucide-react';
import { api, ApiRequestError, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { formatDateTime } from '../lib/format';
import { Badge, ConfirmDialog, EmptyState, InlineLoading, LoadingState, Modal, Notice, Spinner, Switch } from './ui';
import type {
  AlertChannelBodyMode,
  AlertChannelConfig,
  AlertChannelHeaderView,
  AlertChannelList,
  AlertChannelMethod,
  AlertDelivery,
  AlertStatusView,
  AlertTestResult,
} from '../../shared/types';

type NoticeTone = 'info' | 'warning' | 'danger' | 'success';

interface ActionNotice {
  tone: NoticeTone;
  title: string;
  message: string;
}

interface ChannelHeaderRow {
  name: string;
  value: string;
}

interface ChannelForm {
  id: string | null;
  name: string;
  url: string;
  secret: string;
  enabled: boolean;
  clearSecret: boolean;
  secretConfigured: boolean;
  method: AlertChannelMethod;
  bodyMode: AlertChannelBodyMode;
  headerRows: ChannelHeaderRow[];
  clearHeaders: boolean;
  existingHeaders: AlertChannelHeaderView[];
  bodyTemplate: string;
  existingBodyConfigured: boolean;
}

const CHANNEL_METHODS: AlertChannelMethod[] = ['POST', 'PUT', 'PATCH'];
const BODY_MODE_OPTIONS: { value: AlertChannelBodyMode; label: string }[] = [
  { value: 'vantage', label: 'Vantage 事件 JSON（默认）' },
  { value: 'json', label: '自定义 JSON' },
  { value: 'form', label: '表单（x-www-form-urlencoded）' },
  { value: 'text', label: '纯文本' },
];
const BODY_MODE_LABELS: Record<AlertChannelBodyMode, string> = {
  vantage: 'Vantage JSON',
  json: '自定义 JSON',
  form: '表单',
  text: '纯文本',
};
const CHANNEL_HEADER_LIMIT = 32;
const BODY_TEMPLATE_PLACEHOLDERS = '{{event}} {{title}} {{message}} {{severity}} {{timestamp}} {{payload}}';

function normalizeChannelMethod(value?: string): AlertChannelMethod {
  return value === 'PUT' || value === 'PATCH' ? value : 'POST';
}

function normalizeChannelBodyMode(value?: string): AlertChannelBodyMode {
  return value === 'json' || value === 'form' || value === 'text' ? value : 'vantage';
}

function channelBodyModeLabel(value?: string): string {
  return BODY_MODE_LABELS[normalizeChannelBodyMode(value)];
}

function bodyTemplatePlaceholder(mode: AlertChannelBodyMode): string {
  if (mode === 'json') return '{"event":"{{event}}","title":"{{title}}","message":"{{message}}","payload":{{payload}}}';
  if (mode === 'form') return 'event={{event}}&title={{title}}&message={{message}}';
  if (mode === 'text') return '[{{severity}}] {{title}} — {{message}}';
  return '';
}

function bodyTemplateHint(mode: AlertChannelBodyMode): string {
  if (mode === 'json') return '占位符按 JSON 字符串转义；{{payload}} 原样插入完整事件 JSON（不加引号）。';
  if (mode === 'form') return '每个占位符按 application/x-www-form-urlencoded 编码。';
  if (mode === 'text') return '占位符按原样插入，{{payload}} 为完整事件 JSON。';
  return '';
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
      badge: 'guardd 状态（直连）',
      detail: '直连只读查询 guardd 事务状态。',
    };
  }
  if (!hasNewFields) {
    return {
      tone: 'warning',
      live: false,
      badge: 'guardd 状态不可读（旧版后端）',
      detail: '当前后端不支持直连查询，已改用变更与审计记录。',
    };
  }
  if (signals.guarddLastError === 'disabled') {
    return {
      tone: 'neutral',
      live: false,
      badge: 'guardd 直连状态未启用',
      detail: '未启用 guardd 直连状态（ALERT_GUARD_SOCKET=off 或未配置），已改用变更与审计记录。',
    };
  }
  if (signals.guarddLastError === 'unsupported_status' || signals.guarddSupported === false) {
    return {
      tone: 'neutral',
      live: false,
      badge: '旧版 guardd 不支持只读状态',
      detail: '旧版 guardd 不支持只读状态，已改用变更与审计记录。',
    };
  }
  return {
    tone: 'warning',
    live: false,
    badge: 'guardd 状态暂不可读',
    detail: `无法直连 guardd（${signals.guarddLastError || 'unreachable'}），已改用变更与审计记录；以下为最近一次观测，并非实时状态。`,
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

function channelTargetsLine(result: AlertTestResult): string {
  const channels = result.channels ?? [];
  if (channels.length === 0) return '';
  return channels.map((channel) => `${channel.channelName} ${deliveryLabel(channel.status)}`).join('；');
}

function describeTestResult(result: AlertTestResult): { notice: ActionNotice; toast: { kind: 'success' | 'warning' | 'error'; message: string; title: string } } {
  const channels = result.channels ?? [];
  const multi = channels.length > 1;
  const deliveredCount = channels.filter((channel) => channel.status === 'delivered').length;
  const targetsLine = channelTargetsLine(result);
  if (result.delivered) {
    const message = multi
      ? `测试告警已送达全部 ${channels.length} 个通道。`
      : `测试告警已送达${result.httpStatus !== null && result.httpStatus !== undefined ? `（HTTP ${result.httpStatus}）` : ''}，共尝试 ${result.attempts} 次。`;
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
        message: multi
          ? `事件 ${result.eventId} 已送达 ${deliveredCount}/${channels.length} 个通道，其余等待重试；已尝试 ${result.attempts} 次。${targetsLine}`
          : `事件 ${result.eventId} 正在等待重试，已尝试 ${result.attempts} 次，将按重试策略自动重试。${result.lastError ? `最近错误：${result.lastError}` : ''}`,
      },
      toast: {
        kind: 'warning',
        message: multi
          ? `已送达 ${deliveredCount}/${channels.length} 个通道，其余等待重试。`
          : `测试告警等待重试（pending）${result.lastError ? `：${result.lastError}` : ''}。`,
        title: '测试告警待重试',
      },
    };
  }
  const reason = result.lastError ?? '投递失败';
  return {
    notice: {
      tone: 'danger',
      title: multi ? '测试告警未送达所有通道' : '测试告警未送达',
      message: multi
        ? `事件 ${result.eventId} 已送达 ${deliveredCount}/${channels.length} 个通道，共尝试 ${result.attempts} 次：${targetsLine}`
        : `事件 ${result.eventId} 状态 ${result.status}，已尝试 ${result.attempts} 次${result.httpStatus !== null && result.httpStatus !== undefined ? `，HTTP ${result.httpStatus}` : ''}；错误：${reason}。`,
    },
    toast: {
      kind: 'error',
      message: multi
        ? `已送达 ${deliveredCount}/${channels.length} 个通道。${targetsLine}`
        : `测试告警未送达：${reason}${result.httpStatus !== null && result.httpStatus !== undefined ? `（HTTP ${result.httpStatus}）` : ''}`,
      title: '测试告警失败',
    },
  };
}

/** Concise outcome for a per-channel test (POST /api/alerts/channels/{id}/test). */
function describeChannelTestResult(result: AlertTestResult): ActionNotice {
  const channel = result.channels?.[0];
  const name = channel?.channelName ?? '通道';
  const http = result.httpStatus !== null && result.httpStatus !== undefined ? `HTTP ${result.httpStatus}` : '';
  if (result.delivered) {
    return { tone: 'success', title: `“${name}”测试已送达`, message: `${http ? `${http}，` : ''}共尝试 ${result.attempts} 次。` };
  }
  if (result.status === 'pending') {
    return {
      tone: 'warning',
      title: `“${name}”测试待重试`,
      message: `已尝试 ${result.attempts} 次，将按重试策略自动重试${result.lastError ? `；最近错误：${result.lastError}` : ''}。`,
    };
  }
  return {
    tone: 'danger',
    title: `“${name}”测试未送达`,
    message: `${deliveryLabel(result.status)}${http ? `（${http}）` : ''}${result.lastError ? `：${result.lastError}` : ''}。`,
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

  // Webhook channel configuration modal (admin-only APIs).
  const [configOpen, setConfigOpen] = useState(false);
  const [channels, setChannels] = useState<AlertChannelConfig[]>([]);
  const [channelsLoading, setChannelsLoading] = useState(false);
  const [channelsLoaded, setChannelsLoaded] = useState(false);
  const [channelsError, setChannelsError] = useState<string | null>(null);
  const [channelsErrorStatus, setChannelsErrorStatus] = useState<number | null>(null);
  const [encryptionAvailable, setEncryptionAvailable] = useState(true);
  const [channelForm, setChannelForm] = useState<ChannelForm | null>(null);
  const [channelFormError, setChannelFormError] = useState<string | null>(null);
  const [channelSaving, setChannelSaving] = useState(false);
  const [channelRowBusy, setChannelRowBusy] = useState<string | null>(null);
  const [channelTestNotice, setChannelTestNotice] = useState<{ id: string; notice: ActionNotice } | null>(null);
  const [deleteChannelTarget, setDeleteChannelTarget] = useState<AlertChannelConfig | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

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
            ? '当前后端未启用告警模块或版本较旧。'
            : err.status === 403
              ? '仅管理员可查看运维告警。'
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

  const loadChannels = useCallback(async () => {
    setChannelsLoading(true);
    try {
      const list = await api<AlertChannelList>('/alerts/channels');
      setChannels(list.channels);
      setEncryptionAvailable(list.encryptionAvailable);
      setChannelsError(null);
      setChannelsErrorStatus(null);
    } catch (err) {
      if (err instanceof ApiRequestError) {
        setChannelsErrorStatus(err.status);
        setChannelsError(
          err.status === 404
            ? '当前后端不支持通道配置。'
            : err.status === 403
              ? '仅管理员可配置 Webhook 通道。'
              : err.message,
        );
      } else {
        setChannelsErrorStatus(0);
        setChannelsError(errorMessage(err));
      }
    } finally {
      setChannelsLoaded(true);
      setChannelsLoading(false);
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
        const message = err.message || '未配置可用的外发告警 Webhook 通道，无法发送测试告警。';
        setActionNotice({
          tone: 'warning',
          title: '未配置外发告警',
          message: `${message} 可在“配置通道”中添加并启用通道。`,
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

  const openChannelConfig = () => {
    setConfigOpen(true);
    setChannelForm(null);
    setChannelFormError(null);
    setChannelTestNotice(null);
    void loadChannels();
  };

  const closeChannelConfig = () => {
    if (channelSaving || deleteBusy) return;
    setConfigOpen(false);
    setChannelForm(null);
    setChannelFormError(null);
  };

  const startAddChannel = () => {
    setChannelForm({
      id: null,
      name: '',
      url: '',
      secret: '',
      enabled: true,
      clearSecret: false,
      secretConfigured: false,
      method: 'POST',
      bodyMode: 'vantage',
      headerRows: [],
      clearHeaders: false,
      existingHeaders: [],
      bodyTemplate: '',
      existingBodyConfigured: false,
    });
    setChannelFormError(null);
    setChannelTestNotice(null);
  };

  const startEditChannel = (channel: AlertChannelConfig) => {
    setChannelForm({
      id: channel.id,
      name: channel.name,
      url: '',
      secret: '',
      enabled: channel.enabled,
      clearSecret: false,
      secretConfigured: channel.secretConfigured,
      method: normalizeChannelMethod(channel.method),
      bodyMode: normalizeChannelBodyMode(channel.bodyMode),
      headerRows: [],
      clearHeaders: false,
      existingHeaders: channel.headers ?? [],
      bodyTemplate: '',
      existingBodyConfigured: Boolean(channel.bodyConfigured),
    });
    setChannelFormError(null);
  };

  const updateHeaderRow = (index: number, patch: Partial<ChannelHeaderRow>) => {
    if (!channelForm) return;
    setChannelForm({
      ...channelForm,
      headerRows: channelForm.headerRows.map((row, rowIndex) => (rowIndex === index ? { ...row, ...patch } : row)),
    });
  };

  const addHeaderRow = () => {
    if (!channelForm || channelForm.clearHeaders || channelForm.headerRows.length >= CHANNEL_HEADER_LIMIT) return;
    setChannelForm({ ...channelForm, headerRows: [...channelForm.headerRows, { name: '', value: '' }] });
  };

  const removeHeaderRow = (index: number) => {
    if (!channelForm) return;
    setChannelForm({ ...channelForm, headerRows: channelForm.headerRows.filter((_, rowIndex) => rowIndex !== index) });
  };

  const submitChannelForm = async (event: FormEvent) => {
    event.preventDefault();
    if (!channelForm || channelSaving) return;
    const headerRows = channelForm.clearHeaders
      ? []
      : channelForm.headerRows
        .map((row) => ({ name: row.name.trim(), value: row.value.trim() }))
        .filter((row) => row.name !== '' || row.value !== '');
    const customBody = channelForm.bodyMode !== 'vantage';
    const hasTemplate = channelForm.bodyTemplate.trim() !== '';
    if (customBody && !hasTemplate && !(channelForm.id && channelForm.existingBodyConfigured)) {
      setChannelFormError('请输入请求体模板。');
      return;
    }
    setChannelSaving(true);
    setChannelFormError(null);
    try {
      if (channelForm.id) {
        const body: Record<string, unknown> = {
          name: channelForm.name.trim(),
          enabled: channelForm.enabled,
          method: channelForm.method,
          bodyMode: channelForm.bodyMode,
        };
        if (channelForm.url.trim() !== '') body.url = channelForm.url.trim();
        if (channelForm.clearSecret) body.clearSecret = true;
        else if (channelForm.secret.trim() !== '') body.secret = channelForm.secret;
        if (channelForm.clearHeaders) body.headers = [];
        else if (headerRows.length > 0) body.headers = headerRows;
        if (customBody && hasTemplate) body.bodyTemplate = channelForm.bodyTemplate;
        await api<AlertChannelConfig>(`/alerts/channels/${encodeURIComponent(channelForm.id)}`, { method: 'PUT', body });
        toast.success(`通道“${channelForm.name.trim()}”已更新。`, '通道已更新');
      } else {
        const body: Record<string, unknown> = {
          name: channelForm.name.trim(),
          url: channelForm.url.trim(),
          secret: channelForm.secret,
          enabled: channelForm.enabled,
          method: channelForm.method,
          bodyMode: channelForm.bodyMode,
          headers: headerRows,
        };
        if (customBody) body.bodyTemplate = channelForm.bodyTemplate;
        await api<AlertChannelConfig>('/alerts/channels', { method: 'POST', body });
        toast.success(`通道“${channelForm.name.trim()}”已添加。`, '通道已添加');
      }
      setChannelForm(null);
      setChannelTestNotice(null);
      await Promise.all([loadChannels(), fetchStatus(true)]);
    } catch (err) {
      const message = errorMessage(err);
      setChannelFormError(message);
      toast.error(message, channelForm.id ? '保存通道失败' : '添加通道失败');
    } finally {
      setChannelSaving(false);
    }
  };

  const toggleChannel = async (channel: AlertChannelConfig, next: boolean) => {
    if (channelRowBusy || channelSaving || deleteBusy) return;
    setChannelRowBusy(`toggle:${channel.id}`);
    try {
      await api<AlertChannelConfig>(`/alerts/channels/${encodeURIComponent(channel.id)}`, { method: 'PUT', body: { enabled: next } });
      toast.success(
        next ? `已启用“${channel.name}”，新告警会投递到此通道。` : `已停用“${channel.name}”，后续告警不再发送到此通道。`,
        next ? '通道已启用' : '通道已停用',
      );
      setChannelTestNotice(null);
      await Promise.all([loadChannels(), fetchStatus(true)]);
    } catch (err) {
      toast.error(errorMessage(err), '更新通道失败');
    } finally {
      setChannelRowBusy(null);
    }
  };

  const testChannel = async (channel: AlertChannelConfig) => {
    if (channelRowBusy || channelSaving || deleteBusy || testBusy || checkBusy) return;
    setChannelRowBusy(`test:${channel.id}`);
    setChannelTestNotice(null);
    try {
      const result = await api<AlertTestResult>(`/alerts/channels/${encodeURIComponent(channel.id)}/test`, { method: 'POST' });
      const notice = describeChannelTestResult(result);
      setChannelTestNotice({ id: channel.id, notice });
      if (notice.tone === 'success') toast.success(notice.message, notice.title);
      else if (notice.tone === 'warning') toast.warning(notice.message, notice.title);
      else toast.error(notice.message, notice.title);
      await fetchStatus(true);
    } catch (err) {
      const message = errorMessage(err);
      setChannelTestNotice({ id: channel.id, notice: { tone: 'danger', title: `“${channel.name}”测试失败`, message } });
      toast.error(message, '测试通道失败');
    } finally {
      setChannelRowBusy(null);
    }
  };

  const confirmDeleteChannel = async () => {
    if (!deleteChannelTarget || deleteBusy) return;
    setDeleteBusy(true);
    try {
      await api<{ ok: boolean }>(`/alerts/channels/${encodeURIComponent(deleteChannelTarget.id)}`, { method: 'DELETE' });
      toast.success(`通道“${deleteChannelTarget.name}”已删除。`, '通道已删除');
      if (channelForm?.id === deleteChannelTarget.id) setChannelForm(null);
      if (channelTestNotice?.id === deleteChannelTarget.id) setChannelTestNotice(null);
      setDeleteChannelTarget(null);
      await Promise.all([loadChannels(), fetchStatus(true)]);
    } catch (err) {
      toast.error(errorMessage(err), '删除通道失败');
    } finally {
      setDeleteBusy(false);
    }
  };

  const enabled = Boolean(status?.enabled && status?.configured);
  const busy = testBusy || checkBusy;
  const guarddInfo = status ? guarddSummary(status.signals) : null;
  const observedState = status?.signals.observedState ?? null;
  const formOpen = channelForm !== null;
  // Backward compatibility: older backends only return the single env `channel`.
  const channelsForDisplay: AlertChannelConfig[] = status
    ? (status.channels ?? (status.channel.url
      ? [{
          id: 'env',
          name: '环境变量通道',
          source: 'env',
          type: status.channel.type || 'webhook',
          scheme: status.channel.scheme,
          host: status.channel.host,
          url: status.channel.url,
          hasQuery: status.channel.hasQuery,
          enabled: true,
          secretConfigured: status.channel.signing,
          editable: false,
          method: 'POST',
          headers: [],
          bodyMode: 'vantage',
          bodyConfigured: false,
          createdAt: null,
          updatedAt: null,
        }]
      : []))
    : [];

  return (
    <section className="card alerts-ops-card" aria-label="生产运维告警" data-alerts-state={status ? (enabled ? 'enabled' : 'disabled') : shouldFetch && errorStatus === 404 ? 'unavailable' : 'unknown'}>
      <div className="card-head">
        <div>
          <div className="card-title"><Bell size={16} />生产运维告警</div>
          <div className="card-sub">外发 Webhook、主机阈值与变更信号（仅管理员）</div>
        </div>
        <div className="alerts-head-actions">
          {status && (
            <Badge tone={enabled ? 'success' : 'neutral'} dot>{enabled ? '告警已启用' : '外发通道未配置'}</Badge>
          )}
          {shouldFetch && status && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={openChannelConfig}
              title="添加、编辑或测试 Webhook 通道"
            >
              <Settings2 size={14} />
              配置通道
            </button>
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
            title="告警状态不可用"
            description={
              <>
                当前后端未提供告警模块。配置 <code>ALERT_WEBHOOK_URL</code> 并使用新版 Go API 后，这里会显示通道、阈值与投递历史。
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
                  {error} 其他功能不受影响；未启用时不会外发通知。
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
                {error} 当前显示的是上次读取的状态。
              </Notice>
            )}

            {!enabled && (
              <Notice tone="info" compact title="外发告警未配置">
                尚未配置可用的 Webhook 通道。点击“配置通道”添加并启用，或设置环境变量 <code>ALERT_WEBHOOK_URL</code>。
              </Notice>
            )}

            <dl className="alerts-facts">
              <div className="alerts-fact alerts-fact-channel">
                <dt>外发通道</dt>
                <dd>
                  {channelsForDisplay.length === 0 ? (
                    <div className="alerts-channel-row">
                      <Badge tone="neutral">WEBHOOK</Badge>
                      <code className="mono alerts-channel-url">未配置</code>
                    </div>
                  ) : (
                    <div className="alerts-channel-list">
                      {channelsForDisplay.map((channel) => (
                        <div className="alerts-channel-item" key={channel.id}>
                          <div className="alerts-channel-row">
                            <Badge tone="neutral">{(channel.type || 'webhook').toUpperCase()}</Badge>
                            <strong className="alerts-channel-name">{channel.name}</strong>
                            {channel.source === 'env'
                              ? <Badge tone="info">环境变量 · 只读</Badge>
                              : <Badge tone={channel.enabled ? 'success' : 'neutral'} dot>{channel.enabled ? '已启用' : '已停用'}</Badge>}
                            <Badge tone={channel.secretConfigured ? 'success' : 'neutral'}>
                              {channel.secretConfigured ? '已配置签名' : '未签名'}
                            </Badge>
                            {channel.hasQuery && <Badge tone="warning">含查询参数</Badge>}
                          </div>
                          <code className="mono alerts-channel-url" title="已脱敏">{channel.url}</code>
                        </div>
                      ))}
                    </div>
                  )}
                  <span className="alerts-channel-note">
                    地址已脱敏，签名密钥不回显；告警会发送到所有已启用的通道。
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
                <dt>后台任务</dt>
                <dd className="alerts-inline-badges">
                  <Badge tone={status.workerRunning ? 'success' : 'neutral'} dot>{status.workerRunning ? '后台任务运行中' : '后台任务未运行'}</Badge>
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
                title="立即采样主机健康与变更信号"
              >
                {checkBusy ? <Spinner size={14} /> : <RefreshCw size={14} />}
                立即采样
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handleTest()}
                disabled={busy}
                title="向已配置的 Webhook 投递一条测试告警"
              >
                {testBusy ? <Spinner size={14} /> : <Send size={14} />}
                发送测试告警
              </button>
              <span className="alerts-action-hint">
                “立即采样”刷新主机健康与变更信号；“发送测试告警”会投递到所有已启用的通道。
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
                  <h4><ShieldAlert size={14} aria-hidden="true" />guardd 状态与变更信号</h4>
                </div>
                <div className="alerts-guardd-head">
                  <Badge tone={guarddInfo?.tone ?? 'neutral'} dot>{guarddInfo?.badge ?? 'guardd 状态未知'}</Badge>
                  {status.signals.guarddSource && (
                    <code className="mono alerts-guardd-source" title="guardd_direct = 直连查询；database_fallback = 变更与审计记录">{status.signals.guarddSource}</code>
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
                        无法直连 guardd，以上为最近一次观测（{timeOrDash(observedState.observedAt)}），并非当前状态。
                      </p>
                    )}
                  </div>
                ) : (
                  <p className="alerts-guard-nostate">
                    {guarddInfo?.live ? 'guardd 直连正常，暂无事务状态。' : '暂无 guardd 事务状态。'}
                  </p>
                )}

                <p className="alerts-signal-note">
                  {status.signals.note || '变更告警来自变更记录与审计日志，只读。'}
                </p>
                <div className="alerts-signal-sources">
                  <span>{guarddInfo?.live ? '通知来源（guardd 直连 + 变更记录）' : '通知来源（变更记录）'}</span>
                  {status.signals.sources.length === 0 ? (
                    <em>未提供</em>
                  ) : (
                    status.signals.sources.map((source) => <code key={source} className="mono">{source}</code>)
                  )}
                </div>
                <p className="alerts-signal-foot">
                  本卡片只读展示配置、条件与投递结果，不修改 guardd 或设备。guardd 回到 IDLE 时不发送恢复告警。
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
                <p className="alerts-empty">暂无投递记录；发送测试告警后会显示在这里。</p>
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
                              {(delivery.targets?.length ?? 0) > 0 && (
                                <div className="alerts-delivery-targets">
                                  {delivery.targets?.map((target) => (
                                    <Badge key={target.channelId} tone={deliveryTone(target.status)}>
                                      {target.channelName} · {deliveryLabel(target.status)}
                                    </Badge>
                                  ))}
                                </div>
                              )}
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
                有 {status.queue.failed} 条投递失败；详情见上方投递历史。
              </p>
            )}
          </>
        )}
      </div>

      <Modal
        open={configOpen}
        onClose={closeChannelConfig}
        title="Webhook 通道"
        subtitle="告警会发送到所有已启用的通道。"
        icon={<Settings2 size={19} />}
        size="lg"
        closeDisabled={channelSaving || deleteBusy}
        footer={(
          <button type="button" className="btn btn-secondary" onClick={closeChannelConfig} disabled={channelSaving || deleteBusy}>
            关闭
          </button>
        )}
      >
        <div className="alerts-config">
          {channelsError && (
            <Notice
              tone={channelsErrorStatus === 403 || channelsErrorStatus === 404 ? 'info' : 'danger'}
              compact
              title="无法读取通道配置"
            >
              {channelsError}
              {channelsErrorStatus !== 403 && channelsErrorStatus !== 404 && (
                <div className="alerts-retry-row">
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadChannels()} disabled={channelsLoading}>
                    {channelsLoading ? <Spinner size={14} /> : <RefreshCw size={14} />} 重试
                  </button>
                </div>
              )}
            </Notice>
          )}
          {!channelsError && !encryptionAvailable && (
            <Notice tone="warning" compact title="无法保存通道">
              未配置数据加密密钥（<code>VANTAGE_DATA_KEY</code>），无法新增或修改通道。请配置后重启 API。
            </Notice>
          )}
          {!channelsError && (
            <>
              <div className="alerts-config-head">
                <span className="alerts-config-count">{channels.length} 个通道</span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={startAddChannel}
                  disabled={!encryptionAvailable || formOpen || channelRowBusy !== null || channelSaving || deleteBusy || channelsLoading}
                >
                  <Plus size={14} /> 新增通道
                </button>
              </div>
              {channelsLoading && !channelsLoaded && <InlineLoading label="正在读取通道…" />}
              {channelsLoaded && channels.length === 0 && <p className="alerts-empty">尚未配置 Webhook 通道。</p>}
              <div className="alerts-config-list">
                {channels.map((channel) => (
                  <div className="alerts-config-item" key={channel.id}>
                    <div className="alerts-config-row">
                      <div className="alerts-config-main">
                        <div className="alerts-config-title">
                          <strong>{channel.name}</strong>
                          {channel.source === 'env'
                            ? <Badge tone="info">环境变量 · 只读</Badge>
                            : <Badge tone={channel.enabled ? 'success' : 'neutral'} dot>{channel.enabled ? '已启用' : '已停用'}</Badge>}
                          <Badge tone={channel.secretConfigured ? 'success' : 'neutral'}>
                            {channel.secretConfigured ? '已配置签名' : '未签名'}
                          </Badge>
                          <Badge tone="neutral">{channel.method || 'POST'}</Badge>
                          {(channel.headers?.length ?? 0) > 0 && (
                            <Badge tone="neutral">请求头 {channel.headers?.length}</Badge>
                          )}
                          {(channel.bodyMode ?? 'vantage') !== 'vantage' && (
                            <Badge tone="info">{channelBodyModeLabel(channel.bodyMode)}</Badge>
                          )}
                          {channel.hasQuery && <Badge tone="warning">含查询参数</Badge>}
                        </div>
                        <code className="mono alerts-config-url" title="已脱敏">{channel.url}</code>
                      </div>
                      <div className="alerts-config-actions">
                        {channel.source !== 'env' && (
                          <Switch
                            checked={channel.enabled}
                            onChange={(next) => void toggleChannel(channel, next)}
                            disabled={!encryptionAvailable || formOpen || channelRowBusy !== null || channelSaving || deleteBusy}
                            loading={channelRowBusy === `toggle:${channel.id}`}
                            label={`${channel.enabled ? '停用' : '启用'}通道 ${channel.name}`}
                          />
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => void testChannel(channel)}
                          disabled={formOpen || channelRowBusy !== null || channelSaving || deleteBusy}
                          title="只向此通道发送一条测试告警"
                        >
                          {channelRowBusy === `test:${channel.id}` ? <Spinner size={14} /> : <Send size={14} />} 测试
                        </button>
                        {channel.editable && (
                          <>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => startEditChannel(channel)}
                              disabled={!encryptionAvailable || formOpen || channelRowBusy !== null || channelSaving || deleteBusy}
                            >
                              <Pencil size={14} /> 编辑
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm alerts-danger-btn"
                              onClick={() => setDeleteChannelTarget(channel)}
                              disabled={!encryptionAvailable || formOpen || channelRowBusy !== null || channelSaving || deleteBusy}
                            >
                              <Trash2 size={14} /> 删除
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                    {channelTestNotice?.id === channel.id && (
                      <Notice tone={channelTestNotice.notice.tone} compact title={channelTestNotice.notice.title}>
                        {channelTestNotice.notice.message}
                      </Notice>
                    )}
                  </div>
                ))}
              </div>
              {channelForm && (
                <form className="alerts-channel-form" onSubmit={(event) => void submitChannelForm(event)}>
                  <div className="alerts-channel-form-head">
                    <strong>{channelForm.id ? '编辑通道' : '新增通道'}</strong>
                    <span>已保存的地址、密钥、请求头和请求体不会回显。</span>
                  </div>
                  <div className="alerts-form-grid">
                    <label className="field">
                      <span className="field-label">名称 <em>*</em></span>
                      <input
                        className="input"
                        value={channelForm.name}
                        maxLength={64}
                        required
                        disabled={channelSaving}
                        placeholder="例如 值班群机器人"
                        onChange={(event) => setChannelForm({ ...channelForm, name: event.target.value })}
                      />
                    </label>
                    <label className="field">
                      <span className="field-label">Webhook URL {channelForm.id ? '（留空保留当前）' : <em>*</em>}</span>
                      <input
                        className="input mono"
                        type="url"
                        value={channelForm.url}
                        required={!channelForm.id}
                        disabled={channelSaving}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder={channelForm.id ? '已保存，留空不修改' : 'https://…'}
                        onChange={(event) => setChannelForm({ ...channelForm, url: event.target.value })}
                      />
                    </label>
                  </div>
                  <span className="field-hint">仅支持 https://（回环地址可用 http:// 供本地测试）；地址内不得包含用户名或密码。</span>
                  <div className="alerts-form-grid">
                    <label className="field">
                      <span className="field-label">HTTP 方法</span>
                      <select
                        className="select"
                        value={channelForm.method}
                        disabled={channelSaving}
                        onChange={(event) => setChannelForm({ ...channelForm, method: event.target.value as AlertChannelMethod })}
                      >
                        {CHANNEL_METHODS.map((method) => (
                          <option key={method} value={method}>{method}{method === 'POST' ? '（默认）' : ''}</option>
                        ))}
                      </select>
                    </label>
                    <label className="field">
                      <span className="field-label">请求体格式</span>
                      <select
                        className="select"
                        value={channelForm.bodyMode}
                        disabled={channelSaving}
                        onChange={(event) => setChannelForm({ ...channelForm, bodyMode: event.target.value as AlertChannelBodyMode })}
                      >
                        {BODY_MODE_OPTIONS.map((option) => (
                          <option key={option.value} value={option.value}>{option.label}</option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <span className="field-hint">
                    默认 POST + Vantage 事件 JSON 与旧版一致；未指定 Content-Type 时，JSON 用 application/json，表单用 application/x-www-form-urlencoded，纯文本用 text/plain; charset=utf-8。
                  </span>
                  <div className="alerts-header-editor">
                    <div className="alerts-header-head">
                      <span className="field-label">自定义请求头（可选）</span>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={addHeaderRow}
                        disabled={channelSaving || channelForm.clearHeaders || channelForm.headerRows.length >= CHANNEL_HEADER_LIMIT}
                      >
                        <Plus size={13} /> 添加请求头
                      </button>
                    </div>
                    {channelForm.existingHeaders.length > 0 && (
                      <div className="alerts-header-saved">
                        <span>已保存：</span>
                        {channelForm.existingHeaders.map((header) => (
                          <code key={header.name}>{header.name}</code>
                        ))}
                        <em>（值已隐藏）</em>
                      </div>
                    )}
                    {channelForm.headerRows.length > 0 && (
                      <div className="alerts-header-rows">
                        {channelForm.headerRows.map((row, index) => (
                          <div className="alerts-header-row" key={index}>
                            <input
                              className="input mono"
                              value={row.name}
                              disabled={channelSaving || channelForm.clearHeaders}
                              maxLength={64}
                              autoComplete="off"
                              spellCheck={false}
                              placeholder="名称，如 Authorization"
                              aria-label={`请求头 ${index + 1} 名称`}
                              onChange={(event) => updateHeaderRow(index, { name: event.target.value })}
                            />
                            <input
                              className="input mono"
                              type="password"
                              value={row.value}
                              disabled={channelSaving || channelForm.clearHeaders}
                              maxLength={4096}
                              autoComplete="new-password"
                              spellCheck={false}
                              placeholder="值（不回显）"
                              aria-label={`请求头 ${index + 1} 值`}
                              onChange={(event) => updateHeaderRow(index, { value: event.target.value })}
                            />
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm alerts-header-remove"
                              onClick={() => removeHeaderRow(index)}
                              disabled={channelSaving || channelForm.clearHeaders}
                              aria-label={`移除请求头 ${index + 1}`}
                              title="移除请求头"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                    {channelForm.id && channelForm.existingHeaders.length > 0 && (
                      <div className="alerts-form-checks">
                        <label className="alerts-check">
                          <input
                            type="checkbox"
                            checked={channelForm.clearHeaders}
                            disabled={channelSaving}
                            onChange={(event) => setChannelForm({
                              ...channelForm,
                              clearHeaders: event.target.checked,
                              headerRows: event.target.checked ? [] : channelForm.headerRows,
                            })}
                          />
                          清除已保存的请求头（{channelForm.existingHeaders.length} 项）
                        </label>
                      </div>
                    )}
                    <span className="field-hint">
                      {channelForm.id && channelForm.existingHeaders.length > 0
                        ? '新增请求头将整体替换已保存列表（值不会回显）；不填写则保留。'
                        : '名称须为 HTTP Token，值不回显，最多 32 项。'}
                      禁止 Host、Content-Length、逐跳/Proxy-* 与 X-Vantage-* 请求头。
                    </span>
                  </div>
                  {channelForm.bodyMode !== 'vantage' && (
                    <label className="field">
                      <span className="field-label">
                        请求体模板 {channelForm.id && channelForm.existingBodyConfigured ? '（留空保留当前）' : <em>*</em>}
                      </span>
                      <textarea
                        className="textarea mono alerts-body-template"
                        value={channelForm.bodyTemplate}
                        maxLength={64 * 1024}
                        rows={4}
                        disabled={channelSaving}
                        spellCheck={false}
                        placeholder={bodyTemplatePlaceholder(channelForm.bodyMode)}
                        onChange={(event) => setChannelForm({ ...channelForm, bodyTemplate: event.target.value })}
                      />
                      <span className="field-hint">
                        {channelForm.id && channelForm.existingBodyConfigured ? '已保存的自定义请求体不会回显，留空保留当前。' : ''}
                        {bodyTemplateHint(channelForm.bodyMode)}
                        占位符：{BODY_TEMPLATE_PLACEHOLDERS}；替换仅执行一次，模板加密保存。
                      </span>
                    </label>
                  )}
                  <label className="field">
                    <span className="field-label">
                      签名密钥（可选{channelForm.id && channelForm.secretConfigured ? '，留空保留当前' : ''}）
                    </span>
                    <input
                      className="input"
                      type="password"
                      value={channelForm.secret}
                      disabled={channelSaving || channelForm.clearSecret}
                      autoComplete="new-password"
                      placeholder={channelForm.id && channelForm.secretConfigured ? '已保存，留空不修改' : '留空则不签名'}
                      onChange={(event) => setChannelForm({ ...channelForm, secret: event.target.value })}
                    />
                  </label>
                  <div className="alerts-form-checks">
                    <label className="alerts-check">
                      <input
                        type="checkbox"
                        checked={channelForm.enabled}
                        disabled={channelSaving}
                        onChange={(event) => setChannelForm({ ...channelForm, enabled: event.target.checked })}
                      />
                      启用此通道
                    </label>
                    {channelForm.id && channelForm.secretConfigured && (
                      <label className="alerts-check">
                        <input
                          type="checkbox"
                          checked={channelForm.clearSecret}
                          disabled={channelSaving}
                          onChange={(event) => setChannelForm({
                            ...channelForm,
                            clearSecret: event.target.checked,
                            secret: event.target.checked ? '' : channelForm.secret,
                          })}
                        />
                        清除已保存的签名密钥
                      </label>
                    )}
                  </div>
                  {channelFormError && <Notice tone="danger" compact title="保存失败">{channelFormError}</Notice>}
                  <div className="alerts-channel-form-actions">
                    <button type="submit" className="btn btn-primary btn-sm" disabled={channelSaving || !encryptionAvailable}>
                      {channelSaving ? <Spinner size={14} /> : null}
                      {channelForm.id ? '保存更改' : '添加通道'}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => { setChannelForm(null); setChannelFormError(null); }}
                      disabled={channelSaving}
                    >
                      取消
                    </button>
                  </div>
                </form>
              )}
            </>
          )}
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteChannelTarget !== null}
        title="删除通道"
        description={deleteChannelTarget ? `删除“${deleteChannelTarget.name}”？尚未投递的告警将不再发送到此通道。` : undefined}
        confirmLabel="删除"
        busy={deleteBusy}
        onClose={() => { if (!deleteBusy) setDeleteChannelTarget(null); }}
        onConfirm={() => void confirmDeleteChannel()}
      />
    </section>
  );
}
