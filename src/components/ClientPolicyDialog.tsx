import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Gauge, Plus, Save, Trash2 } from 'lucide-react';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { cx } from '../lib/format';
import { Badge, Modal, Notice, Spinner, Switch } from './ui';
import '../styles/client-policy.css';

export interface ClientPolicyTarget {
  id: string;
  name: string;
  ip: string;
  mac?: string;
}

export interface ClientPolicyWindow {
  days: number[];
  start: string;
  end: string;
}

export interface ClientPolicyRuntime {
  state: string;
  message?: string;
  blockedNow: boolean;
  rateApplied: boolean;
  nextTransitionAt?: number | null;
}

export interface ClientPolicy {
  clientId: string;
  uploadKbps: number;
  downloadKbps: number;
  scheduleEnabled: boolean;
  windows: ClientPolicyWindow[];
  timezone: string;
  updatedAt: number;
  runtime: ClientPolicyRuntime;
}

export interface ClientPolicyDialogProps {
  client: ClientPolicyTarget;
  policy?: ClientPolicy | null;
  supported?: boolean;
  supportedReason?: string;
  defaultTimezone?: string;
  onClose: () => void;
  onSaved: (policy: ClientPolicy | null) => void;
}

interface FormState {
  uploadKbps: string;
  downloadKbps: string;
  scheduleEnabled: boolean;
  windows: ClientPolicyWindow[];
  timezone: string;
}

interface PolicyPayload {
  uploadKbps: number;
  downloadKbps: number;
  scheduleEnabled: boolean;
  windows: ClientPolicyWindow[];
  timezone: string;
}

const MIN_KBPS = 64;
const MAX_KBPS = 1_000_000;
const MAX_WINDOWS = 8;
const TIME_PATTERN = /^([01]\d|2[0-3]):[0-5]\d$/;
const BASE_TIMEZONES = ['UTC', 'Asia/Shanghai', 'Asia/Tokyo'];
const DEFAULT_WINDOW: ClientPolicyWindow = {
  days: [1, 2, 3, 4, 5, 6, 7],
  start: '22:00',
  end: '07:00',
};
const DAY_OPTIONS = [
  { value: 1, label: '一', title: '周一' },
  { value: 2, label: '二', title: '周二' },
  { value: 3, label: '三', title: '周三' },
  { value: 4, label: '四', title: '周四' },
  { value: 5, label: '五', title: '周五' },
  { value: 6, label: '六', title: '周六' },
  { value: 7, label: '日', title: '周日' },
];

type RuntimeTone = 'success' | 'info' | 'warning' | 'danger' | 'neutral';

const RUNTIME_META: Record<string, { label: string; tone: RuntimeTone }> = {
  synced: { label: '已生效', tone: 'success' },
  pending: { label: '同步中', tone: 'info' },
  waiting: { label: '等待终端上线', tone: 'warning' },
  error: { label: '同步失败', tone: 'danger' },
  cleared: { label: '已清除', tone: 'neutral' },
  unsupported: { label: '不可用', tone: 'warning' },
};

function browserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

function normalizeDays(days: unknown): number[] {
  if (!Array.isArray(days)) return [];
  const unique = new Set<number>();
  for (const day of days) {
    const value = typeof day === 'number' ? day : Number(day);
    if (Number.isInteger(value) && value >= 1 && value <= 7) unique.add(value);
  }
  return [...unique].sort((a, b) => a - b);
}

function normalizeTime(value: unknown): string {
  if (typeof value !== 'string') return '';
  const match = /^(\d{2}):(\d{2})(?::\d{2})?$/.exec(value.trim());
  if (!match) return '';
  const hours = Number(match[1]);
  const minutes = Number(match[2]);
  if (hours > 23 || minutes > 59) return '';
  return `${match[1]}:${match[2]}`;
}

function normalizeWindows(windows: unknown): ClientPolicyWindow[] {
  if (!Array.isArray(windows)) return [];
  return windows.map((raw) => {
    const item = raw && typeof raw === 'object' ? raw as Partial<ClientPolicyWindow> : {};
    return {
      days: normalizeDays(item.days),
      start: normalizeTime(item.start),
      end: normalizeTime(item.end),
    };
  });
}

function makeInitialForm(policy: ClientPolicy | null | undefined, defaultTimezone: string | undefined, browserZone: string): FormState {
  return {
    uploadKbps: String(policy?.uploadKbps ?? 0),
    downloadKbps: String(policy?.downloadKbps ?? 0),
    scheduleEnabled: policy?.scheduleEnabled ?? false,
    windows: normalizeWindows(policy?.windows ?? []),
    timezone: policy?.timezone?.trim() || defaultTimezone?.trim() || browserZone,
  };
}

function buildTimezoneOptions(browserZone: string, defaultTimezone: string | undefined, policyTimezone: string | undefined): string[] {
  const zones: string[] = [];
  const add = (zone: string | undefined) => {
    const value = zone?.trim();
    if (value && !zones.includes(value)) zones.push(value);
  };
  add(browserZone || 'UTC');
  for (const zone of BASE_TIMEZONES) add(zone);
  add(policyTimezone);
  add(defaultTimezone);
  return zones;
}

function parseRate(raw: string): number | null {
  const text = raw.trim();
  if (text === '') return 0;
  if (!/^\d+$/.test(text)) return null;
  const value = Number(text);
  if (!Number.isSafeInteger(value)) return null;
  if (value !== 0 && (value < MIN_KBPS || value > MAX_KBPS)) return null;
  return value;
}

function buildPolicyPayload(form: FormState, browserZone: string): { ok: true; payload: PolicyPayload } | { ok: false; error: string } {
  const uploadKbps = parseRate(form.uploadKbps);
  if (uploadKbps === null) return { ok: false, error: '上传限速需为 0，或 64–1000000 的整数。' };
  const downloadKbps = parseRate(form.downloadKbps);
  if (downloadKbps === null) return { ok: false, error: '下载限速需为 0，或 64–1000000 的整数。' };
  if (form.windows.length > MAX_WINDOWS) {
    return { ok: false, error: `最多添加 ${MAX_WINDOWS} 个时段。` };
  }
  if (form.scheduleEnabled && form.windows.length === 0) {
    return { ok: false, error: '启用分时段断网时请至少添加一个时段。' };
  }

  const windows: ClientPolicyWindow[] = [];
  const seen = new Map<string, number>();
  for (let index = 0; index < form.windows.length; index += 1) {
    const current = form.windows[index];
    const days = normalizeDays(current.days);
    if (days.length === 0) {
      return { ok: false, error: `时段 ${index + 1} 至少选择一天。` };
    }
    const start = typeof current.start === 'string' ? current.start.trim() : '';
    const end = typeof current.end === 'string' ? current.end.trim() : '';
    if (!TIME_PATTERN.test(start) || !TIME_PATTERN.test(end)) {
      return { ok: false, error: `时段 ${index + 1} 请填写有效的开始和结束时间。` };
    }
    if (start === end) {
      return { ok: false, error: `时段 ${index + 1} 的开始与结束时间不能相同。` };
    }
    const key = `${days.join(',')}|${start}|${end}`;
    const duplicateOf = seen.get(key);
    if (duplicateOf !== undefined) {
      return { ok: false, error: `时段 ${duplicateOf + 1} 与时段 ${index + 1} 重复。` };
    }
    seen.set(key, index);
    windows.push({ days, start, end });
  }

  if (uploadKbps === 0 && downloadKbps === 0 && (!form.scheduleEnabled || windows.length === 0)) {
    return { ok: false, error: '请至少设置一个限速，或启用分时段断网并添加时段。' };
  }

  return {
    ok: true,
    payload: {
      uploadKbps,
      downloadKbps,
      scheduleEnabled: form.scheduleEnabled,
      windows,
      timezone: form.timezone.trim() || browserZone || 'UTC',
    },
  };
}

export function ClientPolicyDialog({
  client,
  policy,
  supported,
  supportedReason,
  defaultTimezone,
  onClose,
  onSaved,
}: ClientPolicyDialogProps) {
  const toast = useToast();
  const [browserZone] = useState(browserTimezone);
  const [form, setForm] = useState<FormState>(() => makeInitialForm(policy, defaultTimezone, browserZone));
  const [pendingAction, setPendingAction] = useState<'save' | 'delete' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const uploadRef = useRef<HTMLInputElement>(null);
  const dirtyRef = useRef(false);
  const lastClientIdRef = useRef(client.id);
  const lastPolicyRef = useRef(policy);
  const lastDefaultTimezoneRef = useRef(defaultTimezone);

  useEffect(() => {
    const clientChanged = lastClientIdRef.current !== client.id;
    const policyChanged = lastPolicyRef.current !== policy || lastDefaultTimezoneRef.current !== defaultTimezone;
    lastClientIdRef.current = client.id;
    lastPolicyRef.current = policy;
    lastDefaultTimezoneRef.current = defaultTimezone;
    if (clientChanged) {
      dirtyRef.current = false;
      setForm(makeInitialForm(policy, defaultTimezone, browserZone));
      setError(null);
      setConfirmClear(false);
      return;
    }
    if (policyChanged && !dirtyRef.current) {
      setForm(makeInitialForm(policy, defaultTimezone, browserZone));
    }
  }, [client.id, policy, defaultTimezone, browserZone]);

  useEffect(() => {
    // Modal focuses its close button first; move focus to the primary field once that settles.
    const timer = window.setTimeout(() => {
      uploadRef.current?.focus({ preventScroll: true });
    }, 80);
    return () => window.clearTimeout(timer);
  }, [client.id]);

  const runtime = policy?.runtime ?? null;
  const runtimeMeta = runtime ? RUNTIME_META[runtime.state] ?? { label: runtime.state || '未知', tone: 'neutral' } : null;
  const hasPolicy = Boolean(policy);
  const unsupported = supported === false;
  const busy = pendingAction !== null;
  const disabled = busy || unsupported;
  const unsupportedReason = supportedReason?.trim() || '当前环境不支持终端限速与分时段断网。';
  const timezoneChoices = buildTimezoneOptions(browserZone, defaultTimezone, policy?.timezone);
  const policyPath = `/clients/policies/${encodeURIComponent(client.id)}`;

  const markEdited = () => {
    dirtyRef.current = true;
    setError(null);
    setConfirmClear(false);
  };

  const patchForm = (patch: Partial<FormState>) => {
    markEdited();
    setForm((previous) => ({ ...previous, ...patch }));
  };

  const toggleDay = (windowIndex: number, day: number) => {
    if (disabled) return;
    markEdited();
    setForm((previous) => ({
      ...previous,
      windows: previous.windows.map((item, index) => {
        if (index !== windowIndex) return item;
        const selected = item.days.includes(day);
        const days = selected
          ? item.days.filter((value) => value !== day)
          : [...item.days, day].sort((a, b) => a - b);
        return { ...item, days };
      }),
    }));
  };

  const updateWindow = (windowIndex: number, patch: Partial<ClientPolicyWindow>) => {
    if (disabled) return;
    markEdited();
    setForm((previous) => ({
      ...previous,
      windows: previous.windows.map((item, index) => (index === windowIndex ? { ...item, ...patch } : item)),
    }));
  };

  const addWindow = () => {
    if (disabled || form.windows.length >= MAX_WINDOWS) return;
    markEdited();
    setForm((previous) => {
      if (previous.windows.length >= MAX_WINDOWS) return previous;
      return {
        ...previous,
        windows: [
          ...previous.windows,
          { days: [...DEFAULT_WINDOW.days], start: DEFAULT_WINDOW.start, end: DEFAULT_WINDOW.end },
        ],
      };
    });
  };

  const removeWindow = (windowIndex: number) => {
    if (disabled) return;
    markEdited();
    setForm((previous) => ({
      ...previous,
      windows: previous.windows.filter((_, index) => index !== windowIndex),
    }));
  };

  const handleSave = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (disabled) return;
    const result = buildPolicyPayload(form, browserZone);
    if (!result.ok) {
      setError(result.error);
      setConfirmClear(false);
      return;
    }
    setPendingAction('save');
    setError(null);
    setConfirmClear(false);
    try {
      const saved = await api<ClientPolicy>(policyPath, { method: 'PUT', body: result.payload });
      toast.success('策略已保存。');
      onSaved(saved);
      onClose();
    } catch (saveError) {
      const message = errorMessage(saveError);
      setError(message);
      toast.error(message, '保存失败');
    } finally {
      setPendingAction(null);
    }
  };

  const handleClear = async () => {
    if (disabled || !hasPolicy) return;
    if (!confirmClear) {
      setError(null);
      setConfirmClear(true);
      return;
    }
    setPendingAction('delete');
    setError(null);
    setConfirmClear(false);
    try {
      await api<unknown>(policyPath, { method: 'DELETE' });
      toast.success('策略已清除。');
      onSaved(null);
      onClose();
    } catch (deleteError) {
      const message = errorMessage(deleteError);
      setError(message);
      toast.error(message, '清除失败');
    } finally {
      setPendingAction(null);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      closeDisabled={busy}
      title="限速与时段"
      subtitle={`${client.name || '未命名终端'} · ${client.ip || '未知 IP'}`}
      icon={<Gauge size={20} aria-hidden="true" />}
      size="md"
      footer={
        <div className="client-policy-footer">
          {unsupported && <Notice tone="warning" compact>{unsupportedReason}</Notice>}
          <div className="client-policy-footer-row">
            {hasPolicy && (
              <button
                type="button"
                className={cx('btn btn-sm client-policy-clear', confirmClear ? 'btn-danger' : 'btn-ghost')}
                onClick={() => void handleClear()}
                disabled={disabled}
              >
                {pendingAction === 'delete' ? <Spinner size={14} /> : <Trash2 size={14} aria-hidden="true" />}
                {pendingAction === 'delete' ? '正在清除…' : confirmClear ? '再次点击确认清除' : '清除策略'}
              </button>
            )}
            <div className="client-policy-footer-actions">
              <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} disabled={busy}>取消</button>
              <button type="submit" form="client-policy-form" className="btn btn-primary btn-sm" disabled={disabled}>
                {pendingAction === 'save' ? <Spinner size={14} /> : <Save size={14} aria-hidden="true" />}
                {pendingAction === 'save' ? '正在保存…' : '保存'}
              </button>
            </div>
          </div>
        </div>
      }
    >
      <div className="client-policy-dialog">
        {runtime && runtimeMeta && (
          <div className="client-policy-runtime" aria-label="策略运行状态">
            <div className="client-policy-runtime-badges">
              <Badge tone={runtimeMeta.tone} dot>{runtimeMeta.label}</Badge>
              {runtime.rateApplied && <Badge tone="info" dot>限速生效中</Badge>}
              {runtime.blockedNow && <Badge tone="orange" dot>时段断网生效中</Badge>}
            </div>
            {runtime.state === 'error' && runtime.message && (
              <p className="client-policy-runtime-message is-error" role="alert">{runtime.message}</p>
            )}
            {runtime.state === 'waiting' && runtime.message && (
              <p className="client-policy-runtime-message is-warning">{runtime.message}</p>
            )}
          </div>
        )}

        <form id="client-policy-form" className="client-policy-form" onSubmit={(event) => void handleSave(event)} noValidate>
          <div className="client-policy-rate-section">
            <div className="client-policy-rates">
              <div className="field">
                <label className="field-label" htmlFor="client-policy-upload">上传限速</label>
                <div className="client-policy-number">
                  <input
                    ref={uploadRef}
                    id="client-policy-upload"
                    className="input mono"
                    type="number"
                    inputMode="numeric"
                    min={0}
                    max={MAX_KBPS}
                    step={128}
                    value={form.uploadKbps}
                    onChange={(event) => patchForm({ uploadKbps: event.target.value })}
                    placeholder="0"
                    disabled={disabled}
                    autoComplete="off"
                    aria-describedby="client-policy-rate-hint"
                    data-autofocus
                    autoFocus
                  />
                  <span className="client-policy-unit">kbps</span>
                </div>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="client-policy-download">下载限速</label>
                <div className="client-policy-number">
                  <input
                    id="client-policy-download"
                    className="input mono"
                    type="number"
                    inputMode="numeric"
                    min={0}
                    max={MAX_KBPS}
                    step={128}
                    value={form.downloadKbps}
                    onChange={(event) => patchForm({ downloadKbps: event.target.value })}
                    placeholder="0"
                    disabled={disabled}
                    autoComplete="off"
                    aria-describedby="client-policy-rate-hint"
                  />
                  <span className="client-policy-unit">kbps</span>
                </div>
              </div>
            </div>
            <p id="client-policy-rate-hint" className="client-policy-hint">0 或留空为不限；其他值为 64–1000000 kbps 的整数。</p>
          </div>

          <div className="switch-row client-policy-switch">
            <strong>启用分时段断网</strong>
            <Switch
              checked={form.scheduleEnabled}
              onChange={(next) => patchForm({ scheduleEnabled: next })}
              disabled={disabled}
              label="启用分时段断网"
            />
          </div>

          <div className="client-policy-schedule">
            <div className="client-policy-section-head">
              <span className="client-policy-section-title">
                断网时段 <span className="client-policy-count">{form.windows.length}/{MAX_WINDOWS}</span>
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-xs client-policy-add"
                onClick={addWindow}
                disabled={disabled || form.windows.length >= MAX_WINDOWS}
              >
                <Plus size={13} aria-hidden="true" />
                添加时段
              </button>
            </div>

            {form.windows.length === 0 ? (
              <p className="client-policy-empty">未添加时段。</p>
            ) : (
              <div className="client-policy-windows">
                {form.windows.map((item, index) => {
                  const overnight = item.start !== '' && item.end !== '' && item.end <= item.start;
                  return (
                    <div className="client-policy-window" key={index}>
                      <div className="client-policy-window-top">
                        <div className="client-policy-weekdays" role="group" aria-label={`时段 ${index + 1} 星期`}>
                          {DAY_OPTIONS.map((day) => {
                            const selected = item.days.includes(day.value);
                            return (
                              <button
                                key={day.value}
                                type="button"
                                className={cx('client-policy-day', selected && 'is-active')}
                                aria-pressed={selected}
                                title={day.title}
                                onClick={() => toggleDay(index, day.value)}
                                disabled={disabled}
                              >
                                {day.label}
                              </button>
                            );
                          })}
                        </div>
                        <div className="client-policy-window-tools">
                          {overnight && <Badge tone="info" className="client-policy-overnight">跨日</Badge>}
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs client-policy-remove"
                            onClick={() => removeWindow(index)}
                            disabled={disabled}
                            aria-label={`移除时段 ${index + 1}`}
                            title="移除时段"
                          >
                            <Trash2 size={13} aria-hidden="true" />
                            移除
                          </button>
                        </div>
                      </div>
                      <div className="client-policy-window-times">
                        <label className="client-policy-time">
                          <span>开始</span>
                          <input
                            className="input mono"
                            type="time"
                            value={item.start}
                            onChange={(event) => updateWindow(index, { start: event.target.value })}
                            disabled={disabled}
                            aria-label={`时段 ${index + 1} 开始时间`}
                          />
                        </label>
                        <span className="client-policy-time-sep" aria-hidden="true">至</span>
                        <label className="client-policy-time">
                          <span>结束</span>
                          <input
                            className="input mono"
                            type="time"
                            value={item.end}
                            onChange={(event) => updateWindow(index, { end: event.target.value })}
                            disabled={disabled}
                            aria-label={`时段 ${index + 1} 结束时间`}
                          />
                        </label>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="field client-policy-timezone">
            <label className="field-label" htmlFor="client-policy-timezone">时区</label>
            <select
              id="client-policy-timezone"
              className="select mono"
              value={form.timezone}
              onChange={(event) => patchForm({ timezone: event.target.value })}
              disabled={disabled}
            >
              {timezoneChoices.map((zone) => <option key={zone} value={zone}>{zone}</option>)}
            </select>
            <span className="client-policy-hint">断网时段按此时区计算。</span>
          </div>

          {error && <Notice tone="danger" compact>{error}</Notice>}
        </form>
      </div>
    </Modal>
  );
}
