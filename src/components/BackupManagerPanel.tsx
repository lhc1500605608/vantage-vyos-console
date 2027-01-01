import { useCallback, useEffect, useRef, useState } from 'react';
import {
  CircleX,
  Clock3,
  Cloud,
  Download,
  FileArchive,
  HardDrive,
  ListChecks,
  RefreshCw,
} from 'lucide-react';
import { api, ApiRequestError, downloadBackupCiphertext, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { formatBytes, formatCount } from '../lib/format';
import { Badge, EmptyState, LoadingState, Modal, Notice, Spinner, Switch } from './ui';
import { BackupWebDAVDialog } from './BackupWebDAVDialog';
import type {
  BackupEntry,
  BackupLastOperation,
  BackupRunResult,
  BackupStatus,
  BackupVerifyResult,
  BackupWebDAVConfigView,
} from '../../shared/types';
import '../styles/backup.css';

type ActionKind = 'load' | 'run' | 'verify' | 'download';
type BackupState = 'enabled' | 'disabled' | 'legacy' | 'unreachable';

interface ActionNotice {
  tone: 'info' | 'warning' | 'danger' | 'success';
  title: string;
  message: string;
}

const STATE_META: Record<BackupState, { label: string; tone: string }> = {
  enabled: { label: '已启用', tone: 'success' },
  disabled: { label: '未启用', tone: 'neutral' },
  legacy: { label: '不可用', tone: 'neutral' },
  unreachable: { label: '备份服务不可用', tone: 'warning' },
};

const VERIFY_REASON_LABELS: Record<string, string> = {
  missing: '文件缺失',
  unreadable: '文件无法读取',
  not_regular: '不是普通文件',
  size_mismatch: '大小与清单不一致',
  too_large: '超过大小上限',
  decrypt_failed: '解密失败',
  invalid_file: '文件格式无效',
};

function backupStateOf(status: BackupStatus): BackupState {
  if (!status.reachable) return 'unreachable';
  if (!status.supported) return 'legacy';
  if (!status.available || !status.configured) return 'disabled';
  return 'enabled';
}

function parseBackupTime(value: string | number | null | undefined): number | null {
  if (value === null || value === undefined || value === '') return null;
  const ms = typeof value === 'number' ? value : Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

function pad2(value: number): string {
  return value < 10 ? `0${value}` : String(value);
}

/** Local browser time with seconds; callers show the UTC instant separately. */
function formatLocalTime(value: string | number | null | undefined): string {
  const ms = parseBackupTime(value);
  if (ms === null) return '—';
  const date = new Date(ms);
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

/** UTC instant in an explicit `YYYY-MM-DD HH:mm:ss UTC` form. */
function formatUtcTime(value: string | number | null | undefined): string {
  const ms = parseBackupTime(value);
  if (ms === null) return '';
  return `${new Date(ms).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

function shortenMiddle(value: string, max = 36): string {
  if (!value) return '—';
  if (value.length <= max) return value;
  const head = Math.ceil((max - 1) / 2);
  const tail = Math.floor((max - 1) / 2);
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

function verifyReasonLabel(reason: string | undefined): string {
  if (!reason) return '校验失败';
  return VERIFY_REASON_LABELS[reason] ?? reason;
}

function backupErrorNotice(error: unknown, action: ActionKind): ActionNotice {
  const fallbackTitle = action === 'run'
    ? '立即备份失败'
    : action === 'verify'
      ? '校验失败'
      : action === 'download'
        ? '下载密文失败'
        : '读取备份状态失败';
  if (!(error instanceof ApiRequestError)) {
    return { tone: 'danger', title: fallbackTitle, message: errorMessage(error) };
  }
  const detail = error.message;
  switch (error.code) {
    case 'BACKUP_BUSY':
      return {
        tone: 'warning',
        title: '已有备份任务正在运行',
        message: `${detail || '已有备份任务正在运行。'} 请等待当前任务结束，状态会自动刷新。`,
      };
    case 'BACKUP_DISABLED':
      return {
        tone: 'warning',
        title: 'Web 加密备份未启用',
        message: `${detail || 'Web 加密备份未启用。'} 请管理员在 guardd.env 中配置 VANTAGE_BACKUP_PASSPHRASE_FILE（或 VANTAGE_BACKUP_PASSPHRASE）和 VANTAGE_BACKUP_DIR 后重启 guardd；口令不会在 Web 输入或显示。`,
      };
    case 'BACKUP_UNAVAILABLE':
      return {
        tone: 'warning',
        title: '备份服务不可用',
        message: `${detail || 'guardd 备份服务暂不可用。'} 请检查 guardd 是否运行及 VANTAGE_GUARD_SOCKET 配置。`,
      };
    case 'BACKUP_TIMEOUT':
      return {
        tone: 'warning',
        title: '备份操作超时',
        message: `${detail || '备份操作超时。'} guardd 可能仍在执行，请稍后刷新查看结果，避免重复提交。`,
      };
    case 'BACKUP_CANCELED':
      return { tone: 'warning', title: '备份操作已取消', message: detail || '可稍后重试。' };
    case 'BACKUP_DOWNLOAD_INTEGRITY':
      return {
        tone: 'danger',
        title: '下载密文校验失败',
        message: `${detail || '备份密文完整性校验失败。'} 未保存文件，请重试；持续失败请用 CLI 校验。`,
      };
    case 'BACKUP_FILE_UNSAFE':
      return {
        tone: 'danger',
        title: '备份文件未通过安全检查',
        message: detail || '已拒绝读取该文件。',
      };
    case 'BACKUP_NOT_FOUND':
      return {
        tone: 'warning',
        title: '未找到备份',
        message: `${detail || '未找到该备份。'} 可能已被 CLI 清理，请刷新列表。`,
      };
    case 'BACKUP_TOO_MANY':
      return {
        tone: 'warning',
        title: '备份数量超过校验上限',
        message: `${detail || '受管备份数量超过单次校验上限。'} 请使用主机终端 CLI 校验。`,
      };
    case 'BACKUP_INVALID_NAME':
    case 'BACKUP_INVALID_REQUEST':
      return { tone: 'danger', title: '备份请求无效', message: detail || '备份请求无效。' };
    case 'BACKUP_FAILED':
      return {
        tone: 'danger',
        title: fallbackTitle,
        message: `${detail || '备份操作失败。'} 请在“最近操作”中查看结果。`,
      };
    case 'NETWORK_ERROR':
      return { tone: 'danger', title: fallbackTitle, message: detail };
    default:
      if (error.status === 403) {
        return { tone: 'danger', title: '仅管理员可管理加密备份', message: detail || '当前账号无权访问。' };
      }
      if (error.status === 404) {
        return {
          tone: 'warning',
          title: '当前后端不支持加密备份管理',
          message: '可继续使用下方 CLI 参考。',
        };
      }
      return { tone: 'danger', title: fallbackTitle, message: detail };
  }
}

const UPLOAD_CODE_LABELS: Record<string, string> = {
  WEBDAV_TLS: 'TLS 校验失败',
  WEBDAV_TLS_PIN: '证书指纹不匹配',
  WEBDAV_AUTH: '认证或权限失败',
  WEBDAV_TIMEOUT: '上传超时',
  WEBDAV_NETWORK: '网络错误',
  WEBDAV_REDIRECT: '重定向被拒绝',
  WEBDAV_CONFIG: '配置错误',
};

function uploadCodeDisplay(code: string | undefined): string {
  if (!code) return '未知错误';
  const label = UPLOAD_CODE_LABELS[code];
  return label ? `${label}（${code}）` : code;
}

function operationMeta(operation: BackupLastOperation): { kindLabel: string; code: string; codeLabel: string; tone: string } {
  const kindLabel = operation.kind === 'run' ? '最近备份' : operation.kind === 'verify' ? '最近校验' : `最近操作（${operation.kind || '未知'}）`;
  const code = operation.code || (operation.ok ? 'OK' : 'FAILED');
  const labels: Record<string, string> = {
    OK: '成功',
    FAILED: '失败',
    BUSY: '忙 · 未执行',
    TIMEOUT: '超时',
    CANCELED: '已取消',
    UPLOAD_FAILED: '本地上传成功 · WebDAV 失败',
  };
  const tone = code === 'OK' ? 'success' : code === 'FAILED' || code === 'UPLOAD_FAILED' ? 'danger' : code === 'BUSY' || code === 'TIMEOUT' ? 'warning' : 'neutral';
  return { kindLabel, code, codeLabel: labels[code] ?? code, tone };
}

function operationDetail(operation: BackupLastOperation): string {
  const parts: string[] = [];
  if (operation.name) parts.push(`备份 ${operation.name}`);
  if (operation.size !== undefined && operation.size !== null) parts.push(formatBytes(operation.size));
  if (operation.kind === 'run') {
    if (operation.kept !== undefined && operation.kept !== null) parts.push(`保留 ${operation.kept} 份`);
    if (operation.pruned !== undefined && operation.pruned !== null) parts.push(`清理 ${operation.pruned} 份`);
    if (operation.skipped !== undefined && operation.skipped !== null) parts.push(`跳过 ${operation.skipped} 份`);
    if (operation.uploadStatus === 'ok') parts.push('WebDAV 上传成功');
    else if (operation.uploadStatus === 'failed') parts.push(`WebDAV 上传失败${operation.uploadCode ? `（${uploadCodeDisplay(operation.uploadCode)}）` : ''}`);
  } else if (operation.kind === 'verify') {
    if (operation.verified !== undefined && operation.verified !== null) parts.push(`通过 ${operation.verified} 份`);
    if (operation.failed !== undefined && operation.failed !== null) parts.push(`失败 ${operation.failed} 份`);
  }
  return parts.length > 0 ? parts.join(' · ') : '无计数记录。';
}

/**
 * Admin-only encrypted backup management (Go API): status, immediate backup, verify-all and ciphertext download.
 * Mounted only for administrators on a backend that advertises meta.features, so the legacy Node server
 * (no /api/backups routes) never sees a guaranteed 404. Passphrases are never requested, entered or displayed here.
 */
export function BackupManagerPanel({ refreshToken = 0 }: { refreshToken?: number }) {
  const toast = useToast();
  const [status, setStatus] = useState<BackupStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadErrorStatus, setLoadErrorStatus] = useState<number | null>(null);
  const [busyAction, setBusyAction] = useState<'run' | 'verify' | null>(null);
  const [downloading, setDownloading] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<ActionNotice | null>(null);
  const [verifyResult, setVerifyResult] = useState<BackupVerifyResult | null>(null);
  const [webdavConfig, setWebdavConfig] = useState<BackupWebDAVConfigView | null>(null);
  const [webdavDialogOpen, setWebdavDialogOpen] = useState(false);
  const [schedule, setSchedule] = useState<{ enabled: boolean; intervalHours: number; lastRunAt?: number; lastStatus?: string; lastDetail?: string; nextRunAt?: number } | null>(null);
  const [schedDraft, setSchedDraft] = useState<{ enabled: boolean; intervalHours: number }>({ enabled: false, intervalHours: 24 });
  const [schedDialogOpen, setSchedDialogOpen] = useState(false);
  const [savingSched, setSavingSched] = useState(false);
  // Synchronous guard so a double click cannot submit two backup, verify or download requests before React re-renders.
  const actionInFlight = useRef(false);

  const fetchStatus = useCallback(async (background: boolean) => {
    if (background) setRefreshing(true);
    try {
      const view = await api<BackupStatus>('/backups/status');
      setStatus(view);
      setLoadError(null);
      setLoadErrorStatus(null);
    } catch (err) {
      const statusCode = err instanceof ApiRequestError ? err.status : 0;
      setLoadErrorStatus(statusCode);
      setLoadError(
        statusCode === 404
          ? '当前后端不支持加密备份管理。'
          : statusCode === 403
            ? '仅管理员可查看备份状态。'
            : errorMessage(err),
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void fetchStatus(false);
  }, [fetchStatus]);

  const fetchWebDAVConfig = useCallback(async () => {
    try {
      setWebdavConfig(await api<BackupWebDAVConfigView>('/backups/webdav'));
    } catch {
      // Older backends may not expose WebDAV config endpoints.
    }
    try {
      const sched = await api<{ enabled: boolean; intervalHours: number; lastRunAt?: number; lastStatus?: string; lastDetail?: string; nextRunAt?: number }>('/backups/schedule');
      setSchedule(sched);
      setSchedDraft({ enabled: sched.enabled, intervalHours: sched.intervalHours || 24 });
    } catch {
      // Optional schedule endpoint.
    }
  }, []);

  const handleSaveSchedule = async () => {
    setSavingSched(true);
    try {
      const updated = await api<{ enabled: boolean; intervalHours: number; lastRunAt?: number; lastStatus?: string; lastDetail?: string; nextRunAt?: number }>('/backups/schedule', {
        method: 'PUT',
        body: schedDraft,
      });
      setSchedule(updated);
      setSchedDraft({ enabled: updated.enabled, intervalHours: updated.intervalHours });
      setSchedDialogOpen(false);
      toast.success(updated.enabled ? `已开启定时自动备份（每 ${updated.intervalHours} 小时）。` : '已关闭定时自动备份。', '备份计划已更新');
    } catch (err) {
      toast.error(errorMessage(err), '保存备份计划失败');
    } finally {
      setSavingSched(false);
    }
  };

  useEffect(() => {
    void fetchWebDAVConfig();
  }, [fetchWebDAVConfig]);

  useEffect(() => {
    if (!refreshToken) return;
    void fetchStatus(true);
    void fetchWebDAVConfig();
  }, [refreshToken, fetchStatus, fetchWebDAVConfig]);

  const handleWebDAVChanged = useCallback((view: BackupWebDAVConfigView) => {
    setWebdavConfig(view);
    void fetchStatus(true);
  }, [fetchStatus]);

  // While guardd reports a running job, poll until it finishes so disabled buttons re-enable on their own.
  useEffect(() => {
    if (!status?.busy || busyAction !== null) return;
    const timer = window.setInterval(() => {
      void fetchStatus(true);
    }, 8000);
    return () => window.clearInterval(timer);
  }, [status?.busy, busyAction, fetchStatus]);

  const state: BackupState = status ? backupStateOf(status) : 'unreachable';
  const stateMeta = STATE_META[state];
  const usable = Boolean(status && state === 'enabled');
  const entries = status?.entries ?? [];
  const verifyBad = Boolean(verifyResult && (!verifyResult.ok || verifyResult.failed > 0));
  const lastOperationMeta = status?.lastOperation ? operationMeta(status.lastOperation) : null;

  const lockedReason = !usable
    ? '加密备份未启用或不可用'
    : busyAction === 'run'
      ? '正在执行备份…'
      : busyAction === 'verify'
        ? '正在校验全部备份…'
        : downloading
          ? '正在下载密文…'
          : status?.busy
            ? '已有备份任务正在运行，请稍后重试'
            : '';
  const actionLocked = Boolean(lockedReason);

  const applyActionError = (err: unknown, action: ActionKind) => {
    const notice = backupErrorNotice(err, action);
    setActionNotice(notice);
    if (notice.tone === 'success') toast.success(notice.message, notice.title);
    else if (notice.tone === 'info') toast.info(notice.message, notice.title);
    else if (notice.tone === 'warning') toast.warning(notice.message, notice.title);
    else toast.error(notice.message, notice.title);
  };

  const refreshAfterError = async (err: unknown) => {
    if (err instanceof ApiRequestError && ['BACKUP_BUSY', 'BACKUP_TIMEOUT', 'BACKUP_DISABLED', 'BACKUP_UNAVAILABLE'].includes(err.code)) {
      await fetchStatus(true);
    }
  };

  const handleRun = async () => {
    if (actionLocked || actionInFlight.current) return;
    actionInFlight.current = true;
    setBusyAction('run');
    setActionNotice(null);
    try {
      const result = await api<BackupRunResult>('/backups/run', { method: 'POST', body: {} });
      setVerifyResult(null);
      const uploadFailed = result.uploadStatus === 'failed';
      const uploadNote = result.uploadStatus === 'ok'
        ? `；已上传 WebDAV（${result.uploadTarget || '已配置目标'}）`
        : uploadFailed
          ? `；WebDAV 上传失败（${uploadCodeDisplay(result.uploadCode)}），本地归档已保留`
          : '';
      setActionNotice({
        tone: uploadFailed ? 'warning' : 'success',
        title: uploadFailed ? '本地归档已创建，WebDAV 上传失败' : '加密备份归档已创建',
        message: `已生成 ${result.name}（${formatBytes(result.size)}，${result.container || 'tar.gz'}），快照 ${result.snapshot || '未记录'}；保留 ${result.kept} 份（策略 ${result.retention} 份），清理 ${result.pruned} 份，跳过 ${result.skipped} 份${uploadNote}。`,
      });
      if (uploadFailed) toast.warning(`本地归档 ${result.name} 已保留；WebDAV 上传失败（${uploadCodeDisplay(result.uploadCode)}）。`, 'WebDAV 上传失败');
      else toast.success(`已创建 ${result.name}：保留 ${result.kept} 份，清理 ${result.pruned} 份${result.uploadStatus === 'ok' ? '，已上传 WebDAV' : ''}。`, '加密备份归档完成');
      await fetchStatus(true);
    } catch (err) {
      applyActionError(err, 'run');
      await refreshAfterError(err);
    } finally {
      actionInFlight.current = false;
      setBusyAction(null);
    }
  };

  const handleVerify = async () => {
    if (actionLocked || actionInFlight.current) return;
    actionInFlight.current = true;
    setBusyAction('verify');
    setActionNotice(null);
    try {
      const result = await api<BackupVerifyResult>('/backups/verify', { method: 'POST', body: {} });
      setVerifyResult(result);
      const bad = !result.ok || result.failed > 0;
      setActionNotice({
        tone: bad ? 'danger' : result.total === 0 ? 'info' : 'success',
        title: bad ? '校验发现失败项' : '校验完成',
        message: result.total === 0
          ? '没有可校验的备份。'
          : `共 ${result.total} 份：通过 ${result.passed} 份，失败 ${result.failed} 份，明细见下方。`,
      });
      if (bad) toast.error(`校验失败 ${result.failed} 份（共 ${result.total} 份），请查看失败项。`, '备份校验失败');
      else toast.success(result.total === 0 ? '没有可校验的备份。' : `已校验 ${result.total} 份，全部通过。`, '备份校验完成');
      await fetchStatus(true);
    } catch (err) {
      applyActionError(err, 'verify');
      await refreshAfterError(err);
    } finally {
      actionInFlight.current = false;
      setBusyAction(null);
    }
  };

  const handleDownload = async (entry: BackupEntry) => {
    if (actionLocked || actionInFlight.current) return;
    actionInFlight.current = true;
    setDownloading(entry.name);
    setActionNotice(null);
    try {
      const result = await downloadBackupCiphertext(entry.name, entry.size);
      toast.success(`已开始下载 ${result.name}（${formatBytes(result.size)}）。`, '开始下载');
    } catch (err) {
      applyActionError(err, 'download');
    } finally {
      actionInFlight.current = false;
      setDownloading(null);
    }
  };

  return (
    <section
      className="card backup-manager-card"
      aria-label="加密备份管理"
      data-backup-state={status ? state : 'loading'}
      data-backup-busy={status?.busy ? 'true' : 'false'}
    >
      <div className="card-head">
        <div>
          <div className="card-title"><HardDrive size={16} aria-hidden="true" />加密备份管理</div>
          <div className="card-sub">创建、校验与下载备份，可选 WebDAV 上传。</div>
        </div>
        <div className="backup-head-actions">
          {status && <Badge tone={stateMeta.tone} dot>{stateMeta.label}</Badge>}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => {
              if (schedule) setSchedDraft({ enabled: schedule.enabled, intervalHours: schedule.intervalHours || 24 });
              setSchedDialogOpen(true);
            }}
            title="配置定时自动备份周期"
          >
            <Clock3 size={14} aria-hidden="true" />
            定时计划
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setWebdavDialogOpen(true)}
            title="配置 WebDAV 上传目的地"
          >
            <Cloud size={14} aria-hidden="true" />
            配置 WebDAV
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => {
              void fetchStatus(true);
              void fetchWebDAVConfig();
            }}
            disabled={loading || refreshing || busyAction !== null}
            title="刷新备份状态与最近操作"
          >
            <RefreshCw size={14} className={refreshing ? 'spin' : undefined} />
            刷新
          </button>
        </div>
      </div>

      <div className="card-body backup-manager-body">
        {loading && !status && <LoadingState label="正在读取加密备份状态…" rows={4} />}

        {!status && !loading && loadError && (
          loadErrorStatus === 404 ? (
            <EmptyState
              compact
              icon={FileArchive}
              title="加密备份管理不可用"
              description={<>{loadError} 可参考下方 CLI。</>}
            />
          ) : (
            <Notice tone={loadErrorStatus === 403 ? 'warning' : 'danger'} compact title="读取备份状态失败">
              {loadError}
              <div className="backup-retry-row">
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => void fetchStatus(false)}>
                  <RefreshCw size={14} /> 重试
                </button>
              </div>
            </Notice>
          )
        )}

        {status && (
          <>
            {loadError && (
              <Notice tone="warning" compact title="刷新备份状态失败">
                {loadError} 当前显示的是上次读取的状态。
              </Notice>
            )}

            {state === 'disabled' && (
              <Notice tone="warning" compact title="Web 加密备份未启用">
                {status.notice && <span>{status.notice} </span>}
                请管理员在 guardd.env 中配置 <code>VANTAGE_BACKUP_PASSPHRASE_FILE</code> 或 <code>VANTAGE_BACKUP_PASSPHRASE</code>，以及 <code>VANTAGE_BACKUP_DIR</code>，然后重启 guardd。
              </Notice>
            )}
            {state === 'legacy' && (
              <Notice tone="warning" compact title="加密备份管理不可用">
                {status.notice || '当前 guardd 不支持或拒绝了备份操作，请升级 guardd 或检查 API socket 授权。'}
              </Notice>
            )}
            {state === 'unreachable' && (
              <Notice tone="warning" compact title="无法使用加密备份管理">
                {status.notice || '无法连接 guardd 备份服务，请检查 guardd 是否运行及 VANTAGE_GUARD_SOCKET 配置。'}
              </Notice>
            )}

            <dl className="backup-facts">
              <div>
                <dt>保留份数</dt>
                <dd>{status.retention > 0 ? `${formatCount(status.retention)} 份` : '未设置'}</dd>
              </div>
              <div>
                <dt>受管备份</dt>
                <dd>
                  {formatCount(status.entries.length)} 份
                  {status.totalEntries !== status.entries.length && (
                    <em className="backup-fact-note">清单共 {formatCount(status.totalEntries)} 份，展示最近 {formatCount(status.entries.length)} 份</em>
                  )}
                </dd>
              </div>
              <div>
                <dt>最近清单更新</dt>
                <dd className="mono" title={formatUtcTime(status.updatedAt) || undefined}>
                  {status.updatedAt ? formatLocalTime(status.updatedAt) : '尚无清单记录'}
                </dd>
              </div>
              <div>
                <dt>下载与任务限制</dt>
                <dd>
                  单份下载上限 {formatBytes(status.limits?.maxDownloadBytes)}
                  {' · '}任务超时 {status.limits?.jobTimeoutSeconds ? `${formatCount(status.limits.jobTimeoutSeconds)} 秒` : '由 guardd 控制'}
                </dd>
              </div>
              <div data-backup-webdav={status.webdav?.configured ? (status.webdav.code || 'configured') : 'disabled'}>
                <dt>WebDAV 目的地</dt>
                <dd>
                  {status.webdav?.configured
                    ? (
                      <>
                        <span className="mono">{status.webdav.target || '已配置（目标已脱敏）'}</span>
                        <em className="backup-fact-note">
                          {status.webdav.code === 'WEBDAV_READY' ? '已启用，每次成功归档后上传' : `配置异常（${status.webdav.code}），本地备份不受影响`}
                        </em>
                        {webdavConfig?.configured && (
                          <em className="backup-fact-note">
                            Web 配置{webdavConfig.enabled ? '' : '已停用'} · {webdavConfig.usernameConfigured ? '用户名已配置' : '无认证'}
                            {webdavConfig.tlsPinConfigured ? ' · 证书已固定' : ''}
                          </em>
                        )}
                      </>
                    )
                    : '未配置（仅本地备份目录）'}
                </dd>
              </div>
              <div data-backup-last-upload={status.lastUpload ? status.lastUpload.status : 'none'}>
                <dt>最近 WebDAV 上传</dt>
                <dd>
                  {status.lastUpload
                    ? (
                      <>
                        {status.lastUpload.status === 'ok' ? '成功' : `失败（${uploadCodeDisplay(status.lastUpload.code)}）`}
                        <em className="backup-fact-note">
                          {formatLocalTime(status.lastUpload.at)} · <span className="mono">{shortenMiddle(status.lastUpload.name, 28)}</span>
                        </em>
                      </>
                    )
                    : '尚无上传记录'}
                </dd>
              </div>
              {schedule && (
                <div>
                  <dt>定时自动备份</dt>
                  <dd>
                    {schedule.enabled ? `已开启 · 每 ${schedule.intervalHours} 小时` : '未开启（手动触发）'}
                    <em className="backup-fact-note">
                      {schedule.enabled && schedule.nextRunAt
                        ? `下次：${formatLocalTime(schedule.nextRunAt)}`
                        : schedule.lastDetail || '点击右上角“定时计划”配置'}
                    </em>
                  </dd>
                </div>
              )}
            </dl>

            <div className="backup-last-op" data-backup-last-op={status.lastOperation ? (status.lastOperation.code || (status.lastOperation.ok ? 'OK' : 'FAILED')) : 'none'}>
              <div className="backup-last-op-head">
                <h4><Clock3 size={13} aria-hidden="true" />最近操作结果</h4>
                {status.lastOperation && lastOperationMeta ? (
                  <>
                    <span className="backup-last-op-kind">{lastOperationMeta.kindLabel}</span>
                    <Badge tone={lastOperationMeta.tone} dot>
                      {lastOperationMeta.codeLabel} · {lastOperationMeta.code}
                    </Badge>
                  </>
                ) : (
                  <span className="backup-last-op-empty">尚无操作记录</span>
                )}
              </div>
              {status.lastOperation ? (
                <>
                  <p className="backup-last-op-time">
                    开始 {formatLocalTime(status.lastOperation.startedAt)} · 结束 {formatLocalTime(status.lastOperation.finishedAt)}
                  </p>
                  <p className="backup-last-op-detail">{operationDetail(status.lastOperation)}</p>
                </>
              ) : (
                <p className="backup-last-op-detail">尚无备份或校验记录。</p>
              )}
            </div>

            <div className="backup-actions">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handleRun()}
                disabled={actionLocked}
                title={actionLocked ? lockedReason : '立即创建一份加密备份，并按保留策略清理旧备份'}
              >
                {busyAction === 'run' ? <Spinner size={14} /> : <HardDrive size={14} />}
                {busyAction === 'run' ? '正在备份…' : '立即备份'}
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleVerify()}
                disabled={actionLocked}
                title={actionLocked ? lockedReason : '校验全部备份：在内存中解密验证，不写入文件'}
              >
                {busyAction === 'verify' ? <Spinner size={14} /> : <ListChecks size={14} />}
                {busyAction === 'verify' ? '正在校验…' : '校验全部'}
              </button>
              {actionLocked && usable && (
                <span className="backup-action-hint">
                  {lockedReason}{status.busy && busyAction === null && !downloading ? ' 完成后会自动刷新状态。' : ''}
                </span>
              )}
            </div>

            {status.busy && busyAction === null && !downloading && (
              <p className="backup-busy-reason" role="status">
                <Spinner size={13} />
                已有备份任务正在运行，备份、校验与下载暂时禁用；状态会自动刷新。
              </p>
            )}

            {actionNotice && (
              <Notice tone={actionNotice.tone} compact title={actionNotice.title}>
                {actionNotice.message}
              </Notice>
            )}

            {verifyResult && (
              <div className={`backup-verify-result ${verifyBad ? 'is-failed' : 'is-ok'}`} role="status" data-verify-failed={String(verifyResult.failed)}>
                <div className="backup-verify-head">
                  <h4><ListChecks size={14} aria-hidden="true" />最近校验结果</h4>
                  <div className="backup-verify-counts">
                    <Badge tone={verifyBad ? 'danger' : 'success'} dot>
                      {verifyBad ? '存在失败项' : verifyResult.total === 0 ? '无可校验备份' : '全部通过'}
                    </Badge>
                    <span>共 {verifyResult.total} 份 · 通过 {verifyResult.passed} 份 · 失败 {verifyResult.failed} 份</span>
                  </div>
                </div>
                {verifyResult.total === 0 ? (
                  <p className="backup-verify-ok">没有可校验的备份。</p>
                ) : verifyResult.failed === 0 ? (
                  <p className="backup-verify-ok">所有备份校验通过。</p>
                ) : (
                  <ul className="backup-verify-failures">
                    {verifyResult.results.filter((item) => !item.ok).map((item) => (
                      <li key={item.name}>
                        <CircleX size={13} aria-hidden="true" />
                        <code className="mono backup-verify-name">{item.name}</code>
                        <span className="backup-verify-size">{formatBytes(item.size)}</span>
                        <Badge tone="danger">{verifyReasonLabel(item.reason)}</Badge>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            <section className="backup-entries" aria-label="受管加密备份条目">
              <div className="backup-section-head">
                <h4><FileArchive size={14} aria-hidden="true" />受管备份条目</h4>
                <span className="backup-section-count">
                  共 {formatCount(status.totalEntries)} 份
                  {entries.length !== status.totalEntries ? ` · 展示最近 ${formatCount(entries.length)} 份` : ''}
                </span>
              </div>
              {entries.length === 0 ? (
                <p className="backup-empty">尚无备份。</p>
              ) : (
                <div className="table-wrap backup-table-wrap">
                  <table className="data-table backup-table">
                    <thead>
                      <tr>
                        <th>备份归档 / 文件（密文）</th>
                        <th>大小</th>
                        <th>创建时间</th>
                        <th>快照 / 主机</th>
                        <th>容器 / 上传</th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {entries.map((entry) => (
                        <tr key={entry.name} data-backup-entry={entry.name}>
                          <td>
                            <code className="mono backup-name" title={entry.name}>{entry.name}</code>
                          </td>
                          <td><span className="mono backup-size">{formatBytes(entry.size)}</span></td>
                          <td>
                            <div className="backup-time">
                              <time dateTime={entry.createdAt} title={formatUtcTime(entry.createdAt) || undefined}>{formatLocalTime(entry.createdAt)}</time>
                              <em>{formatUtcTime(entry.createdAt) || '时间未知'}</em>
                            </div>
                          </td>
                          <td>
                            <div className="backup-snapshot">
                              <strong className="mono" title={entry.snapshot || undefined}>{shortenMiddle(entry.snapshot)}</strong>
                              <em>{entry.hostname ? <span className="mono">{entry.hostname}</span> : '主机名未记录'}</em>
                            </div>
                          </td>
                          <td>
                            <div className="backup-container">
                              <Badge tone={entry.container === 'vngbak' ? 'neutral' : 'info'}>
                                {entry.container || (entry.name.endsWith('.tar.gz') ? 'tar.gz' : 'vngbak')}
                              </Badge>
                              {entry.uploadStatus === 'ok' && <em className="backup-fact-note">WebDAV 已上传</em>}
                              {entry.uploadStatus === 'failed' && (
                                <em className="backup-fact-note">WebDAV 失败{entry.uploadCode ? `（${uploadCodeDisplay(entry.uploadCode)}）` : ''}</em>
                              )}
                            </div>
                          </td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleDownload(entry)}
                              disabled={actionLocked}
                              title={actionLocked ? lockedReason : '下载该备份'}
                            >
                              {downloading === entry.name ? <Spinner size={14} /> : <Download size={14} />}
                              {downloading === entry.name ? '下载中…' : '下载归档'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}
      </div>

      <BackupWebDAVDialog
        open={webdavDialogOpen}
        onClose={() => setWebdavDialogOpen(false)}
        initialConfig={webdavConfig}
        onChanged={handleWebDAVChanged}
      />

      <Modal
        open={schedDialogOpen}
        onClose={() => { if (!savingSched) setSchedDialogOpen(false); }}
        title="定时自动备份计划"
        subtitle="按周期自动触发加密归档，并在启用 WebDAV 时自动上传。"
        icon={<Clock3 size={20} />}
        closeDisabled={savingSched}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setSchedDialogOpen(false)} disabled={savingSched}>取消</button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleSaveSchedule()}
              disabled={savingSched}
            >
              {savingSched ? <Spinner size={14} /> : null}
              保存计划
            </button>
          </>
        }
      >
        <div className="form-stack">
          <div className="field" style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', padding: '10px 12px', borderRadius: 10, border: '1px solid var(--line)' }}>
            <div>
              <span className="field-label" style={{ marginBottom: 2 }}>启用定时自动备份</span>
              <span className="field-hint">后台按设定周期自动创建受管加密归档</span>
            </div>
            <Switch
              checked={schedDraft.enabled}
              onChange={(enabled) => setSchedDraft((prev) => ({ ...prev, enabled }))}
              disabled={savingSched}
              label="启用定时自动备份"
            />
          </div>
          <label className="field">
            <span className="field-label">备份周期</span>
            <select
              className="select"
              value={schedDraft.intervalHours}
              onChange={(e) => setSchedDraft((prev) => ({ ...prev, intervalHours: Number(e.target.value) }))}
              disabled={savingSched || !schedDraft.enabled}
            >
              <option value={6}>每 6 小时</option>
              <option value={12}>每 12 小时</option>
              <option value={24}>每天（24 小时）</option>
              <option value={72}>每 3 天（72 小时）</option>
              <option value={168}>每周（7 天）</option>
            </select>
            {schedule?.lastDetail && (
              <span className="field-hint">最近一次执行：{schedule.lastDetail}</span>
            )}
          </label>
        </div>
      </Modal>
    </section>
  );
}
