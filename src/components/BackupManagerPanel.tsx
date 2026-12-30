import { useCallback, useEffect, useRef, useState } from 'react';
import {
  CircleX,
  Clock3,
  Download,
  FileArchive,
  HardDrive,
  Info,
  ListChecks,
  LockKeyhole,
  RefreshCw,
  Terminal,
} from 'lucide-react';
import { api, ApiRequestError, downloadBackupCiphertext, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { formatBytes, formatCount } from '../lib/format';
import { Badge, EmptyState, LoadingState, Notice, Spinner } from './ui';
import type {
  BackupEntry,
  BackupLastOperation,
  BackupRunResult,
  BackupStatus,
  BackupVerifyResult,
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
  disabled: { label: '未配置禁用', tone: 'neutral' },
  legacy: { label: '旧后端不可用', tone: 'neutral' },
  unreachable: { label: '备份服务不可用', tone: 'warning' },
};

const VERIFY_REASON_LABELS: Record<string, string> = {
  missing: '文件缺失',
  unreadable: '文件无法读取',
  not_regular: '不是普通文件',
  size_mismatch: '大小与清单不一致',
  too_large: '超过大小上限',
  decrypt_failed: '解密失败（口令不匹配或密文损坏）',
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
      ? '校验全部失败'
      : action === 'download'
        ? '下载密文失败'
        : '读取加密备份状态失败';
  if (!(error instanceof ApiRequestError)) {
    return { tone: 'danger', title: fallbackTitle, message: errorMessage(error) };
  }
  const detail = error.message;
  switch (error.code) {
    case 'BACKUP_BUSY':
      return {
        tone: 'warning',
        title: '已有备份任务正在运行（HTTP 409）',
        message: `${detail || '已有备份任务正在运行，请稍后再试。'} 请等待当前任务结束后再操作；状态会自动刷新。`,
      };
    case 'BACKUP_DISABLED':
      return {
        tone: 'warning',
        title: 'Web 加密备份未启用（HTTP 503）',
        message: `${detail || 'Web 加密备份未启用。'} 请由管理员在 guardd 的 root 环境（guardd.env）配置 VANTAGE_BACKUP_PASSPHRASE_FILE（或 VANTAGE_BACKUP_PASSPHRASE）与 VANTAGE_BACKUP_DIR 后重启 guardd；Web 不接收也不回显口令。`,
      };
    case 'BACKUP_UNAVAILABLE':
      return {
        tone: 'warning',
        title: 'guardd 备份服务不可用（HTTP 503）',
        message: `${detail || 'guardd 备份服务暂不可用。'} 请检查 guardd 是否运行以及 API 的 VANTAGE_GUARD_SOCKET 配置。`,
      };
    case 'BACKUP_TIMEOUT':
      return {
        tone: 'warning',
        title: '备份操作超时（HTTP 504）',
        message: `${detail || '备份操作超时。'} guardd 可能仍在执行；请稍后刷新状态确认最近操作结果，避免立即重复提交。`,
      };
    case 'BACKUP_CANCELED':
      return { tone: 'warning', title: '备份操作已取消（HTTP 503）', message: detail || '备份操作已取消，可稍后重试。' };
    case 'BACKUP_DOWNLOAD_INTEGRITY':
      return {
        tone: 'danger',
        title: '下载的密文未通过完整性校验',
        message: `${detail || '下载的备份密文完整性校验失败。'} 未保存任何文件，请重试；若持续失败请使用 CLI 校验。`,
      };
    case 'BACKUP_FILE_UNSAFE':
      return {
        tone: 'danger',
        title: '备份文件未通过服务端安全检查（HTTP 409）',
        message: detail || '备份文件未通过安全检查，已拒绝读取。',
      };
    case 'BACKUP_NOT_FOUND':
      return {
        tone: 'warning',
        title: '未找到受管备份（HTTP 404）',
        message: `${detail || '未找到受管的加密备份。'} 可能已被 CLI 清理；请刷新备份列表。`,
      };
    case 'BACKUP_TOO_MANY':
      return {
        tone: 'warning',
        title: '备份数量超过 Web 校验上限（HTTP 422）',
        message: `${detail || '受管备份数量超过单次校验上限。'} 请使用主机终端 CLI 校验（见下方参考）。`,
      };
    case 'BACKUP_INVALID_NAME':
    case 'BACKUP_INVALID_REQUEST':
      return { tone: 'danger', title: '备份请求无效（HTTP 400）', message: detail || '备份请求无效。' };
    case 'BACKUP_FAILED':
      return {
        tone: 'danger',
        title: `${fallbackTitle}（HTTP 502）`,
        message: `${detail || '备份操作失败。'} 请在下方“最近操作”中确认 guardd 记录的结果。`,
      };
    case 'NETWORK_ERROR':
      return { tone: 'danger', title: fallbackTitle, message: detail };
    default:
      if (error.status === 403) {
        return { tone: 'danger', title: '仅管理员可管理加密备份', message: detail || '当前账号无权访问加密备份管理接口。' };
      }
      if (error.status === 404) {
        return {
          tone: 'warning',
          title: '当前后端未提供加密备份管理接口',
          message: '当前后端版本未注册 /api/backups 路由；可继续使用下方 CLI 参考。',
        };
      }
      return { tone: 'danger', title: fallbackTitle, message: detail };
  }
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
  };
  const tone = code === 'OK' ? 'success' : code === 'FAILED' ? 'danger' : code === 'BUSY' || code === 'TIMEOUT' ? 'warning' : 'neutral';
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
  } else if (operation.kind === 'verify') {
    if (operation.verified !== undefined && operation.verified !== null) parts.push(`通过 ${operation.verified} 份`);
    if (operation.failed !== undefined && operation.failed !== null) parts.push(`失败 ${operation.failed} 份`);
  }
  return parts.length > 0 ? parts.join(' · ') : '本次操作未记录计数明细。';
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
          ? '当前后端未提供加密备份管理接口（/api/backups/status 返回 404）。'
          : statusCode === 403
            ? '当前账号无权读取加密备份管理状态（仅管理员可访问）。'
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

  useEffect(() => {
    if (!refreshToken) return;
    void fetchStatus(true);
  }, [refreshToken, fetchStatus]);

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
    ? '加密备份未启用或不可用，操作已禁用'
    : busyAction === 'run'
      ? '正在执行备份…'
      : busyAction === 'verify'
        ? '正在校验全部备份…'
        : downloading
          ? '正在下载密文…'
          : status?.busy
            ? 'guardd 报告已有备份任务正在运行（busy），请稍后重试'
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
      setActionNotice({
        tone: 'success',
        title: '加密备份已创建',
        message: `已生成 ${result.name}（${formatBytes(result.size)}），快照 ${result.snapshot || '未记录'}；保留 ${result.kept} 份，清理 ${result.pruned} 份，跳过 ${result.skipped} 份（保留策略 ${result.retention} 份）。`,
      });
      toast.success(`已创建 ${result.name}：保留 ${result.kept} 份，清理 ${result.pruned} 份。`, '加密备份完成');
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
        title: bad ? '校验完成 · 存在失败项' : '校验完成 · 全部通过',
        message: result.total === 0
          ? '当前没有受管备份可校验（共 0 份）。'
          : `共 ${result.total} 份，通过 ${result.passed} 份，失败 ${result.failed} 份；逐项结果见下方校验结果。`,
      });
      if (bad) toast.error(`校验失败 ${result.failed} 份（共 ${result.total} 份），请查看失败行。`, '备份校验存在失败');
      else toast.success(result.total === 0 ? '当前没有受管备份可校验。' : `已校验 ${result.total} 份，全部通过。`, '备份校验完成');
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
      toast.success(`已开始下载密文 ${result.name}（${formatBytes(result.size)}）；文件仅含密文，解密需在主机侧使用口令。`, '下载已开始');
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
          <div className="card-sub">由 guardd 创建并校验原生配置快照的加密备份；Web 仅触发操作与下载密文，恢复仅限 CLI</div>
        </div>
        <div className="backup-head-actions">
          {status && <Badge tone={stateMeta.tone} dot>{stateMeta.label}</Badge>}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void fetchStatus(true)}
            disabled={loading || refreshing || busyAction !== null}
            title="刷新加密备份状态、条目与最近操作结果"
          >
            <RefreshCw size={14} className={refreshing ? 'spin' : undefined} />
            刷新
          </button>
        </div>
      </div>

      <div className="card-body backup-manager-body">
        <p className="backup-boundary">
          <LockKeyhole size={13} aria-hidden="true" />
          <span>
            <strong>配置边界：</strong>口令与备份目录只由 root 在 guardd.env 配置（<code>VANTAGE_BACKUP_PASSPHRASE_FILE</code> 或 <code>VANTAGE_BACKUP_PASSPHRASE</code>、<code>VANTAGE_BACKUP_DIR</code>）；Web 不接收、不保存、不回显口令，页面只展示元数据与密文下载。
          </span>
        </p>

        {loading && !status && <LoadingState label="正在读取加密备份状态…" rows={4} />}

        {!status && !loading && loadError && (
          loadErrorStatus === 404 ? (
            <EmptyState
              compact
              icon={FileArchive}
              title="加密备份管理不可用（当前后端未提供接口）"
              description={<>{loadError} 下方仍保留主机终端 CLI 参考；本页不会反复重试不存在的接口。</>}
            />
          ) : (
            <Notice tone={loadErrorStatus === 403 ? 'warning' : 'danger'} compact title="读取加密备份状态失败">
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
              <Notice tone="warning" compact title="刷新加密备份状态失败">
                {loadError} 已保留上次读取的备份状态与条目，可能不是最新。
              </Notice>
            )}

            {state === 'disabled' && (
              <Notice tone="info" compact title="Web 加密备份未启用">
                {status.notice && <span>{status.notice} </span>}
                请由管理员在 guardd 的 root 环境（如 <code>deploy/go/guardd.env</code>）配置 <code>VANTAGE_BACKUP_PASSPHRASE_FILE</code>（推荐，owner-only 0600 文件）或 <code>VANTAGE_BACKUP_PASSPHRASE</code>，并配置 <code>VANTAGE_BACKUP_DIR</code> 后重启 guardd；Web 不接收口令输入。
              </Notice>
            )}
            {state === 'legacy' && (
              <Notice tone="info" compact title="加密备份管理不可用（旧后端或权限受限）">
                {status.notice || '当前 guardd 不支持或拒绝 Web 加密备份操作，请升级 guardd 或检查 API socket 授权。'}
                {' '}不影响下方 CLI 参考的使用。
              </Notice>
            )}
            {state === 'unreachable' && (
              <Notice tone="warning" compact title="无法使用加密备份管理">
                {status.notice || '无法连接 guardd 备份服务，请检查 guardd 是否运行以及 VANTAGE_GUARD_SOCKET 配置。'}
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
                <p className="backup-last-op-detail">guardd 本次启动以来尚未执行备份或校验；记录只保留最近一次操作。</p>
              )}
            </div>

            <div className="backup-actions">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handleRun()}
                disabled={actionLocked}
                title={actionLocked ? lockedReason : '由 guardd 立即创建一份新的加密备份，成功后按保留策略清理受管旧备份并自动校验格式'}
              >
                {busyAction === 'run' ? <Spinner size={14} /> : <HardDrive size={14} />}
                {busyAction === 'run' ? '正在备份…' : '立即备份'}
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleVerify()}
                disabled={actionLocked}
                title={actionLocked ? lockedReason : '在 guardd 内存中认证解密全部受管备份；不写文件、不改变配置或 guardd 状态'}
              >
                {busyAction === 'verify' ? <Spinner size={14} /> : <ListChecks size={14} />}
                {busyAction === 'verify' ? '正在校验…' : '校验全部'}
              </button>
              <span className="backup-action-hint">
                {actionLocked
                  ? `${lockedReason}。${status.busy && busyAction === null && !downloading ? '完成后会自动刷新状态。' : ''}`
                  : '“立即备份”创建后自动应用保留策略；“校验全部”只做内存认证解密，不修改配置。'}
              </span>
            </div>

            {status.busy && busyAction === null && !downloading && (
              <p className="backup-busy-reason" role="status">
                <Spinner size={13} />
                guardd 报告已有备份任务正在运行（busy）：备份、校验与下载已禁用；状态每 8 秒自动刷新，也可手动刷新。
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
                  <h4><ListChecks size={14} aria-hidden="true" />最近一次 Web 校验结果</h4>
                  <div className="backup-verify-counts">
                    <Badge tone={verifyBad ? 'danger' : 'success'} dot>
                      {verifyBad ? '存在失败项' : verifyResult.total === 0 ? '无可校验备份' : '全部通过'}
                    </Badge>
                    <span>共 {verifyResult.total} 份 · 通过 {verifyResult.passed} 份 · 失败 {verifyResult.failed} 份</span>
                  </div>
                </div>
                {verifyResult.total === 0 ? (
                  <p className="backup-verify-ok">当前没有受管备份可供校验。</p>
                ) : verifyResult.failed === 0 ? (
                  <p className="backup-verify-ok">全部受管备份已在 guardd 内存中通过认证解密；未写入文件，也未改变配置或 guardd 状态。</p>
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
                <p className="backup-empty">尚无受管备份。启用 Web 加密备份后点击“立即备份”创建第一份密文备份。</p>
              ) : (
                <div className="table-wrap backup-table-wrap">
                  <table className="data-table backup-table">
                    <thead>
                      <tr>
                        <th>备份文件（密文）</th>
                        <th>大小</th>
                        <th>创建时间</th>
                        <th>快照 / 主机</th>
                        <th>格式</th>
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
                          <td><Badge tone="neutral">v{entry.formatVersion}</Badge></td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleDownload(entry)}
                              disabled={actionLocked}
                              title={actionLocked ? lockedReason : '通过同源认证 Cookie 下载该备份的加密密文（.vngbak），不含明文与口令'}
                            >
                              {downloading === entry.name ? <Spinner size={14} /> : <Download size={14} />}
                              {downloading === entry.name ? '下载中…' : '下载密文'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <p className="backup-table-note">
                <Info size={13} aria-hidden="true" />
                <span>
                  格式 <code>v{entries[0]?.formatVersion ?? '—'}</code> 为加密备份容器版本；完整性由服务端在下载时校验文件大小、文件头与 SHA-256，全部通过后才触发浏览器保存；“校验全部”另外在 guardd 内存中认证解密，不写任何文件。
                </span>
              </p>
            </section>

            <p className="backup-restore-note">
              <Terminal size={13} aria-hidden="true" />
              <span>
                <strong>恢复仅 CLI：</strong>请先停止 guardd，再由 root 在主机执行 <code>vantage-ctl backup restore FILE --yes --passphrase-file …</code>。本页不提供 Web 恢复、删除或单独清理按钮；旧备份仅由“立即备份”成功后按保留策略自动清理。
              </span>
            </p>
          </>
        )}
      </div>
    </section>
  );
}
