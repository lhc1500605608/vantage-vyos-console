import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowUpCircle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  RefreshCw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { Badge, Modal, Notice, Spinner } from './ui';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { formatDateTime } from '../lib/format';

interface BuildInfo {
  version: string;
  commit: string;
  buildTime: string;
  goVersion: string;
  os: string;
  arch: string;
  repo: string;
}

interface ReleaseInfo {
  tag: string;
  name: string;
  publishedAt?: string;
  htmlUrl: string;
  notes?: string;
  assetName?: string;
  assetUrl?: string;
  assetSize?: number;
  sha256Url?: string;
  sha256Available: boolean;
}

interface UpgradeStatus {
  current: BuildInfo;
  deploymentMode: 'native' | 'docker' | 'standalone';
  canSelfUpgrade: boolean;
  repo: string;
  latest?: ReleaseInfo;
  updateAvailable: boolean;
  checkError?: string;
  checkedAt?: number;
  applying: boolean;
  dockerUpgradeCmd?: string;
  cliUpgradeCmd?: string;
}

interface UpgradeApplyResult {
  appliedVersion: string;
  previousVersion?: string;
  rollbackSnapshot?: string;
  restartScheduled: boolean;
  message: string;
}

const MODE_LABELS: Record<UpgradeStatus['deploymentMode'], { label: string; tone: 'success' | 'info' | 'neutral' }> = {
  native: { label: 'VyOS 原生部署', tone: 'success' },
  docker: { label: 'Docker 容器部署', tone: 'info' },
  standalone: { label: '独立运行', tone: 'neutral' },
};

function formatMB(bytes?: number): string {
  if (!bytes || bytes <= 0) return '—';
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function SystemUpgradeCard({ refreshToken }: { refreshToken: number }) {
  const toast = useToast();
  const [status, setStatus] = useState<UpgradeStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [confirmOnlineOpen, setConfirmOnlineOpen] = useState(false);
  const [uploadModalOpen, setUploadModalOpen] = useState(false);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadSha, setUploadSha] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [reconnecting, setReconnecting] = useState<string | null>(null);
  const pollTimer = useRef<number | null>(null);

  const load = useCallback(async (forceRefresh = false) => {
    if (forceRefresh) {
      setChecking(true);
    } else {
      setLoading((prev) => prev && !status);
    }
    setError(null);
    try {
      const qs = forceRefresh ? '?refresh=1' : '';
      const data = await api<UpgradeStatus>(`/system/upgrade/status${qs}`);
      setStatus(data);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
      setChecking(false);
    }
  }, [status]);

  useEffect(() => {
    void load(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshToken]);

  useEffect(() => {
    return () => {
      if (pollTimer.current) window.clearInterval(pollTimer.current);
    };
  }, []);

  const startReconnectPoll = (targetVer: string) => {
    setReconnecting(`正在重启服务以切换至 ${targetVer || '新版本'}，请稍候…`);
    let attempts = 0;
    if (pollTimer.current) window.clearInterval(pollTimer.current);
    window.setTimeout(() => {
      pollTimer.current = window.setInterval(async () => {
        attempts += 1;
        try {
          const res = await fetch('/api/health', { cache: 'no-store' });
          if (res.ok) {
            if (pollTimer.current) window.clearInterval(pollTimer.current);
            setReconnecting('新版本已上线，正在刷新界面…');
            window.setTimeout(() => window.location.reload(), 600);
            return;
          }
        } catch {
          // Expected briefly during restart
        }
        if (attempts >= 30) {
          if (pollTimer.current) window.clearInterval(pollTimer.current);
          setReconnecting(null);
          toast.error('服务重启超时，请检查路由器上 vantage-api / vantage-guardd 状态。');
        }
      }, 2000);
    }, 3000);
  };

  const handleOnlineUpgrade = async () => {
    setSubmitting(true);
    try {
      const res = await api<UpgradeApplyResult>('/system/upgrade/apply', { method: 'POST', body: {} });
      setConfirmOnlineOpen(false);
      toast.success(res.message || '升级包已应用，正在重启服务');
      startReconnectPoll(res.appliedVersion);
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleUploadUpgrade = async () => {
    if (!uploadFile) {
      toast.error('请先选择 .tar.gz 离线升级包');
      return;
    }
    setSubmitting(true);
    try {
      const form = new FormData();
      form.append('bundle', uploadFile);
      if (uploadSha.trim()) {
        form.append('sha256', uploadSha.trim());
      }
      const res = await fetch('/api/system/upgrade/upload', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Vantage-Client': 'web' },
        body: form,
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body?.error?.message || `上传升级失败 (HTTP ${res.status})`);
      }
      setUploadModalOpen(false);
      setUploadFile(null);
      setUploadSha('');
      toast.success(body.message || '离线升级包已应用，正在重启服务');
      startReconnectPoll(body.appliedVersion || '新版本');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '离线升级失败');
    } finally {
      setSubmitting(false);
    }
  };

  const copyCommand = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      toast.success('已复制升级命令');
    } catch {
      toast.error('复制失败，请手动复制');
    }
  };

  const modeMeta = status ? MODE_LABELS[status.deploymentMode] : null;
  const canOnlineClick = Boolean(
    status?.canSelfUpgrade &&
    status?.updateAvailable &&
    status?.latest?.assetUrl &&
    status?.latest?.sha256Available &&
    !reconnecting,
  );

  return (
    <section className="card backup-card">
      <div className="backup-head">
        <div>
          <div className="card-title">
            <ArrowUpCircle size={16} />
            版本与在线升级
            {modeMeta && <Badge tone={modeMeta.tone}>{modeMeta.label}</Badge>}
            {status?.updateAvailable && status.latest && (
              <Badge tone="warning">发现新版本 {status.latest.tag}</Badge>
            )}
          </div>
          <div className="card-sub">
            {status?.checkedAt
              ? `上次检查：${formatDateTime(status.checkedAt, true)}`
              : '查看当前运行版本、校验 GitHub Release 或上传离线升级包'}
          </div>
        </div>
        <div className="backup-head-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void load(true)}
            disabled={checking || Boolean(reconnecting)}
          >
            <RefreshCw size={14} className={checking ? 'spin' : ''} />
            检查更新
          </button>
          {status?.canSelfUpgrade && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setUploadModalOpen(true)}
              disabled={Boolean(reconnecting)}
            >
              <Upload size={14} />
              离线升级包
            </button>
          )}
          {canOnlineClick && status?.latest && (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => setConfirmOnlineOpen(true)}
              disabled={submitting || Boolean(reconnecting)}
            >
              <Download size={14} />
              升级至 {status.latest.tag}
            </button>
          )}
        </div>
      </div>

      {reconnecting && (
        <div className="card-pad">
          <Notice tone="info">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <Spinner size={14} />
              {reconnecting}
            </span>
          </Notice>
        </div>
      )}

      {error && (
        <div className="card-pad">
          <Notice tone="danger">{error}</Notice>
        </div>
      )}

      {loading && !status && (
        <div className="card-pad" style={{ display: 'flex', alignItems: 'center', gap: 8, opacity: 0.7 }}>
          <Spinner size={14} /> 正在检查版本信息…
        </div>
      )}

      {status && (
        <div className="backup-facts">
          <div className="backup-fact">
            <span>当前版本</span>
            <strong className="mono">{status.current.version}</strong>
            <small className="mono">
              {status.current.commit !== 'unknown' ? status.current.commit : status.current.goVersion} · {status.current.os}/{status.current.arch}
            </small>
          </div>
          <div className="backup-fact">
            <span>最新版本</span>
            {status.latest ? (
              <>
                <strong className="mono">{status.latest.tag}</strong>
                <small>
                  {status.updateAvailable
                    ? `升级包 ${formatMB(status.latest.assetSize)} · ${status.latest.sha256Available ? '含 SHA-256 校验' : '缺少校验和'}`
                    : '当前已是最新版本'}
                </small>
              </>
            ) : (
              <>
                <strong>未获取到 Release</strong>
                <small>{status.checkError || '可点击右上角检查更新或使用离线包'}</small>
              </>
            )}
          </div>
          <div className="backup-fact">
            <span>发布渠道</span>
            <strong className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              <a
                href={`https://github.com/${status.repo}/releases`}
                target="_blank"
                rel="noreferrer"
                style={{ color: 'inherit', textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: 4 }}
              >
                {status.repo}
                <ExternalLink size={12} />
              </a>
            </strong>
            <small>{status.canSelfUpgrade ? '经 guardd 校验后原子替换并留存回滚快照' : '由外部容器编排或 CLI 管理'}</small>
          </div>
          <div className="backup-fact">
            <span>{status.deploymentMode === 'docker' ? 'Docker 升级命令' : '命令行升级 / 回滚'}</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 2 }}>
              <code className="mono" style={{ fontSize: 11, opacity: 0.9, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {status.deploymentMode === 'docker' ? status.dockerUpgradeCmd : status.cliUpgradeCmd}
              </code>
              <button
                type="button"
                className="btn btn-xs"
                onClick={() => void copyCommand((status.deploymentMode === 'docker' ? status.dockerUpgradeCmd : status.cliUpgradeCmd) || '')}
                title="复制命令"
              >
                <Copy size={12} />
              </button>
            </div>
            <small>{status.deploymentMode === 'docker' ? '在宿主机 compose 目录执行' : '异常时可执行 vantage-deploy.sh rollback'}</small>
          </div>
        </div>
      )}

      {status?.updateAvailable && status.latest?.notes && (
        <div className="card-pad" style={{ paddingTop: 0 }}>
          <details>
            <summary style={{ cursor: 'pointer', fontSize: 12, opacity: 0.85, userSelect: 'none' }}>
              查看 {status.latest.tag} 更新说明
            </summary>
            <pre
              className="mono"
              style={{
                marginTop: 8,
                padding: '10px 12px',
                borderRadius: 8,
                fontSize: 12,
                whiteSpace: 'pre-wrap',
                maxHeight: 200,
                overflow: 'auto',
                background: 'color-mix(in srgb, var(--surface-inset, rgba(128,128,128,0.08)) 65%, transparent)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              {status.latest.notes}
            </pre>
          </details>
        </div>
      )}

      <Modal
        open={confirmOnlineOpen}
        onClose={() => !submitting && setConfirmOnlineOpen(false)}
        title="确认在线升级"
        subtitle={status?.latest ? `${status.current.version} → ${status.latest.tag}` : undefined}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setConfirmOnlineOpen(false)} disabled={submitting}>
              取消
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void handleOnlineUpgrade()} disabled={submitting}>
              {submitting ? <><Spinner size={14} /> 正在下载并校验…</> : <><ShieldCheck size={14} /> 确认升级并重启</>}
            </button>
          </>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 13 }}>
          <p style={{ margin: 0 }}>
            系统将从 GitHub Release 下载 <code className="mono">{status?.latest?.assetName}</code>，执行 SHA-256 校验与新二进制自检，自动备份旧版本快照后原子替换并重启服务。
          </p>
          <Notice tone="info">
            升级期间 WebUI 会短暂中断约 3–5 秒，路由器转发流量与 VyOS 配置不受影响。
          </Notice>
        </div>
      </Modal>

      <Modal
        open={uploadModalOpen}
        onClose={() => !submitting && setUploadModalOpen(false)}
        title="上传离线升级包"
        subtitle="支持 build-release.sh 生成的标准 .tar.gz 发行包（最大 80 MiB）"
        footer={
          <>
            <button type="button" className="btn" onClick={() => setUploadModalOpen(false)} disabled={submitting}>
              取消
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void handleUploadUpgrade()} disabled={submitting || !uploadFile}>
              {submitting ? <><Spinner size={14} /> 正在上传并校验…</> : <><CheckCircle2 size={14} /> 校验并应用升级</>}
            </button>
          </>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <label className="field">
            <span>升级包文件 (.tar.gz)</span>
            <input
              type="file"
              accept=".tar.gz,.tgz,application/gzip"
              onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
            />
          </label>
          <label className="field">
            <span>预期 SHA-256 校验和（可选，推荐填写）</span>
            <input
              type="text"
              className="mono"
              placeholder="64 位十六进制 SHA-256"
              value={uploadSha}
              onChange={(e) => setUploadSha(e.target.value)}
            />
          </label>
        </div>
      </Modal>
    </section>
  );
}
