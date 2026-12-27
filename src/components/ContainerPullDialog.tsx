import { useEffect, useRef, useState, type FormEvent } from 'react';
import { CheckCircle2, Download } from 'lucide-react';
import { Badge, Modal, Notice, Spinner } from './ui';
import { api, errorMessage } from '../api';
import { cx, formatBytes } from '../lib/format';
import type { ImagePullJob, ImagePullStatus } from '../../shared/types';

export interface ContainerPullDialogProps {
  open: boolean;
  onClose: () => void;
  initialReference?: string;
  onDone?: (job: ImagePullJob) => void;
  canPull: boolean;
}

const POLL_MS = 300;

const JOB_STATUS: Record<ImagePullStatus, { label: string; tone: string }> = {
  queued: { label: '排队中', tone: 'info' },
  pulling: { label: '拉取中', tone: 'info' },
  done: { label: '已完成', tone: 'success' },
  error: { label: '失败', tone: 'danger' },
};

function shortImageId(value: string): string {
  return value.replace(/^sha256:/, '').slice(0, 12);
}

/** Shared image-pull dialog: POSTs a pull job, polls progress until it is terminal, then reports completion once. */
export function ContainerPullDialog({ open, onClose, initialReference, onDone, canPull }: ContainerPullDialogProps) {
  const [reference, setReference] = useState('');
  const [job, setJob] = useState<ImagePullJob | null>(null);
  const [starting, setStarting] = useState(false);
  const [polling, setPolling] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const timerRef = useRef<number | null>(null);
  const seqRef = useRef(0);
  const startingRef = useRef(false);
  const notifiedRef = useRef<string | null>(null);
  const onDoneRef = useRef(onDone);
  const initialRef = useRef(initialReference ?? '');
  onDoneRef.current = onDone;
  initialRef.current = initialReference ?? '';

  function clearTimer() {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }

  useEffect(() => {
    seqRef.current += 1;
    clearTimer();
    startingRef.current = false;
    setStarting(false);
    setPolling(false);
    if (!open) return undefined;
    setReference(initialRef.current);
    setJob(null);
    setError(null);
    notifiedRef.current = null;
    return () => {
      seqRef.current += 1;
      clearTimer();
    };
  }, [open]);

  function notifyDone(terminal: ImagePullJob) {
    if (notifiedRef.current === terminal.id) return;
    notifiedRef.current = terminal.id;
    onDoneRef.current?.(terminal);
  }

  function schedulePoll(jobId: string, seq: number) {
    if (seq !== seqRef.current) return;
    clearTimer();
    setPolling(true);
    timerRef.current = window.setTimeout(() => { void pollOnce(jobId, seq); }, POLL_MS);
  }

  async function pollOnce(jobId: string, seq: number) {
    timerRef.current = null;
    if (seq !== seqRef.current) return;
    try {
      const next = await api<ImagePullJob>(`/images/pulls/${encodeURIComponent(jobId)}`);
      if (seq !== seqRef.current) return;
      setJob(next);
      if (next.status === 'done' || next.status === 'error') {
        setPolling(false);
        if (next.status === 'error') setError(next.error ?? '镜像拉取失败。');
        notifyDone(next);
        return;
      }
      schedulePoll(jobId, seq);
    } catch (err) {
      if (seq !== seqRef.current) return;
      setPolling(false);
      setError(errorMessage(err));
    }
  }

  const startPull = async (event?: FormEvent) => {
    event?.preventDefault();
    if (!canPull || startingRef.current || polling) return;
    const raw = reference.trim();
    if (!raw) {
      setError('请输入要拉取的镜像引用，例如 nginx:1.27。');
      return;
    }
    if (raw.length > 300) {
      setError('镜像引用不能超过 300 个字符。');
      return;
    }
    seqRef.current += 1;
    const seq = seqRef.current;
    clearTimer();
    startingRef.current = true;
    setStarting(true);
    setPolling(false);
    setError(null);
    setJob(null);
    notifiedRef.current = null;
    try {
      const created = await api<ImagePullJob>('/images/pull', { method: 'POST', body: { reference: raw } });
      if (seq !== seqRef.current) return;
      setReference(created.reference);
      setJob(created);
      if (created.status === 'done' || created.status === 'error') {
        if (created.status === 'error') setError(created.error ?? '镜像拉取失败。');
        notifyDone(created);
      } else {
        schedulePoll(created.id, seq);
      }
    } catch (err) {
      if (seq !== seqRef.current) return;
      setError(errorMessage(err));
    } finally {
      if (seq === seqRef.current) {
        startingRef.current = false;
        setStarting(false);
      }
    }
  };

  const busy = starting || polling;
  const statusMeta = job ? JOB_STATUS[job.status] ?? JOB_STATUS.error : null;
  const activeJob = Boolean(job && (job.status === 'queued' || job.status === 'pulling'));
  const rawPercent = job?.progress.percent ?? null;
  const progressPercent = rawPercent === null ? null : Math.min(100, Math.max(0, rawPercent));
  const effectivePercent = job?.status === 'done' && progressPercent === null ? 100 : progressPercent;
  const indeterminate = effectivePercent === null && activeJob;
  const current = job?.progress.current ?? null;
  const total = job?.progress.total ?? null;
  const bytesText = current !== null && total !== null
    ? `${formatBytes(current)} / ${formatBytes(total)}`
    : total !== null
      ? `共 ${formatBytes(total)}`
      : current !== null
        ? formatBytes(current)
        : null;

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="拉取镜像"
      subtitle="从镜像仓库下载到本机容器引擎；只下载镜像，不创建或启动容器。"
      icon={<Download size={20} />}
      size="md"
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose}>关闭</button>
          <button type="submit" form="container-pull-form" className="btn btn-primary" disabled={busy || !canPull}>
            {busy ? <Spinner size={15} /> : <Download size={15} />}
            {busy ? '拉取中…' : '开始拉取'}
          </button>
        </>
      }
    >
      <div className="pull-dialog">
        <Notice tone="info" compact>
          仅支持拉取公开镜像，私有仓库凭据与登录暂不支持。实时模式由本机 Podman 兼容引擎真实联网拉取；演示模式只模拟进度，不访问镜像仓库或写入真实镜像层。
        </Notice>
        {!canPull && (
          <Notice tone="warning" compact>当前无法拉取镜像：需要管理员账号，且容器引擎处于可用状态。</Notice>
        )}
        <form id="container-pull-form" className="form-stack pull-form" onSubmit={(event) => void startPull(event)} noValidate>
          <label className="field">
            <span className="field-label">镜像引用 <em>*</em></span>
            <input
              className="input mono"
              value={reference}
              onChange={(event) => {
                setReference(event.target.value);
                if (error && job?.status !== 'error') setError(null);
              }}
              placeholder="例如 nginx:1.27 或 redis:7-alpine"
              maxLength={300}
              disabled={busy || !canPull}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              data-autofocus
            />
            <span className="field-hint">
              小写仓库路径，可选标签或摘要；省略标签时默认使用 <code className="mono">:latest</code>。例如 <code className="mono">nginx:1.27</code>、<code className="mono">redis:7-alpine</code>、<code className="mono">ghcr.io/owner/app:latest</code>。
            </span>
          </label>

          {error && <Notice tone="danger" compact>{error}</Notice>}

          {job && statusMeta && (
            <div className="pull-progress" aria-live="polite">
              <div className="pull-progress-head">
                <div className="pull-progress-ref">
                  <code className="mono" title={job.reference}>{job.reference}</code>
                  <Badge tone={job.simulated ? 'info' : 'neutral'}>{job.simulated ? '模拟拉取' : '真实拉取'}</Badge>
                </div>
                <Badge tone={statusMeta.tone} dot>{statusMeta.label}</Badge>
              </div>
              <div
                className={cx(
                  'pull-bar',
                  indeterminate && 'is-indeterminate',
                  job.status === 'done' && 'is-done',
                  job.status === 'error' && 'is-error',
                )}
                role="progressbar"
                aria-label={`镜像 ${job.reference} 的拉取进度`}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={effectivePercent ?? undefined}
              >
                <span className="pull-bar-fill" style={effectivePercent !== null ? { width: `${effectivePercent}%` } : undefined} />
              </div>
              <div className="pull-progress-meta">
                <span className="pull-progress-status">{job.progress.status || (job.status === 'queued' ? '等待拉取' : statusMeta.label)}</span>
                <span className="pull-progress-numbers">
                  {bytesText && <span>{bytesText}</span>}
                  {effectivePercent !== null && <span>{effectivePercent}%</span>}
                </span>
              </div>
              {job.simulated && (
                <div className="pull-sim-note">演示引擎只模拟分层下载进度，不会访问镜像仓库或写入真实磁盘。</div>
              )}
              {job.status === 'done' && (
                <div className="pull-result">
                  <div className="pull-result-head">
                    <CheckCircle2 size={15} aria-hidden="true" />
                    <strong>镜像已下载到本机镜像库</strong>
                  </div>
                  <dl className="pull-result-facts">
                    <div>
                      <dt>镜像</dt>
                      <dd className="mono" title={job.reference}>{job.reference}</dd>
                    </div>
                    <div>
                      <dt>镜像 ID</dt>
                      <dd className="mono" title={job.imageId ?? undefined}>{job.imageId ? shortImageId(job.imageId) : '引擎未报告'}</dd>
                    </div>
                    <div>
                      <dt>大小</dt>
                      <dd>{job.sizeBytes !== null ? formatBytes(job.sizeBytes) : '引擎未报告'}</dd>
                    </div>
                  </dl>
                </div>
              )}
            </div>
          )}
        </form>
      </div>
    </Modal>
  );
}
