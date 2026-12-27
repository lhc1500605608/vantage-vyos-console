import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { ImagePullJob } from '../../shared/types';
import { AppError, errorMessage } from '../errors';
import type { DockerBackend } from './backend';

const IMAGE_REFERENCE = /^[a-z0-9][a-z0-9._-]*(?::\d+)?(?:\/[a-z0-9][a-z0-9._-]*)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$/;
const pullSchema = z.object({ reference: z.string().trim().min(1, '请输入镜像名称').max(300) }).strict();

export function normalizeImageReference(raw: string): string {
  const value = raw.trim();
  if (!IMAGE_REFERENCE.test(value)) throw new AppError(400, 'VALIDATION_ERROR', '镜像引用格式无效：请输入小写仓库路径，可选 :tag 或 @sha256:digest，例如 nginx:1.27 或 ghcr.io/owner/app:latest。');
  if (value.includes('@')) return value;
  const lastSlash = value.lastIndexOf('/');
  const lastColon = value.lastIndexOf(':');
  return lastColon > lastSlash ? value : `${value}:latest`;
}

function copyJob(job: ImagePullJob): ImagePullJob {
  return { ...job, progress: { ...job.progress } };
}

/** Bounded in-memory image pull jobs. Progress is polled; no registry credentials are accepted or logged. */
export class ImagePullService {
  private readonly jobs: ImagePullJob[] = [];

  constructor(private readonly backend: DockerBackend) {}

  async start(input: unknown): Promise<ImagePullJob> {
    const parsed = pullSchema.safeParse(input);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', parsed.error.issues[0]?.message ?? '拉取参数无效。');
    const reference = normalizeImageReference(parsed.data.reference);
    const snapshot = await this.backend.snapshot();
    if (!snapshot.engine.available) throw new AppError(503, 'CONTAINER_ENGINE_UNAVAILABLE', '容器引擎当前不可用，无法拉取镜像。');
    const active = this.jobs.find((job) => job.reference === reference && (job.status === 'queued' || job.status === 'pulling'));
    if (active) return copyJob(active);
    const job: ImagePullJob = {
      id: `pull-${randomUUID()}`, reference, status: 'queued',
      progress: { status: '等待拉取', current: null, total: null, percent: null },
      error: null, startedAt: Date.now(), finishedAt: null, simulated: this.backend.simulated, imageId: null, sizeBytes: null,
    };
    this.jobs.unshift(job);
    this.trim();
    void this.run(job);
    return copyJob(job);
  }

  private trim(): void {
    while (this.jobs.length > 50) {
      let index = -1;
      for (let i = this.jobs.length - 1; i >= 0; i -= 1) {
        if (this.jobs[i]!.status === 'done' || this.jobs[i]!.status === 'error') { index = i; break; }
      }
      if (index < 0) break;
      this.jobs.splice(index, 1);
    }
  }

  private async run(job: ImagePullJob): Promise<void> {
    job.status = 'pulling';
    job.progress = { status: '正在连接镜像仓库…', current: null, total: null, percent: null };
    let lastEmit = 0;
    try {
      const result = await this.backend.pullImage(job.reference, (progress) => {
        const now = Date.now();
        if (now - lastEmit < 55 && progress.percent !== 100) return;
        lastEmit = now;
        job.progress = {
          status: progress.status.slice(0, 100),
          current: progress.current !== null && Number.isFinite(progress.current) ? Math.max(0, Math.round(progress.current)) : null,
          total: progress.total !== null && Number.isFinite(progress.total) ? Math.max(0, Math.round(progress.total)) : null,
          percent: progress.percent !== null && Number.isFinite(progress.percent) ? Math.min(100, Math.max(0, Math.round(progress.percent))) : null,
        };
      });
      job.status = 'done';
      job.imageId = result.imageId;
      job.sizeBytes = result.sizeBytes;
      job.progress = { status: '镜像已就绪', current: result.sizeBytes, total: result.sizeBytes, percent: 100 };
    } catch (error) {
      job.status = 'error';
      job.error = errorMessage(error).slice(0, 240);
      job.progress = { ...job.progress, status: '拉取失败' };
    } finally {
      job.finishedAt = Date.now();
    }
  }

  list(): ImagePullJob[] {
    return this.jobs.map(copyJob);
  }

  get(id: string): ImagePullJob {
    const job = this.jobs.find((item) => item.id === id);
    if (!job) throw new AppError(404, 'PULL_JOB_NOT_FOUND', '镜像拉取任务不存在或已过期。');
    return copyJob(job);
  }
}
