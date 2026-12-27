import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import type { AppManifest } from '../../shared/types';

const slug = z.string().regex(/^[a-z][a-z0-9-]{0,39}$/, '标识须为小写字母开头的短横线命名');
const envKey = z.string().regex(/^[A-Z_][A-Z0-9_]{0,47}$/, '环境变量名仅允许大写字母、数字、下划线');
const icon = z.enum(['shield-check', 'route', 'activity', 'house', 'folder', 'refresh-cw', 'server', 'globe', 'database', 'box', 'network', 'terminal']);
const image = z.string().max(200).regex(/^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$/, '镜像引用格式无效（仅小写仓库路径、可选 tag 或 digest）');
const containerPath = z.string().max(180).regex(/^\/[A-Za-z0-9._/-]+$/, '容器挂载路径必须是绝对 POSIX 路径').refine((value) => !value.split('/').includes('..'), '挂载路径不能包含 ..');

const portSchema = z.object({
  name: slug, label: z.string().trim().min(1).max(40), containerPort: z.number().int().min(1).max(65535), protocol: z.enum(['tcp', 'udp']), hostPort: z.number().int().min(1).max(65535),
}).strict();
const volumeSchema = z.object({ name: slug, label: z.string().trim().min(1).max(40), containerPath, description: z.string().trim().max(160).optional() }).strict();
const envSchema = z.object({
  key: envKey, label: z.string().trim().min(1).max(50), description: z.string().trim().max(180).optional(),
  type: z.enum(['text', 'password', 'select', 'number', 'boolean']), required: z.boolean().optional(), default: z.string().max(512).optional(),
  options: z.array(z.object({ label: z.string().trim().min(1).max(40), value: z.string().max(80) }).strict()).min(1).max(20).optional(),
}).strict().superRefine((value, ctx) => {
  if (value.type === 'select' && !value.options?.length) ctx.addIssue({ code: 'custom', message: `环境变量 ${value.key} 为 select 类型但未定义 options` });
  if (value.default !== undefined && value.type === 'select' && !value.options?.some((option) => option.value === value.default)) ctx.addIssue({ code: 'custom', message: `环境变量 ${value.key} 的默认值不在 options 中` });
  if (value.type === 'boolean' && value.default !== undefined && !['true', 'false'].includes(value.default)) ctx.addIssue({ code: 'custom', message: `环境变量 ${value.key} 的布尔默认值必须为 true/false` });
  if (value.type === 'number' && value.default !== undefined && !/^-?\d+(?:\.\d+)?$/.test(value.default)) ctx.addIssue({ code: 'custom', message: `环境变量 ${value.key} 的默认值必须是数字` });
});

export const appManifestSchema = z.object({
  schemaVersion: z.literal(1),
  id: slug,
  name: z.string().trim().min(1).max(60),
  version: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9.+_-]{0,31}$/, '版本号格式无效'),
  description: z.string().trim().min(1).max(400),
  category: z.enum(['dns', 'proxy', 'monitoring', 'storage', 'home', 'network', 'security', 'utility']),
  icon,
  image,
  command: z.array(z.string().max(2048).refine((value) => !value.includes('\0'))).min(1).max(32).refine((items) => items.join(' ').length <= 8192, 'command 总长度超过限制').optional(),
  website: z.string().url().max(240).refine((value) => value.startsWith('https://'), '官网仅允许 https:// URL').optional(),
  tags: z.array(z.string().trim().min(1).max(20)).max(10),
  ports: z.array(portSchema).max(12),
  volumes: z.array(volumeSchema).max(12),
  env: z.array(envSchema).max(20),
  web: z.object({ port: slug, path: z.string().max(80).regex(/^\/[A-Za-z0-9._/?=&%-]*$/).refine((value) => !value.includes('..')).optional() }).strict().optional(),
  minMemoryMB: z.number().int().min(16).max(262144).optional(),
  notes: z.array(z.string().trim().min(1).max(240)).max(8).optional(),
}).strict().superRefine((manifest, ctx) => {
  const unique = (values: string[], label: string) => {
    const seen = new Set<string>();
    for (const value of values) {
      if (seen.has(value)) ctx.addIssue({ code: 'custom', message: `${label}重复：${value}` });
      seen.add(value);
    }
  };
  unique(manifest.ports.map((port) => port.name), '端口名');
  unique(manifest.volumes.map((volume) => volume.name), '存储卷名');
  unique(manifest.env.map((item) => item.key), '环境变量');
  if (manifest.web && !manifest.ports.some((port) => port.name === manifest.web!.port && port.protocol === 'tcp')) {
    ctx.addIssue({ code: 'custom', message: `web.port 必须引用已声明的 TCP 端口` });
  }
});

const BUILTIN_IDS = new Set(['adguard-home', 'nginx-proxy-manager', 'uptime-kuma', 'home-assistant', 'filebrowser', 'syncthing', 'tailscale']);
const MAX_MANIFEST_BYTES = 256 * 1024;

export interface LoadedManifest {
  manifest: AppManifest;
  source: 'builtin' | 'local';
  file: string;
}

export interface CatalogLoadResult {
  manifests: LoadedManifest[];
  errors: { file: string; message: string }[];
}

/** Load declarative *.vapp.json manifests. Malformed or unsafe entries are skipped and reported, never executed. */
export function loadAppCatalog(directory: string): CatalogLoadResult {
  const manifests: LoadedManifest[] = [];
  const errors: { file: string; message: string }[] = [];
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(directory, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { manifests, errors };
    return { manifests, errors: [{ file: path.basename(directory), message: '无法读取插件目录。' }] };
  }
  const seen = new Set<string>();
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.isFile() || !entry.name.endsWith('.vapp.json')) continue;
    const file = entry.name;
    try {
      const fullPath = path.join(directory, file);
      const stat = fs.statSync(fullPath);
      if (!stat.isFile() || stat.size > MAX_MANIFEST_BYTES) throw new Error('清单大小超过 256 KB 或不是普通文件');
      const parsedJson: unknown = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
      const parsed = appManifestSchema.safeParse(parsedJson);
      if (!parsed.success) throw new Error(parsed.error.issues[0]?.message ?? '清单结构无效');
      const manifest = parsed.data as AppManifest;
      if (seen.has(manifest.id)) throw new Error(`插件标识 ${manifest.id} 与已有清单冲突`);
      seen.add(manifest.id);
      manifests.push({ manifest, source: BUILTIN_IDS.has(manifest.id) ? 'builtin' : 'local', file });
    } catch (error) {
      errors.push({ file, message: (error instanceof Error ? error.message : '无法解析清单').slice(0, 180) });
    }
  }
  return { manifests, errors };
}
