import http from 'node:http';
import type {
  ContainerHealth,
  ContainerLogs,
  ContainerState,
  DockerContainer,
  DockerEngineInfo,
  DockerImage,
  DockerNetwork,
  DockerVolume,
  ImagePullProgress,
  InstalledAppPort,
} from '../../shared/types';
import { AppError } from '../errors';
import type { ContainerSpec, DockerBackend, DockerSnapshot, ImagePullResult, NetworkSpec } from './backend';

export interface LiveDockerOptions {
  /** unix:///path.sock, npipe:////./pipe/name, or an explicitly allowed tcp:// / http:// endpoint. */
  host: string;
  timeoutMs: number;
  /** Inspect Vantage-managed containers for Podman health/restart data absent from the compatibility list endpoint. */
  resolveHealth?: boolean;
}

const APP_NETWORK = 'vantage-apps';
const PREFERRED_API = '/v1.47';
const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;
const MAX_ERROR_BODY = 16 * 1024;
const MAX_PULL_LINE_BYTES = 4 * 1024 * 1024;
const PULL_PROGRESS_INTERVAL_MS = 100;
const MAX_LOG_BYTES = 4 * 1024 * 1024;
const MAX_LOG_LINE = 500;
const MAX_LOG_TAIL = 5000;
const MAX_LOG_FRAME = 8 * 1024 * 1024;
const BUILTIN_NETWORKS = new Set(['bridge', 'host', 'none']);
const SETTLED_LAYER_STATUS = /(?:\bcomplete\b|already exists|already pulled|up to date)/i;
const PROTOCOL_MESSAGE = 'Podman/Docker 兼容引擎返回了无法解析的数据。';

interface Connection {
  socketPath?: string;
  hostname?: string;
  port?: number;
}

interface RawResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

interface ApiContext {
  label: string;
  notFound?: string;
  conflict?: string;
  conflictCode?: string;
  forbidden?: string;
  forbiddenCode?: string;
}

interface SendOptions {
  json?: unknown;
  timeoutMs?: number;
  unversioned?: boolean;
}

type Outcome<T> = { ok: true; value: T } | { ok: false; error: unknown };

function unavailable(message: string): AppError {
  return new AppError(503, 'DOCKER_UNAVAILABLE', message);
}

function endSentence(text: string): string {
  return /[。.!！?？…]$/.test(text) ? text : `${text}。`;
}

function failureMessage(error: unknown): string {
  return error instanceof AppError ? error.message : PROTOCOL_MESSAGE;
}

function asUnavailable(error: unknown): AppError {
  if (error instanceof AppError) return error;
  const code = error && typeof error === 'object' ? (error as NodeJS.ErrnoException).code : undefined;
  return unavailable(typeof code === 'string' && /^[A-Za-z0-9_]+$/.test(code) ? `无法连接 Podman/Docker 兼容引擎（${code}）。` : '无法连接 Podman/Docker 兼容引擎。');
}

async function settle<T>(promise: Promise<T>): Promise<Outcome<T>> {
  try {
    return { ok: true, value: await promise };
  } catch (error) {
    return { ok: false, error };
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function asArray(value: unknown): unknown[] | null {
  return Array.isArray(value) ? value : null;
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function strArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function finiteNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function countNumber(value: unknown): number | null {
  const parsed = finiteNumber(value);
  return parsed !== null && parsed >= 0 ? Math.trunc(parsed) : null;
}

function positiveNumber(value: unknown): number | null {
  const parsed = finiteNumber(value);
  return parsed !== null && parsed > 0 ? Math.trunc(parsed) : null;
}

function nonNegativeNumber(value: unknown): number | null {
  const parsed = finiteNumber(value);
  return parsed !== null && parsed >= 0 ? parsed : null;
}

function toNanos(milliseconds: number): number {
  return Number.isFinite(milliseconds) ? Math.max(0, Math.round(milliseconds * 1_000_000)) : 0;
}

function firstText(...values: unknown[]): string | null {
  for (const value of values) {
    if (typeof value === 'string' && value.trim() !== '') return value.trim();
  }
  return null;
}

function headerValue(headers: http.IncomingHttpHeaders, name: string): string {
  const value = headers[name];
  if (Array.isArray(value)) return value[0] ?? '';
  return typeof value === 'string' ? value : '';
}

function safeJson(body: Buffer): unknown {
  if (body.length === 0) return undefined;
  try {
    return JSON.parse(body.toString('utf8')) as unknown;
  } catch {
    return undefined;
  }
}

function safeJsonText(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

function clipText(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

function epochMs(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return Math.round(value < 1e12 ? value * 1000 : value);
  }
  if (typeof value === 'string') {
    const text = value.trim();
    if (!text) return null;
    if (/^\d+(?:\.\d+)?$/.test(text)) return epochMs(Number(text));
    const parsed = Date.parse(text.replace(/(\.\d{3})\d+/, '$1'));
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
  }
  return null;
}

/** Keeps daemon error text short and strips credential-looking fragments before it reaches a client. */
function sanitizeText(input: string, max: number): string {
  let text = input.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
  text = text.replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s@]+@/gi, '$1***@');
  text = text.replace(/([?&](?:access_token|token|sig|signature|password|passwd|secret|api_key|apikey|key|auth|authorization|x-amz-signature)=)[^&\s"']+/gi, '$1***');
  text = text.replace(/\b(authorization)\b(\s*[:=]\s*)(?:bearer|basic|token)?\s*[A-Za-z0-9._~+/=-]+/gi, '$1$2***');
  text = text.replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 ***');
  text = text.replace(/\b(password|passwd|pwd|passphrase|token|secret|apikey|api_key|authorization|auth)\b(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1$2***');
  return clipText(text, max);
}

function extractDetail(body: Buffer): string {
  const parsed = asRecord(safeJson(body));
  if (!parsed) return '';
  const nested = asRecord(parsed.errorDetail);
  const raw = typeof parsed.message === 'string' && parsed.message
    ? parsed.message
    : nested && typeof nested.message === 'string' && nested.message
      ? nested.message
      : typeof parsed.error === 'string' && parsed.error
        ? parsed.error
        : '';
  return raw ? sanitizeText(raw, 200) : '';
}

function safeLabels(value: unknown): Record<string, string> {
  const source = asRecord(value);
  const labels: Record<string, string> = {};
  if (!source) return labels;
  for (const [key, item] of Object.entries(source)) {
    if (key === '__proto__' || typeof item !== 'string') continue;
    labels[key] = item;
  }
  return labels;
}

function portNumber(value: unknown): number | null {
  const parsed = typeof value === 'number' ? value : typeof value === 'string' && /^\d{1,5}$/.test(value) ? Number(value) : NaN;
  return Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535 ? parsed : null;
}

function mapPortList(value: unknown): InstalledAppPort[] {
  if (!Array.isArray(value)) return [];
  const ports: InstalledAppPort[] = [];
  for (const item of value) {
    const entry = asRecord(item);
    if (!entry) continue;
    const hostPort = portNumber(entry.PublicPort);
    const containerPort = portNumber(entry.PrivatePort);
    const protocol = entry.Type;
    if (hostPort === null || containerPort === null || (protocol !== 'tcp' && protocol !== 'udp')) continue;
    ports.push({
      name: `${containerPort}/${protocol}`,
      hostPort,
      containerPort,
      protocol,
      hostIp: typeof entry.IP === 'string' && entry.IP ? entry.IP : null,
    });
  }
  return ports;
}

function mapPortMap(value: unknown): InstalledAppPort[] {
  const bindings = asRecord(value);
  if (!bindings) return [];
  const ports: InstalledAppPort[] = [];
  for (const [key, list] of Object.entries(bindings)) {
    const match = /^(\d{1,5})\/(tcp|udp)$/.exec(key);
    if (!match || !Array.isArray(list)) continue;
    const containerPort = portNumber(match[1]);
    const protocol = match[2] === 'udp' ? 'udp' : 'tcp';
    if (containerPort === null) continue;
    for (const item of list) {
      const binding = asRecord(item);
      if (!binding) continue;
      const hostPort = portNumber(binding.HostPort);
      if (hostPort === null) continue;
      ports.push({
        name: `${containerPort}/${protocol}`,
        hostPort,
        containerPort,
        protocol,
        hostIp: typeof binding.HostIp === 'string' && binding.HostIp ? binding.HostIp : null,
      });
    }
  }
  return ports;
}

function mapContainerState(value: unknown): ContainerState {
  switch (str(value).trim().toLowerCase()) {
    case 'running':
      return 'running';
    case 'exited':
    case 'stopped':
      return 'exited';
    case 'paused':
      return 'paused';
    case 'dead':
      return 'dead';
    case 'removing':
      return 'removing';
    case 'restarting':
      return 'restarting';
    case 'created':
      return 'created';
    default:
      return 'unknown';
  }
}

function mapHealthStatus(value: string): ContainerHealth {
  switch (value.trim().toLowerCase()) {
    case 'healthy':
      return 'healthy';
    case 'unhealthy':
      return 'unhealthy';
    case 'starting':
      return 'starting';
    case 'none':
    case '':
      return 'none';
    default:
      return 'unknown';
  }
}

function healthFromStatusText(text: string): ContainerHealth {
  const match = /\(\s*(?:health:\s*)?(healthy|unhealthy|starting)\s*\)/i.exec(text);
  return match ? mapHealthStatus(match[1] ?? '') : 'none';
}

/** An explicit `State.Health.Status` wins; otherwise health is inferred from Docker/Podman's human status text. */
function mapHealth(healthObject: unknown, fallbackStatusText: string): ContainerHealth {
  const explicit = str(asRecord(healthObject)?.Status).trim();
  return explicit ? mapHealthStatus(explicit) : healthFromStatusText(fallbackStatusText);
}

function sanitizeProgressText(value: string): string {
  return clipText(value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim(), 200);
}

function describeState(status: string, exitCode: number | null): string {
  switch (status.trim().toLowerCase()) {
    case 'running':
      return '运行中';
    case 'paused':
      return '已暂停';
    case 'restarting':
      return '重启中';
    case 'removing':
      return '删除中';
    case 'created':
      return '已创建';
    case 'exited':
    case 'stopped':
      return exitCode !== null && exitCode !== 0 ? `已停止（退出码 ${exitCode}）` : '已停止';
    case 'dead':
      return '已终止';
    default:
      return status.trim() || '未知状态';
  }
}

function mapListedContainer(raw: Record<string, unknown>): DockerContainer | null {
  const id = str(raw.Id);
  if (!id) return null;
  const names = strArray(raw.Names).map((name) => name.replace(/^\/+/, '')).filter((name) => name.length > 0);
  const labels = safeLabels(raw.Labels);
  const stateObject = asRecord(raw.State);
  const state = mapContainerState(stateObject ? stateObject.Status : raw.State);
  const status = str(raw.Status).trim();
  return {
    id,
    name: names[0] ?? id.slice(0, 12),
    image: str(raw.Image) || str(raw.ImageID),
    command: str(raw.Command),
    state,
    health: mapHealth(stateObject?.Health, status || str(stateObject?.Status)),
    statusText: status ? clipText(status, 200) : state,
    createdAt: epochMs(raw.Created) ?? 0,
    startedAt: null,
    writableBytes: countNumber(raw.SizeRw),
    ports: mapPortList(raw.Ports),
    labels,
    appId: labels['vantage.instance'] ?? null,
    cpuPercent: null,
    memoryBytes: null,
    memoryLimitBytes: null,
    restartCount: null,
  };
}

function mapInspectContainer(raw: unknown): DockerContainer {
  const item = asRecord(raw);
  const id = str(item?.Id);
  if (!item || !id) throw unavailable(PROTOCOL_MESSAGE);
  const config = asRecord(item.Config);
  const state = asRecord(item.State);
  const hostConfig = asRecord(item.HostConfig);
  const network = asRecord(item.NetworkSettings);
  const labels = safeLabels(config?.Labels);
  const entrypoint = Array.isArray(config?.Entrypoint) ? strArray(config.Entrypoint) : typeof config?.Entrypoint === 'string' ? [config.Entrypoint] : [];
  const cmd = Array.isArray(config?.Cmd) ? strArray(config.Cmd) : typeof config?.Cmd === 'string' ? [config.Cmd] : [];
  const command = [...entrypoint, ...cmd].join(' ').trim();
  const status = str(state?.Status) || (state?.Running === true ? 'running' : '');
  const exitCode = finiteNumber(state?.ExitCode);
  let ports = mapPortMap(network?.Ports);
  if (ports.length === 0) ports = mapPortMap(hostConfig?.PortBindings);
  return {
    id,
    name: str(item.Name).replace(/^\/+/, '') || id.slice(0, 12),
    image: str(config?.Image) || str(item.Image),
    command: command ? clipText(command, 300) : '',
    state: mapContainerState(status),
    health: mapHealth(state?.Health, status),
    statusText: describeState(status, exitCode),
    createdAt: epochMs(item.Created) ?? 0,
    startedAt: epochMs(state?.StartedAt),
    writableBytes: countNumber(item.SizeRw),
    ports,
    labels,
    appId: labels['vantage.instance'] ?? null,
    cpuPercent: null,
    memoryBytes: null,
    memoryLimitBytes: null,
    restartCount: countNumber(item.RestartCount),
  };
}

function mapImage(raw: unknown, imageRefCounts: Map<string, number>): DockerImage | null {
  const item = asRecord(raw);
  const id = str(item?.Id);
  if (!item || !id) return null;
  const repoTags = strArray(item.RepoTags).filter((tag) => tag.length > 0 && tag !== '<none>:<none>');
  const reported = countNumber(item.Containers);
  return {
    id,
    repoTags,
    sizeBytes: Math.max(0, Math.trunc(finiteNumber(item.Size) ?? 0)),
    createdAt: epochMs(item.Created) ?? 0,
    containers: reported ?? imageRefCounts.get(id) ?? 0,
    dangling: repoTags.length === 0,
  };
}

function mapNetwork(raw: unknown): DockerNetwork | null {
  const item = asRecord(raw);
  if (!item) return null;
  const id = str(item.Id);
  const name = str(item.Name);
  if (!id && !name) return null;
  const ipam = asRecord(item.IPAM);
  const configs = Array.isArray(ipam?.Config) ? ipam.Config.map(asRecord).filter((entry): entry is Record<string, unknown> => entry !== null) : [];
  const primary = configs.find((entry) => str(entry.Subnet).trim() !== '' || str(entry.Gateway).trim() !== '');
  const subnet = primary && str(primary.Subnet).trim() ? str(primary.Subnet).trim() : null;
  const gateway = primary && str(primary.Gateway).trim() ? str(primary.Gateway).trim() : null;
  const attached = asRecord(item.Containers);
  const containers = attached
    ? Object.entries(attached).map(([containerId, entry]) => str(asRecord(entry)?.Name) || containerId).filter(Boolean).sort((a, b) => a.localeCompare(b))
    : [];
  return {
    id: id || name,
    name: name || id,
    driver: str(item.Driver) || 'bridge',
    scope: str(item.Scope) || 'local',
    subnet,
    gateway,
    internal: item.Internal === true,
    containers,
    createdAt: epochMs(item.Created) ?? 0,
    builtin: BUILTIN_NETWORKS.has(name),
  };
}

function mapVolume(raw: unknown, inUse: boolean): DockerVolume | null {
  const item = asRecord(raw);
  const name = str(item?.Name);
  if (!item || !name) return null;
  const usage = asRecord(item.UsageData);
  const size = finiteNumber(usage?.Size);
  return {
    name,
    driver: str(item.Driver) || 'local',
    mountpoint: typeof item.Mountpoint === 'string' && item.Mountpoint ? item.Mountpoint : null,
    createdAt: epochMs(item.CreatedAt) ?? 0,
    labels: safeLabels(item.Labels),
    inUse,
    sizeBytes: size !== null && size >= 0 ? Math.trunc(size) : null,
  };
}

function detectEngine(version: Record<string, unknown> | null, info: Record<string, unknown> | null, pingHeaders: http.IncomingHttpHeaders): DockerEngineInfo['engine'] {
  const components = Array.isArray(version?.Components) ? version.Components : [];
  const componentText = components
    .map((entry) => {
      const record = asRecord(entry);
      return record ? `${str(record.Name)} ${str(record.Version)}` : '';
    })
    .join(' ');
  const infoVersion = asRecord(info?.version);
  const evidence = [
    str(version?.Version),
    componentText,
    str(info?.ServerVersion),
    str(info?.Name),
    str(info?.ServerName),
    str(infoVersion?.Version),
    headerValue(pingHeaders, 'server'),
  ]
    .join(' ')
    .toLowerCase();
  if (evidence.includes('podman') || evidence.includes('libpod')) return 'podman';
  if (version && (str(version.Version) !== '' || str(version.ApiVersion) !== '' || Array.isArray(version.Components))) return 'docker';
  if (info && (str(info.ServerVersion) !== '' || str(info.Name) !== '')) return 'docker';
  if (info && (infoVersion !== null || asRecord(info.host) !== null || asRecord(info.store) !== null)) return 'podman';
  return 'unknown';
}

function parseApiVersion(value: string): { major: number; minor: number } | null {
  const match = /^(\d+)\.(\d+)(?:\.\d+)?$/.exec(value.trim());
  if (!match) return null;
  return { major: Number(match[1]), minor: Number(match[2]) };
}

function prefixForApi(value: string): string {
  const parsed = parseApiVersion(value);
  if (!parsed || parsed.major !== 1) return '';
  return parsed.minor >= 47 ? PREFERRED_API : `/v1.${parsed.minor}`;
}

function splitImageRef(image: string): { fromImage: string; tag: string | null } {
  const value = image.trim();
  if (value.includes('@')) return { fromImage: value, tag: null };
  const colon = value.lastIndexOf(':');
  if (colon > value.lastIndexOf('/')) return { fromImage: value.slice(0, colon), tag: value.slice(colon + 1) || 'latest' };
  return { fromImage: value, tag: 'latest' };
}

/** Single path segment (container, network, volume). Rejects dot segments and encodes everything else. */
function encodeSegment(value: string): string {
  if (value === '' || value === '.' || value === '..') throw new AppError(400, 'VALIDATION_ERROR', '资源引用格式无效。');
  return encodeURIComponent(value);
}

/** Image names keep literal slashes (repo/name:tag); every segment is encoded and dot segments are rejected. */
function encodeImagePath(reference: string): string {
  const parts = reference.split('/');
  if (parts.some((part) => part === '' || part === '.' || part === '..')) throw new AppError(400, 'VALIDATION_ERROR', '镜像引用格式无效。');
  return parts.map((part) => encodeURIComponent(part)).join('/');
}

function normalizeTail(tail: number): number {
  if (!Number.isFinite(tail)) return 200;
  return Math.min(MAX_LOG_TAIL, Math.max(1, Math.trunc(tail)));
}

function resolveEndpoint(host: string): { connection: Connection; endpoint: string } {
  const raw = typeof host === 'string' ? host.trim() : '';
  if (!raw) throw new Error('容器引擎端点不能为空。');
  if (/^unix:\/\//i.test(raw)) {
    const socketPath = raw.replace(/^unix:\/\//i, '');
    if (!socketPath.startsWith('/') || socketPath.length < 2 || socketPath.includes('\0')) {
      throw new Error('unix 容器引擎端点必须是绝对套接字路径，例如 unix:///run/podman/podman.sock。');
    }
    return { connection: { socketPath }, endpoint: `unix://${socketPath}` };
  }
  if (/^npipe:\/\//i.test(raw)) {
    let pipe = raw.replace(/^npipe:\/\//i, '').replace(/\//g, '\\');
    if (!pipe || pipe.includes('\0')) throw new Error('npipe 容器引擎端点缺少管道名称。');
    if (pipe.startsWith('.\\pipe\\')) pipe = `\\${pipe}`;
    else if (pipe.startsWith('\\pipe\\')) pipe = `\\.${pipe}`;
    else if (!pipe.startsWith('\\\\')) pipe = `\\\\.\\${pipe.replace(/^\\+/, '')}`;
    if (pipe.length <= '\\\\.\\pipe\\'.length) throw new Error('npipe 容器引擎端点缺少管道名称。');
    return { connection: { socketPath: pipe }, endpoint: raw };
  }
  if (/^(tcp|http):\/\//i.test(raw)) {
    let url: URL;
    try {
      url = new URL(raw.replace(/^tcp:\/\//i, 'http://'));
    } catch {
      throw new Error('TCP 容器引擎端点格式无效。');
    }
    if (url.protocol !== 'http:') throw new Error('TCP 容器引擎端点仅支持 tcp:// 或 http://。');
    if (url.username || url.password) throw new Error('TCP 容器引擎端点不支持内嵌凭据。');
    if ((url.pathname !== '/' && url.pathname !== '') || url.search || url.hash) throw new Error('TCP 容器引擎端点不能包含路径或查询参数。');
    const hostname = url.hostname.replace(/^\[|\]$/g, '');
    if (!hostname) throw new Error('TCP 容器引擎端点缺少主机名。');
    const port = url.port ? Number(url.port) : 2375;
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('TCP 容器引擎端点端口无效。');
    return { connection: { hostname, port }, endpoint: raw };
  }
  throw new Error('容器引擎端点仅支持 unix://、npipe://，或显式允许的 tcp:// / http:// 回环实验端点。');
}

function isMultiplexHeader(buf: Buffer, offset: number): boolean {
  return (buf[offset] === 0 || buf[offset] === 1 || buf[offset] === 2) && buf[offset + 1] === 0 && buf[offset + 2] === 0 && buf[offset + 3] === 0;
}

const ANSI_ESCAPE = /[\u001b\u009b](?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|[@-_])/g;

/** Incrementally decodes Docker/Podman's 8-byte framed log stream (or raw TTY text) and keeps a bounded tail. */
class LogCollector {
  private mode: 'pending' | 'multiplex' | 'raw' = 'pending';
  private carry: Buffer = Buffer.alloc(0);
  private chunks: Buffer[] = [];
  private bytes = 0;
  private dropped = false;

  push(chunk: Buffer): void {
    if (chunk.length === 0) return;
    const data = this.carry.length > 0 ? Buffer.concat([this.carry, chunk]) : chunk;
    this.carry = Buffer.alloc(0);
    if (this.mode === 'pending') {
      if (data.length < 8) {
        this.carry = Buffer.from(data);
        return;
      }
      this.mode = isMultiplexHeader(data, 0) ? 'multiplex' : 'raw';
    }
    if (this.mode === 'raw') {
      this.append(data);
      return;
    }
    let offset = 0;
    while (data.length - offset >= 8) {
      if (!isMultiplexHeader(data, offset)) {
        this.append(data.subarray(offset));
        return;
      }
      const size = data.readUInt32BE(offset + 4);
      if (size > MAX_LOG_FRAME) {
        this.append(data.subarray(offset));
        return;
      }
      if (data.length - offset - 8 < size) break;
      if (size > 0) this.append(data.subarray(offset + 8, offset + 8 + size));
      offset += 8 + size;
    }
    if (offset < data.length) this.carry = Buffer.from(data.subarray(offset));
  }

  finish(count: number): { lines: string[]; truncated: boolean } {
    if (this.carry.length > 0) {
      if (this.mode === 'multiplex') {
        if (this.carry.length > 8 && isMultiplexHeader(this.carry, 0)) this.append(this.carry.subarray(8));
      } else {
        this.append(this.carry);
      }
      this.carry = Buffer.alloc(0);
    }
    const text = Buffer.concat(this.chunks, this.bytes).toString('utf8').replace(/\r\n/g, '\n');
    const rawLines = text.split('\n');
    if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') rawLines.pop();
    let clipped = this.dropped;
    const cleaned = rawLines.map((line) => {
      let value = line.replace(ANSI_ESCAPE, '').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').replace(/\r/g, '');
      if (value.length > MAX_LOG_LINE) {
        value = `${value.slice(0, MAX_LOG_LINE)}…`;
        clipped = true;
      }
      return value;
    });
    const truncated = clipped || cleaned.length > count;
    return { lines: cleaned.length > count ? cleaned.slice(cleaned.length - count) : cleaned, truncated };
  }

  private append(data: Buffer): void {
    if (data.length === 0) return;
    if (data.length >= MAX_LOG_BYTES) {
      this.chunks = [Buffer.from(data.subarray(data.length - MAX_LOG_BYTES))];
      this.bytes = MAX_LOG_BYTES;
      this.dropped = true;
      return;
    }
    this.chunks.push(data);
    this.bytes += data.length;
    while (this.bytes > MAX_LOG_BYTES) {
      const first = this.chunks[0];
      const excess = this.bytes - MAX_LOG_BYTES;
      if (first.length <= excess) {
        this.chunks.shift();
        this.bytes -= first.length;
      } else {
        this.chunks[0] = first.subarray(excess);
        this.bytes -= excess;
      }
      this.dropped = true;
    }
  }
}

/** Splits a byte stream into UTF-8 lines without breaking multi-byte characters across chunks. */
class LineDecoder {
  private carry: Buffer = Buffer.alloc(0);

  constructor(private readonly onLine: (line: string) => void) {}

  push(chunk: Buffer): void {
    if (chunk.length === 0) return;
    const data = this.carry.length > 0 ? Buffer.concat([this.carry, chunk]) : chunk;
    this.carry = Buffer.alloc(0);
    let start = 0;
    let newline = data.indexOf(0x0a, start);
    while (newline !== -1) {
      this.onLine(data.subarray(start, newline).toString('utf8'));
      start = newline + 1;
      newline = data.indexOf(0x0a, start);
    }
    if (start < data.length) {
      const rest = data.subarray(start);
      if (rest.length <= MAX_PULL_LINE_BYTES) this.carry = Buffer.from(rest);
    }
  }

  finish(): void {
    if (this.carry.length === 0) return;
    this.onLine(this.carry.toString('utf8'));
    this.carry = Buffer.alloc(0);
  }
}

/**
 * Coalesces Docker/Podman pull-stream JSON records into `ImagePullProgress` events.
 * Layer progress is summed across layers that advertise a total; events are throttled to one per 100 ms,
 * emitted immediately on status changes / layer completion, and always closed with a completion event.
 */
class PullProgressTracker {
  private readonly layers = new Map<string, { current: number; total: number }>();
  private lastEmitAt = 0;
  private lastStatus = '';

  constructor(private readonly onProgress?: (progress: ImagePullProgress) => void) {}

  update(record: Record<string, unknown>): void {
    const detail = asRecord(record.progressDetail);
    const current = nonNegativeNumber(detail?.current);
    const total = nonNegativeNumber(detail?.total);
    const id = str(record.id);
    const rawStatus = str(record.status).trim();
    const streamLine =
      str(record.stream)
        .split(/\r?\n/)
        .map((line) => line.trim())
        .find((line) => line.length > 0) ?? '';
    const status = sanitizeProgressText(rawStatus || streamLine);
    const hasDetail = detail !== null && (current !== null || total !== null);
    if (hasDetail) {
      const entry = this.layers.get(id) ?? { current: 0, total: 0 };
      if (current !== null) entry.current = current;
      if (total !== null) entry.total = total;
      this.layers.set(id, entry);
    } else if (id && SETTLED_LAYER_STATUS.test(rawStatus)) {
      const entry = this.layers.get(id);
      if (entry && entry.total > 0) entry.current = entry.total;
    }
    if (!status) return;
    const now = Date.now();
    if (status !== this.lastStatus || SETTLED_LAYER_STATUS.test(status) || now - this.lastEmitAt >= PULL_PROGRESS_INTERVAL_MS) {
      this.emit({ status, ...this.aggregate() });
    }
  }

  finish(): void {
    const aggregate = this.aggregate();
    this.emit({ status: '镜像拉取完成', current: aggregate.total, total: aggregate.total, percent: aggregate.total !== null ? 100 : null });
  }

  private aggregate(): { current: number | null; total: number | null; percent: number | null } {
    let current = 0;
    let total = 0;
    let known = false;
    for (const layer of this.layers.values()) {
      if (layer.total > 0) {
        known = true;
        total += layer.total;
        current += Math.min(Math.max(layer.current, 0), layer.total);
      }
    }
    if (!known || total <= 0) return { current: null, total: null, percent: null };
    return { current, total, percent: Math.min(100, Math.max(0, Math.round((current / total) * 100))) };
  }

  private emit(progress: ImagePullProgress): void {
    this.lastEmitAt = Date.now();
    this.lastStatus = progress.status;
    try {
      this.onProgress?.(progress);
    } catch {
      // Progress observers are advisory and must never abort an otherwise healthy pull.
    }
  }
}

/**
 * Live container backend speaking the Docker-compatible HTTP API exposed by Podman (preferred) and Docker.
 * It never shells out; every call is an HTTP request over a unix socket, Windows named pipe or loopback TCP.
 */
export class LiveDockerBackend implements DockerBackend {
  readonly simulated = false;
  private readonly connection: Connection;
  private readonly endpoint: string;
  private readonly timeoutMs: number;
  private readonly resolveHealth: boolean;
  private versionPrefix: string | null = null;
  private negotiatedApiVersion: string | null = null;
  private probing: Promise<string> | null = null;

  constructor(options: LiveDockerOptions) {
    const resolved = resolveEndpoint(options.host);
    this.connection = resolved.connection;
    this.endpoint = resolved.endpoint;
    const timeout = Number(options.timeoutMs);
    this.timeoutMs = Number.isFinite(timeout) && timeout > 0 ? Math.max(50, Math.trunc(timeout)) : 30_000;
    this.resolveHealth = options.resolveHealth === true;
  }

  // ── HTTP transport ────────────────────────────────────────────────────────

  private headersFor(method: string, body: Buffer | undefined): Record<string, string | number> {
    const headers: Record<string, string | number> = { Accept: 'application/json' };
    if (body) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = body.length;
    } else if (method === 'POST' || method === 'PUT') {
      headers['Content-Length'] = 0;
    }
    return headers;
  }

  /** Buffered JSON/short request with an overall deadline. Network and framing failures become 503 AppErrors. */
  private async send(method: string, path: string, options: SendOptions = {}): Promise<RawResponse> {
    const prefix = options.unversioned ? '' : await this.ensurePrefix();
    const body = options.json === undefined ? undefined : Buffer.from(JSON.stringify(options.json), 'utf8');
    const headers = this.headersFor(method, body);
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    return await new Promise<RawResponse>((resolve, reject) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        if (timer !== undefined) clearTimeout(timer);
        fn();
      };
      const req = http.request({ ...this.connection, method, path: `${prefix}${path}`, headers, agent: false });
      timer = setTimeout(() => {
        finish(() => {
          req.destroy();
          reject(unavailable('Podman/Docker 兼容引擎响应超时。'));
        });
      }, timeoutMs);
      req.on('error', (error) => finish(() => reject(asUnavailable(error))));
      req.on('response', (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          size += chunk.length;
          if (size > MAX_RESPONSE_BYTES) {
            finish(() => {
              req.destroy();
              res.destroy();
              reject(unavailable('Podman/Docker 兼容引擎的响应过大。'));
            });
            return;
          }
          chunks.push(chunk);
        });
        res.on('error', (error) => finish(() => reject(asUnavailable(error))));
        res.on('close', () => {
          if (!res.complete) finish(() => reject(unavailable('Podman/Docker 兼容引擎连接被中断。')));
        });
        res.on('end', () => finish(() => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks, size) })));
      });
      if (body) req.end(body);
      else req.end();
    });
  }

  /** Streaming request (logs, image pull). Uses an inactivity timeout; non-2xx bodies are kept (bounded) for error parsing. */
  private async stream(method: string, path: string, options: { timeoutMs: number; onChunk?: (chunk: Buffer) => void }): Promise<RawResponse> {
    const prefix = await this.ensurePrefix();
    return await new Promise<RawResponse>((resolve, reject) => {
      let settled = false;
      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        fn();
      };
      const req = http.request({ ...this.connection, method, path: `${prefix}${path}`, headers: this.headersFor(method, undefined), agent: false });
      req.setTimeout(options.timeoutMs, () => {
        req.destroy(unavailable('Podman/Docker 兼容引擎响应超时。'));
      });
      req.on('error', (error) => finish(() => reject(asUnavailable(error))));
      req.on('response', (res) => {
        const status = res.statusCode ?? 0;
        const success = status >= 200 && status < 300;
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          if (success) {
            try {
              options.onChunk?.(chunk);
            } catch {
              finish(() => {
                req.destroy();
                reject(unavailable(PROTOCOL_MESSAGE));
              });
            }
            return;
          }
          if (size < MAX_ERROR_BODY && chunk.length > 0) {
            const part = chunk.length > MAX_ERROR_BODY - size ? chunk.subarray(0, MAX_ERROR_BODY - size) : chunk;
            chunks.push(part);
            size += part.length;
          }
        });
        res.on('error', (error) => finish(() => reject(asUnavailable(error))));
        res.on('close', () => {
          if (!res.complete) finish(() => reject(unavailable('Podman/Docker 兼容引擎连接被中断。')));
        });
        res.on('end', () => finish(() => resolve({ status, headers: res.headers, body: Buffer.concat(chunks, size) })));
      });
      req.end();
    });
  }

  // ── API negotiation & error mapping ──────────────────────────────────────

  /**
   * Podman's compat API currently reports 1.41 while Docker is at 1.52+. Pin the highest version we target (1.47),
   * or the daemon's own lower version. Unversioned paths are the fallback when no usable Api-Version is advertised.
   */
  private async ensurePrefix(): Promise<string> {
    if (this.versionPrefix !== null) return this.versionPrefix;
    if (this.probing === null) {
      this.probing = this.probe().finally(() => {
        this.probing = null;
      });
    }
    return await this.probing;
  }

  private async probe(): Promise<string> {
    let responded = false;
    let apiVersion = '';
    let lastError: unknown = null;
    const tryRaw = async (path: string): Promise<RawResponse | null> => {
      try {
        return await this.send('GET', path, { unversioned: true });
      } catch (error) {
        lastError = error;
        return null;
      }
    };
    const ping = await tryRaw('/_ping');
    if (ping) {
      responded = true;
      if (ping.status === 200) apiVersion = headerValue(ping.headers, 'api-version');
    }
    if (!parseApiVersion(apiVersion)) {
      apiVersion = '';
      const version = await tryRaw('/version');
      if (version) {
        responded = true;
        if (version.status === 200) {
          const candidate = str(asRecord(safeJson(version.body))?.ApiVersion).trim();
          if (parseApiVersion(candidate)) apiVersion = candidate;
        }
      }
    }
    if (!parseApiVersion(apiVersion) && responded) {
      // Some compat servers only register versioned routes; /v1.41 is the usual Podman compat baseline.
      const version = await tryRaw('/v1.41/version');
      if (version && version.status === 200) {
        const candidate = str(asRecord(safeJson(version.body))?.ApiVersion).trim();
        if (parseApiVersion(candidate)) apiVersion = candidate;
      }
    }
    if (!responded) throw asUnavailable(lastError);
    this.versionPrefix = prefixForApi(apiVersion);
    this.negotiatedApiVersion = apiVersion || null;
    return this.versionPrefix;
  }

  private failure(res: RawResponse, ctx: ApiContext): AppError {
    const detail = extractDetail(res.body);
    if (res.status === 404) {
      return new AppError(404, 'DOCKER_NOT_FOUND', ctx.notFound ?? `${ctx.label}失败：找不到指定的资源。`);
    }
    if (res.status === 409) {
      return new AppError(409, ctx.conflictCode ?? 'DOCKER_CONFLICT', ctx.conflict ?? endSentence(`${ctx.label}冲突${detail ? `：${detail}` : ''}`));
    }
    if (res.status === 403 && ctx.forbidden) {
      return new AppError(409, ctx.forbiddenCode ?? 'DOCKER_CONFLICT', ctx.forbidden);
    }
    if (res.status === 401 || res.status === 403) {
      return unavailable(`Podman/Docker 兼容引擎拒绝访问（HTTP ${res.status}），请检查套接字或端点的访问权限。`);
    }
    return unavailable(endSentence(`${ctx.label}失败${detail ? `：${detail}` : `（Podman/Docker 兼容引擎返回 HTTP ${res.status}）`}`));
  }

  private async api<T>(method: string, path: string, ctx: ApiContext, options: { json?: unknown; allow?: number[]; timeoutMs?: number } = {}): Promise<T> {
    const res = await this.send(method, path, { json: options.json, timeoutMs: options.timeoutMs });
    const success = res.status >= 200 && res.status < 300;
    if (!success && !(options.allow?.includes(res.status))) throw this.failure(res, ctx);
    if (res.body.length === 0) return undefined as T;
    const parsed = safeJson(res.body);
    if (parsed === undefined) throw unavailable(PROTOCOL_MESSAGE);
    return parsed as T;
  }

  // ── Snapshot ─────────────────────────────────────────────────────────────

  private unavailableSnapshot(error: string): DockerSnapshot {
    return {
      engine: {
        available: false,
        simulated: false,
        engine: 'unknown',
        endpoint: this.endpoint,
        version: null,
        apiVersion: null,
        os: null,
        architecture: null,
        cpus: null,
        memoryBytes: null,
        storageDriver: null,
        containersRunning: null,
        containersStopped: null,
        images: null,
        error,
      },
      containers: [],
      images: [],
      networks: [],
      volumes: [],
    };
  }

  async snapshot(): Promise<DockerSnapshot> {
    try {
      await this.ensurePrefix();
    } catch (error) {
      return this.unavailableSnapshot(failureMessage(error));
    }
    const ctx: ApiContext = { label: '读取容器引擎状态', notFound: 'Podman/Docker 兼容引擎不支持所需接口（HTTP 404）。' };
    const [pingOutcome, versionOutcome, infoOutcome, containersOutcome, imagesOutcome, networksOutcome, volumesOutcome] = await Promise.all([
      settle(this.send('GET', '/_ping', { unversioned: true })),
      settle(this.send('GET', '/version', { unversioned: true })),
      settle(this.api<unknown>('GET', '/info', ctx)),
      settle(this.fetchContainerList(ctx)),
      settle(this.api<unknown>('GET', '/images/json', ctx)),
      settle(this.api<unknown>('GET', '/networks', ctx)),
      settle(this.api<unknown>('GET', '/volumes', ctx)),
    ] as const);

    const pingOk = pingOutcome.ok && pingOutcome.value.status === 200;
    const versionRecord = versionOutcome.ok && versionOutcome.value.status === 200 ? asRecord(safeJson(versionOutcome.value.body)) : null;
    if (!pingOk && versionRecord === null) {
      const reason = !versionOutcome.ok
        ? failureMessage(versionOutcome.error)
        : versionOutcome.value.status === 200
          ? PROTOCOL_MESSAGE
          : this.failure(versionOutcome.value, ctx).message;
      return this.unavailableSnapshot(reason);
    }

    const problems: string[] = [];
    const info = infoOutcome.ok ? asRecord(infoOutcome.value) : null;
    if (!infoOutcome.ok) problems.push(failureMessage(infoOutcome.error));
    else if (!info) problems.push(PROTOCOL_MESSAGE);

    const containerItems = containersOutcome.ok ? containersOutcome.value : null;
    if (!containersOutcome.ok) problems.push(failureMessage(containersOutcome.error));

    const imageItems = imagesOutcome.ok ? asArray(imagesOutcome.value) : null;
    if (!imagesOutcome.ok) problems.push(failureMessage(imagesOutcome.error));
    else if (!imageItems) problems.push(PROTOCOL_MESSAGE);

    const networkItems = networksOutcome.ok ? asArray(networksOutcome.value) : null;
    if (!networksOutcome.ok) problems.push(failureMessage(networksOutcome.error));
    else if (!networkItems) problems.push(PROTOCOL_MESSAGE);

    const volumeRecord = volumesOutcome.ok ? asRecord(volumesOutcome.value) : null;
    const volumeItems = volumeRecord ? (volumeRecord.Volumes === null || volumeRecord.Volumes === undefined ? [] : asArray(volumeRecord.Volumes)) : null;
    if (!volumesOutcome.ok) problems.push(failureMessage(volumesOutcome.error));
    else if (!volumeItems) problems.push(PROTOCOL_MESSAGE);

    const containers: DockerContainer[] = [];
    const mountedVolumes = new Set<string>();
    const imageRefCounts = new Map<string, number>();
    for (const raw of containerItems ?? []) {
      const record = asRecord(raw);
      if (!record) continue;
      const container = mapListedContainer(record);
      if (!container) continue;
      containers.push(container);
      const imageId = str(record.ImageID);
      if (imageId) imageRefCounts.set(imageId, (imageRefCounts.get(imageId) ?? 0) + 1);
      if (Array.isArray(record.Mounts)) {
        for (const mount of record.Mounts) {
          const entry = asRecord(mount);
          if (!entry) continue;
          const name = str(entry.Name);
          const type = str(entry.Type);
          if (name && (type === '' || type === 'volume')) mountedVolumes.add(name);
        }
      }
    }
    if (this.resolveHealth) {
      const managed = containers.filter((item) => item.state === 'running' && Object.keys(item.labels).some((key) => key.startsWith('vantage.')));
      await Promise.all(managed.map(async (container) => {
        try {
          const inspected = mapInspectContainer(await this.api<unknown>('GET', `/containers/${encodeURIComponent(container.id)}/json`, ctx));
          if (inspected.health !== 'none' && inspected.health !== 'unknown') container.health = inspected.health;
          if (inspected.restartCount !== null) container.restartCount = inspected.restartCount;
          if (inspected.startedAt !== null) container.startedAt = inspected.startedAt;
          if (container.writableBytes === null && inspected.writableBytes !== null) container.writableBytes = inspected.writableBytes;
        } catch {
          // Best-effort enrichment: list data stays usable if one inspect call fails.
        }
      }));
    }
    const images: DockerImage[] = [];
    for (const raw of imageItems ?? []) {
      const image = mapImage(raw, imageRefCounts);
      if (image) images.push(image);
    }
    const networks: DockerNetwork[] = [];
    for (const raw of networkItems ?? []) {
      const network = mapNetwork(raw);
      if (network) networks.push(network);
    }
    const volumes: DockerVolume[] = [];
    for (const raw of volumeItems ?? []) {
      const volume = mapVolume(raw, false);
      if (volume) {
        volume.inUse = mountedVolumes.has(volume.name);
        volumes.push(volume);
      }
    }

    const infoVersion = asRecord(info?.version);
    const podmanHost = asRecord(info?.host);
    const podmanStore = asRecord(info?.store);
    const versionComponents = Array.isArray(versionRecord?.Components) ? versionRecord.Components : [];
    const component = versionComponents.map(asRecord).find((entry): entry is Record<string, unknown> => entry !== null && str(entry.Version) !== '');
    const componentDetails = asRecord(component?.Details);
    const pingHeaders = pingOutcome.ok ? pingOutcome.value.headers : {};
    const runningDerived = containerItems ? containers.filter((item) => item.state === 'running').length : null;
    const stoppedDerived = containerItems
      ? containers.filter((item) => item.state === 'exited' || item.state === 'created' || item.state === 'dead').length
      : null;
    const engine: DockerEngineInfo = {
      available: true,
      simulated: false,
      engine: detectEngine(versionRecord, info, pingHeaders),
      endpoint: this.endpoint,
      version: firstText(info?.ServerVersion, versionRecord?.Version, component?.Version, infoVersion?.Version),
      apiVersion: firstText(versionRecord?.ApiVersion, info?.ApiVersion, infoVersion?.APIVersion, this.negotiatedApiVersion),
      os: firstText(info?.OperatingSystem, info?.OS, info?.Os, podmanHost?.os, versionRecord?.Os, versionRecord?.OS, componentDetails?.Os, componentDetails?.os),
      architecture: firstText(info?.Architecture, podmanHost?.arch, versionRecord?.Arch, componentDetails?.Arch, componentDetails?.arch),
      cpus: positiveNumber(info?.NCPU) ?? positiveNumber(info?.CPUs) ?? positiveNumber(podmanHost?.cpus),
      memoryBytes: positiveNumber(info?.MemTotal) ?? positiveNumber(podmanHost?.memTotal),
      storageDriver: firstText(info?.Driver, info?.GraphDriverName, podmanStore?.graphDriverName),
      containersRunning: countNumber(info?.ContainersRunning) ?? runningDerived,
      containersStopped: countNumber(info?.ContainersStopped) ?? stoppedDerived,
      images: countNumber(info?.Images) ?? (imageItems ? images.length : null),
      error: problems.length > 0 ? `部分信息读取失败：${problems[0]}` : null,
    };
    return { engine, containers, images, networks, volumes };
  }

  /**
   * Asks for `size=1` so SizeRw (writable layer) is reported. Engines that reject the parameter or return a
   * malformed sized list (notably several Podman versions) are retried without it; writableBytes then stays null.
   */
  private async fetchContainerList(ctx: ApiContext): Promise<unknown[]> {
    const sized = await settle(this.api<unknown>('GET', '/containers/json?all=1&size=1', ctx));
    if (sized.ok) {
      const items = asArray(sized.value);
      if (items) return items;
    }
    const plain = await settle(this.api<unknown>('GET', '/containers/json?all=1', ctx));
    if (plain.ok) {
      const items = asArray(plain.value);
      if (items) return items;
      throw unavailable(PROTOCOL_MESSAGE);
    }
    throw plain.error;
  }

  // ── Logs ────────────────────────────────────────────────────────────────

  async logs(reference: string, tail: number): Promise<ContainerLogs> {
    const count = normalizeTail(tail);
    const container = await this.inspectContainer(reference);
    const params = new URLSearchParams({ stdout: '1', stderr: '1', tail: String(count), timestamps: '0' });
    const collector = new LogCollector();
    const res = await this.stream('GET', `/containers/${encodeSegment(reference)}/logs?${params.toString()}`, {
      timeoutMs: this.timeoutMs,
      onChunk: (chunk) => collector.push(chunk),
    });
    if (res.status < 200 || res.status >= 300) {
      throw this.failure(res, { label: '读取容器日志', notFound: '找不到指定的容器。' });
    }
    const parsed = collector.finish(count);
    return { containerId: container.id, name: container.name, lines: parsed.lines, tail: count, truncated: parsed.truncated, simulated: false };
  }

  // ── Container lifecycle ─────────────────────────────────────────────────

  async createAndStart(spec: ContainerSpec): Promise<DockerContainer> {
    const requested = spec.networks && spec.networks.length > 0 ? spec.networks : [APP_NETWORK];
    const networkNames = [...new Set(requested)];
    if (networkNames.some((name) => name === 'host' || name === 'none')) {
      throw new AppError(400, 'VALIDATION_ERROR', '不允许使用 host 或 none 网络模式。');
    }
    const networkIds: string[] = [];
    for (const name of networkNames) networkIds.push(await this.ensureNetwork(name));
    await this.pullImage(spec.image);

    const exposedPorts: Record<string, Record<string, never>> = {};
    const portBindings: Record<string, { HostIp: string; HostPort: string }[]> = {};
    for (const port of spec.ports) {
      const key = `${port.containerPort}/${port.protocol}`;
      exposedPorts[key] = {};
      portBindings[key] = [{ HostIp: port.hostIp && port.hostIp.trim() ? port.hostIp.trim() : '0.0.0.0', HostPort: String(port.hostPort) }];
    }
    // Only the fields below are forwarded: no privileged mode, host networking, arbitrary binds or extra capabilities.
    const payload: Record<string, unknown> = {
      Image: spec.image,
      Env: Object.entries(spec.env).map(([key, value]) => `${key}=${value}`),
      Labels: { ...spec.labels },
      ExposedPorts: exposedPorts,
      HostConfig: {
        PortBindings: portBindings,
        Binds: spec.volumes.map((volume) => `${volume.name}:${volume.mountPath}`),
        RestartPolicy: { Name: spec.restartPolicy ?? 'unless-stopped' },
        NetworkMode: networkNames[0],
      },
    };
    if (spec.command) payload.Cmd = [...spec.command];
    if (spec.entrypoint) payload.Entrypoint = [...spec.entrypoint];
    if (spec.healthcheck) {
      const check = spec.healthcheck;
      payload.Healthcheck = {
        Test: [...check.test],
        Interval: toNanos(check.intervalMs),
        Timeout: toNanos(check.timeoutMs),
        ...(check.startPeriodMs !== undefined ? { StartPeriod: toNanos(check.startPeriodMs) } : {}),
        Retries: check.retries,
      };
    }
    const created = await this.api<unknown>(
      'POST',
      `/containers/create?name=${encodeSegment(spec.name)}`,
      { label: '创建容器', notFound: '创建容器失败：镜像或网络不存在。', conflict: `容器名称 ${spec.name} 已存在。`, conflictCode: 'DOCKER_CONFLICT' },
      { json: payload },
    );
    const id = str(asRecord(created)?.Id);
    if (!id) throw unavailable(PROTOCOL_MESSAGE);
    try {
      for (let index = 1; index < networkIds.length; index += 1) {
        try {
          await this.api<unknown>(
            'POST',
            `/networks/${encodeSegment(networkIds[index])}/connect`,
            {
              label: '连接容器网络',
              notFound: '连接容器网络失败：目标网络不存在。',
              conflict: '容器无法连接到所选网络，可能存在网络冲突。',
              conflictCode: 'DOCKER_CONFLICT',
            },
            { json: { Container: id, EndpointConfig: { Aliases: [spec.name] } } },
          );
        } catch (error) {
          // Network attach failures surface as 409 (conflict) or 503 (engine/other), never as a partial success.
          if (error instanceof AppError && error.status === 409) throw error;
          if (error instanceof AppError) throw new AppError(503, 'DOCKER_UNAVAILABLE', error.message);
          throw error;
        }
      }
      await this.api<void>(
        'POST',
        `/containers/${encodeSegment(id)}/start`,
        { label: '启动容器', notFound: '找不到刚创建的容器。', conflict: '容器当前状态不允许启动，或存在端口等资源冲突。', conflictCode: 'DOCKER_CONFLICT' },
        { allow: [304] },
      );
    } catch (error) {
      await this.discardContainer(id);
      throw error;
    }
    try {
      return await this.inspectContainer(id);
    } catch (error) {
      if (error instanceof AppError && error.code === 'DOCKER_NOT_FOUND') throw error;
      return {
        id,
        name: spec.name,
        image: spec.image,
        command: spec.command?.join(' ') ?? spec.entrypoint?.join(' ') ?? '',
        state: 'running',
        health: spec.healthcheck ? 'starting' : 'none',
        statusText: '运行中',
        createdAt: Date.now(),
        startedAt: Date.now(),
        writableBytes: null,
        ports: spec.ports.map((port) => ({ ...port, hostIp: port.hostIp ?? '0.0.0.0' })),
        labels: { ...spec.labels },
        appId: spec.labels['vantage.instance'] ?? null,
        cpuPercent: null,
        memoryBytes: null,
        memoryLimitBytes: null,
        restartCount: null,
      };
    }
  }

  async start(reference: string): Promise<DockerContainer> {
    return await this.lifecycle(reference, 'start');
  }

  async stop(reference: string): Promise<DockerContainer> {
    return await this.lifecycle(reference, 'stop');
  }

  async restart(reference: string): Promise<DockerContainer> {
    return await this.lifecycle(reference, 'restart');
  }

  private async lifecycle(reference: string, action: 'start' | 'stop' | 'restart'): Promise<DockerContainer> {
    const meta = {
      start: { verb: '启动', conflict: '容器当前状态不允许启动，或存在端口等资源冲突。' },
      stop: { verb: '停止', conflict: '容器当前状态不允许停止。' },
      restart: { verb: '重启', conflict: '容器当前状态不允许重启，或存在端口等资源冲突。' },
    }[action];
    await this.api<void>(
      'POST',
      `/containers/${encodeSegment(reference)}/${action}`,
      { label: `${meta.verb}容器`, notFound: '找不到指定的容器。', conflict: meta.conflict, conflictCode: 'DOCKER_CONFLICT' },
      { allow: [304] },
    );
    return await this.refreshContainer(reference);
  }

  async removeContainer(reference: string, removeVolumes: boolean): Promise<{ id: string; name: string }> {
    const container = await this.inspectContainer(reference);
    await this.api<unknown>('DELETE', `/containers/${encodeSegment(container.id)}?v=${removeVolumes ? 1 : 0}`, {
      label: '删除容器',
      notFound: '找不到指定的容器。',
      conflict: '容器正在运行，无法删除；请先停止容器。',
      conflictCode: 'DOCKER_CONFLICT',
    });
    return { id: container.id, name: container.name };
  }

  private async inspectContainer(reference: string): Promise<DockerContainer> {
    const raw = await this.api<unknown>('GET', `/containers/${encodeSegment(reference)}/json`, {
      label: '读取容器信息',
      notFound: '找不到指定的容器。',
    });
    return mapInspectContainer(raw);
  }

  private async refreshContainer(reference: string): Promise<DockerContainer> {
    try {
      return await this.inspectContainer(reference);
    } catch (error) {
      if (error instanceof AppError && error.code === 'DOCKER_NOT_FOUND') throw error;
      const snapshot = await this.snapshot();
      const found = snapshot.containers.find(
        (container) => container.id === reference || container.name === reference || (reference.length >= 12 && container.id.startsWith(reference)),
      );
      if (found) return found;
      throw error;
    }
  }

  private async discardContainer(id: string): Promise<void> {
    try {
      await this.api<unknown>('DELETE', `/containers/${encodeSegment(id)}?force=1&v=0`, { label: '清理容器' });
    } catch {
      // Best-effort rollback: never hide the start failure behind a cleanup failure.
    }
  }

  /** Returns the engine's id for a network, creating a plain bridge network first if it does not exist yet. */
  private async ensureNetwork(name: string): Promise<string> {
    try {
      const raw = await this.api<unknown>('GET', `/networks/${encodeSegment(name)}`, { label: '检查网络', notFound: '网络不存在。' });
      return str(asRecord(raw)?.Id) || name;
    } catch (error) {
      if (!(error instanceof AppError) || error.status !== 404) throw error;
    }
    try {
      const created = await this.api<unknown>(
        'POST',
        '/networks/create',
        { label: '创建网络', notFound: '创建网络失败：Podman/Docker 网络驱动或地址配置不受支持。', conflict: `网络名称 ${name} 已存在。`, conflictCode: 'DOCKER_CONFLICT' },
        { json: { Name: name, Driver: 'bridge', Internal: false, CheckDuplicate: true } },
      );
      return str(asRecord(created)?.Id) || name;
    } catch (error) {
      // Another install may have created the network between our GET and POST.
      if (error instanceof AppError && error.status === 409) return name;
      throw error;
    }
  }

  /**
   * Pulls an image without creating a container. Streams newline-delimited JSON progress records from the
   * engine, forwards coalesced progress to `onProgress` and resolves with best-effort metadata from image inspect.
   */
  async pullImage(reference: string, onProgress?: (progress: ImagePullProgress) => void): Promise<ImagePullResult> {
    const { fromImage, tag } = splitImageRef(reference);
    if (!fromImage) throw new AppError(400, 'VALIDATION_ERROR', '镜像引用格式无效。');
    const fullReference = tag === null ? fromImage : `${fromImage}:${tag}`;
    // Validate and encode before touching the engine; the same encoding is reused for the follow-up inspect.
    encodeImagePath(fullReference);
    const params = new URLSearchParams({ fromImage });
    if (tag !== null) params.set('tag', tag);
    const tracker = new PullProgressTracker(onProgress);
    const failures: string[] = [];
    const decoder = new LineDecoder((line) => {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) return;
      const record = asRecord(safeJsonText(trimmed));
      if (!record) return;
      const detail = asRecord(record.errorDetail);
      const failureStatus = typeof record.response === 'number' && record.response >= 400 ? record.response : null;
      const cause = str(record.cause).trim();
      const nestedMessage = detail ? str(detail.message).trim() : '';
      const recordMessage = str(record.message).trim();
      let message = '';
      if (typeof record.error === 'string' && record.error.trim()) message = record.error;
      else if (nestedMessage) message = nestedMessage;
      else if (failureStatus !== null && recordMessage) message = recordMessage;
      else if (failureStatus !== null && cause) message = cause;
      else if (cause && recordMessage) message = recordMessage;
      if (message) {
        failures.push(message);
        return;
      }
      tracker.update(record);
    });
    const res = await this.stream('POST', `/images/create?${params.toString()}`, {
      timeoutMs: Math.min(600_000, Math.max(this.timeoutMs * 6, 120_000)),
      onChunk: (chunk) => decoder.push(chunk),
    });
    if (res.status < 200 || res.status >= 300) throw this.failure(res, { label: `拉取镜像 ${fullReference} ` });
    decoder.finish();
    const problem = failures.at(-1);
    if (problem !== undefined) {
      const safe = sanitizeText(problem, 200);
      throw unavailable(safe ? endSentence(`拉取镜像 ${fullReference} 失败：${safe}`) : `拉取镜像 ${fullReference} 失败。`);
    }
    tracker.finish();
    const info = await this.lookupPulledImage(fullReference);
    return { reference: fullReference, imageId: info.id, tags: info.tags, sizeBytes: info.size };
  }

  /** Best-effort metadata lookup after a successful pull; imageId/sizeBytes may legitimately be unknown. */
  private async lookupPulledImage(reference: string): Promise<{ id: string | null; tags: string[]; size: number | null }> {
    try {
      const raw = await this.api<unknown>('GET', `/images/${encodeImagePath(reference)}/json`, { label: '读取镜像信息', notFound: '找不到刚拉取的镜像。' });
      const record = asRecord(raw);
      if (!record) return { id: null, tags: [], size: null };
      return {
        id: str(record.Id) || null,
        tags: strArray(record.RepoTags).filter((item) => item.length > 0 && item !== '<none>:<none>'),
        size: countNumber(record.Size),
      };
    } catch {
      // A metadata lookup failure must not invalidate an image that the engine already pulled.
      return { id: null, tags: [], size: null };
    }
  }

  // ── Images ──────────────────────────────────────────────────────────────

  private async inspectImageRef(reference: string): Promise<{ id: string; tags: string[] }> {
    const encoded = encodeImagePath(reference);
    const raw = await this.api<unknown>('GET', `/images/${encoded}/json`, { label: '读取镜像信息', notFound: '找不到指定的镜像。' });
    const record = asRecord(raw);
    const id = str(record?.Id);
    if (!record || !id) throw unavailable(PROTOCOL_MESSAGE);
    return { id, tags: strArray(record.RepoTags).filter((tag) => tag.length > 0 && tag !== '<none>:<none>') };
  }

  async removeImage(reference: string): Promise<{ id: string; tags: string[] }> {
    const info = await this.inspectImageRef(reference);
    await this.api<unknown>('DELETE', `/images/${encodeImagePath(reference)}?force=0`, {
      label: '删除镜像',
      notFound: '找不到指定的镜像。',
      conflict: '镜像仍被容器使用或被多个标签引用，无法删除。',
      conflictCode: 'DOCKER_IMAGE_IN_USE',
    });
    return info;
  }

  async pruneImages(): Promise<{ removed: number; reclaimedBytes: number }> {
    const params = new URLSearchParams({ filters: JSON.stringify({ dangling: ['true'] }) });
    const raw = await this.api<unknown>('POST', `/images/prune?${params.toString()}`, { label: '清理悬空镜像' });
    const record = asRecord(raw);
    if (!record) throw unavailable(PROTOCOL_MESSAGE);
    const removed = Array.isArray(record.ImagesDeleted) ? record.ImagesDeleted.length : 0;
    return { removed, reclaimedBytes: countNumber(record.SpaceReclaimed) ?? 0 };
  }

  // ── Networks ────────────────────────────────────────────────────────────

  async createNetwork(spec: NetworkSpec): Promise<DockerNetwork> {
    const payload: Record<string, unknown> = { Name: spec.name, Driver: 'bridge', Internal: spec.internal === true, CheckDuplicate: true };
    if (spec.subnet || spec.gateway) {
      const config: Record<string, string> = {};
      if (spec.subnet) config.Subnet = spec.subnet;
      if (spec.gateway) config.Gateway = spec.gateway;
      payload.IPAM = { Driver: 'default', Config: [config] };
    }
    const created = await this.api<unknown>(
      'POST',
      '/networks/create',
      { label: '创建网络', notFound: '创建网络失败：Podman/Docker 网络驱动或地址配置不受支持。', conflict: `网络名称 ${spec.name} 已存在。`, conflictCode: 'DOCKER_CONFLICT' },
      { json: payload },
    );
    const id = str(asRecord(created)?.Id);
    if (!id) throw unavailable(PROTOCOL_MESSAGE);
    try {
      const raw = await this.api<unknown>('GET', `/networks/${encodeSegment(id)}`, { label: '读取新建网络', notFound: '找不到刚创建的网络。' });
      const mapped = mapNetwork(raw);
      if (mapped) return mapped;
    } catch {
      // Fall through to the validated request data when the follow-up inspect is unavailable.
    }
    return {
      id,
      name: spec.name,
      driver: 'bridge',
      scope: 'local',
      subnet: spec.subnet ?? null,
      gateway: spec.gateway ?? null,
      internal: spec.internal === true,
      containers: [],
      createdAt: Date.now(),
      builtin: false,
    };
  }

  async removeNetwork(reference: string): Promise<{ id: string; name: string }> {
    const raw = await this.api<unknown>('GET', `/networks/${encodeSegment(reference)}`, { label: '读取网络信息', notFound: '找不到指定的网络。' });
    const network = mapNetwork(raw);
    if (!network) throw unavailable(PROTOCOL_MESSAGE);
    if (network.builtin) throw new AppError(409, 'DOCKER_NETWORK_BUILTIN', 'Podman/Docker 内置网络不能删除。');
    await this.api<unknown>('DELETE', `/networks/${encodeSegment(network.id)}`, {
      label: '删除网络',
      notFound: '找不到指定的网络。',
      conflict: '仍有容器连接到该网络，不能删除。',
      conflictCode: 'DOCKER_NETWORK_IN_USE',
      forbidden: '该网络由 Podman/Docker 预定义，不能删除。',
      forbiddenCode: 'DOCKER_NETWORK_BUILTIN',
    });
    return { id: network.id, name: network.name };
  }

  // ── Volumes ─────────────────────────────────────────────────────────────

  async createVolume(name: string): Promise<DockerVolume> {
    let exists = false;
    try {
      await this.api<unknown>('GET', `/volumes/${encodeSegment(name)}`, { label: '检查存储卷', notFound: '存储卷不存在。' });
      exists = true;
    } catch (error) {
      if (!(error instanceof AppError) || error.status !== 404) throw error;
    }
    if (exists) throw new AppError(409, 'DOCKER_CONFLICT', `存储卷 ${name} 已存在。`);
    const raw = await this.api<unknown>(
      'POST',
      '/volumes/create',
      { label: '创建存储卷', notFound: '创建存储卷失败：Podman/Docker 卷驱动不受支持。', conflict: `存储卷 ${name} 已存在。`, conflictCode: 'DOCKER_CONFLICT' },
      { json: { Name: name, Driver: 'local' } },
    );
    const volume = mapVolume(raw, false);
    if (!volume) throw unavailable(PROTOCOL_MESSAGE);
    return volume;
  }

  async removeVolume(name: string): Promise<{ name: string }> {
    await this.api<unknown>('DELETE', `/volumes/${encodeSegment(name)}?force=0`, {
      label: '删除存储卷',
      notFound: '找不到指定的存储卷。',
      conflict: '存储卷正在被容器使用，不能删除。',
      conflictCode: 'DOCKER_VOLUME_IN_USE',
    });
    return { name };
  }
}
