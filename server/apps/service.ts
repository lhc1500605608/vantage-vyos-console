import { isIP } from 'node:net';
import { z } from 'zod';
import type {
  AppCenterData,
  AppManifest,
  AppTemplateStatus,
  ContainerLogs,
  DockerContainer,
  DockerData,
  DockerNetwork,
  DockerVolume,
  InstalledApp,
} from '../../shared/types';
import type { AppConfig } from '../config';
import { AppError } from '../errors';
import { AsyncMutex } from '../mutex';
import { toDockerData, type ContainerSpec, type DockerBackend } from '../docker/backend';
import { loadAppCatalog, type LoadedManifest } from './catalog';

const SLUG = /^[a-z][a-z0-9-]{0,23}$/;
const NETWORK_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/;
const MASK = '••••••••';

const installSchema = z.object({
  templateId: z.string().regex(SLUG),
  instanceName: z.string().regex(SLUG, '实例标识须为小写字母开头，仅含小写字母、数字、短横线，长度 2–24。').refine((value) => !value.endsWith('-'), '实例标识不能以短横线结尾。'),
  settings: z.record(z.string(), z.string().max(512)).optional(),
  ports: z.record(z.string(), z.number().int().min(1).max(65535)).optional(),
  bindIp: z.string().trim().max(15, '监听地址 bindIp 必须是有效的单播 IPv4 地址。').optional(),
}).strict();

const networkSchema = z.object({ name: z.string().regex(NETWORK_NAME, '网络名称格式无效。'), subnet: z.string().max(40).optional(), gateway: z.string().max(40).optional(), internal: z.boolean().optional() }).strict();
const volumeSchema = z.object({ name: z.string().regex(NETWORK_NAME, '存储卷名称格式无效。') }).strict();

function parseInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const result = schema.safeParse(input);
  if (!result.success) throw new AppError(400, 'VALIDATION_ERROR', result.error.issues[0]?.message ?? '请求参数无效。');
  return result.data;
}

function shortId(id: string): string {
  return id.replace(/^sha256:/, '').slice(0, 12);
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function normalizeIpv4Cidr(raw: string): { subnet: string; gateway?: string } {
  const [ip, prefixText, extra] = raw.trim().split('/');
  if (extra !== undefined || isIP(ip ?? '') !== 4) throw new AppError(400, 'VALIDATION_ERROR', '网络子网必须是有效的 IPv4 CIDR，例如 172.30.0.0/24。');
  const prefix = Number(prefixText);
  if (!/^\d{1,2}$/.test(prefixText ?? '') || prefix < 8 || prefix > 30) throw new AppError(400, 'VALIDATION_ERROR', '网络前缀长度须在 /8 到 /30 之间。');
  const toInt = (address: string) => address.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const host = toInt(ip!);
  if ((host & mask) >>> 0 !== host) throw new AppError(400, 'VALIDATION_ERROR', '子网地址必须对齐网络前缀（主机位应为 0）。');
  return { subnet: `${ip}/${prefix}` };
}

function normalizeGateway(raw: string, subnet: string): string {
  if (isIP(raw) !== 4) throw new AppError(400, 'VALIDATION_ERROR', '网关必须是有效的 IPv4 地址。');
  const [networkAddress = '', prefixText = '24'] = subnet.split('/');
  const prefix = Number(prefixText);
  const toInt = (address: string) => address.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  if ((toInt(raw) & mask) >>> 0 !== toInt(networkAddress)) throw new AppError(400, 'VALIDATION_ERROR', '网关必须位于所选子网内。');
  return raw;
}

function validateBindIp(raw: string): string {
  const value = raw.trim();
  const invalid = (): AppError => new AppError(400, 'VALIDATION_ERROR', '监听地址 bindIp 必须是有效的单播 IPv4 地址，例如 127.0.0.1、10.0.0.10 或 0.0.0.0（全部网口）；不支持组播、保留段、广播及 IPv6 地址。');
  if (isIP(value) !== 4) throw invalid();
  const octets = value.split('.').map(Number);
  const first = octets[0]!;
  if (first === 0) {
    if (octets.every((octet) => octet === 0)) return value;
    throw invalid();
  }
  if (first >= 224) throw invalid();
  return value;
}

/** Coordinates declarative app manifests with a container backend (Podman-first in live mode, simulator in demo). */
export class AppCenterService {
  private manifests: LoadedManifest[] = [];
  private pluginErrors: { file: string; message: string }[] = [];
  private readonly mutex = new AsyncMutex();

  constructor(private readonly backend: DockerBackend, private readonly config: AppConfig) {
    this.reloadCatalog();
  }

  reloadCatalog(): { loaded: number; errors: { file: string; message: string }[] } {
    const result = loadAppCatalog(this.config.containers.pluginDir);
    this.manifests = result.manifests;
    this.pluginErrors = result.errors;
    return { loaded: this.manifests.length, errors: this.pluginErrors };
  }

  private template(id: string): LoadedManifest | undefined {
    return this.manifests.find((item) => item.manifest.id === id);
  }

  private deriveInstalled(containers: DockerContainer[]): InstalledApp[] {
    const apps: InstalledApp[] = [];
    for (const container of containers) {
      if (container.labels['vantage.managed'] !== 'true') continue;
      const templateId = container.labels['vantage.app'] ?? '';
      const instance = container.labels['vantage.instance'] ?? container.appId ?? container.name.replace(/^vantage-/, '');
      const loaded = this.template(templateId);
      const manifest = loaded?.manifest;
      const secretKeys = new Set((container.labels['vantage.secretKeys'] ?? '').split(',').filter(Boolean));
      const settings = (manifest?.env ?? []).map((field) => {
        if (field.type === 'password' || secretKeys.has(field.key)) return { key: field.key, label: field.label, value: MASK, secret: true };
        const stored = container.labels[`vantage.setting.${field.key}`];
        return { key: field.key, label: field.label, value: stored === undefined ? field.default ?? '' : safeDecode(stored), secret: false };
      });
      const volumes = (manifest?.volumes ?? []).map((volume) => ({
        name: container.labels[`vantage.volume.${volume.name}`] ?? `vantage-${instance}-${volume.name}`,
        mountPath: volume.containerPath,
      }));
      // Real Podman/Docker port listings do not carry template port names; map them back by container port + protocol.
      const mappedPorts = container.ports.map((port) => {
        const definition = manifest?.ports.find((item) => item.containerPort === port.containerPort && item.protocol === port.protocol);
        return { ...port, name: definition?.name ?? port.name };
      });
      const webSpec = manifest?.web;
      const webPort = webSpec ? mappedPorts.find((port) => port.name === webSpec.port && port.protocol === 'tcp' && port.hostPort) : undefined;
      apps.push({
        id: instance,
        templateId,
        name: manifest?.name ?? container.labels['vantage.displayName'] ?? templateId,
        version: container.labels['vantage.version'] ?? manifest?.version ?? 'unknown',
        icon: manifest?.icon ?? 'box',
        category: manifest?.category ?? 'utility',
        description: manifest?.description ?? '该应用由本机容器管理，当前没有匹配的声明式模板。',
        containerId: container.id,
        containerName: container.name,
        status: container.state,
        health: container.health,
        statusText: container.statusText,
        image: container.image,
        createdAt: container.createdAt,
        ports: mappedPorts,
        volumes,
        settings,
        webUrl: webPort ? `http://127.0.0.1:${webPort.hostPort}${webSpec?.path ?? ''}` : null,
        cpuPercent: container.cpuPercent,
        memoryBytes: container.memoryBytes,
        simulated: this.backend.simulated,
      });
    }
    return apps.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  }

  private async installedState(): Promise<{ apps: InstalledApp[]; containers: DockerContainer[] }> {
    const snapshot = await this.backend.snapshot();
    return { apps: this.deriveInstalled(snapshot.containers), containers: snapshot.containers };
  }

  async getCenter(): Promise<AppCenterData> {
    const snapshot = await this.backend.snapshot();
    const installed = this.deriveInstalled(snapshot.containers);
    const catalog: AppTemplateStatus[] = this.manifests.map(({ manifest, source }) => {
      const matches = installed.filter((app) => app.templateId === manifest.id);
      const image = snapshot.images.find((item) => item.repoTags.includes(manifest.image));
      return { ...manifest, source, installedCount: matches.length, installedIds: matches.map((app) => app.id), imagePresent: Boolean(image), imageSizeBytes: image?.sizeBytes ?? null };
    });
    return {
      mode: this.config.mode, engine: snapshot.engine, catalog, installed, pluginErrors: this.pluginErrors,
      publicHost: this.config.containers.publicHost, defaultBindIp: this.config.containers.defaultBindIp,
    };
  }

  async getContainers(): Promise<DockerData> {
    return toDockerData(this.config.mode, await this.backend.snapshot());
  }

  private validateInstall(input: unknown): { manifest: AppManifest; instanceName: string; env: Record<string, string>; ports: { name: string; label: string; containerPort: number; protocol: 'tcp' | 'udp'; hostPort: number }[]; bindIp: string } {
    const body = parseInput(installSchema, input);
    const loaded = this.template(body.templateId);
    if (!loaded) throw new AppError(404, 'APP_TEMPLATE_NOT_FOUND', '应用模板不存在或未加载。');
    const manifest = loaded.manifest;
    const bindIp = validateBindIp(body.bindIp ?? this.config.containers.defaultBindIp);
    const supplied = body.settings ?? {};
    for (const key of Object.keys(supplied)) {
      if (!manifest.env.some((field) => field.key === key)) throw new AppError(400, 'VALIDATION_ERROR', `模板未声明环境变量 ${key}。`);
    }
    const env: Record<string, string> = {};
    for (const field of manifest.env) {
      let value: string | undefined = supplied[field.key];
      if (value === undefined) value = field.default;
      if (value === undefined || value === '') {
        if (field.required) throw new AppError(400, 'VALIDATION_ERROR', `请填写必填项：${field.label}（${field.key}）。`);
        continue;
      }
      if (value.includes('\0')) throw new AppError(400, 'VALIDATION_ERROR', `${field.label} 包含非法字符。`);
      if (field.type === 'select' && !field.options?.some((option) => option.value === value)) throw new AppError(400, 'VALIDATION_ERROR', `${field.label} 的取值不在允许列表中。`);
      if (field.type === 'number' && (value.length > 32 || !/^-?\d+(?:\.\d+)?$/.test(value))) throw new AppError(400, 'VALIDATION_ERROR', `${field.label} 必须是数字。`);
      if (field.type === 'boolean' && !['true', 'false'].includes(value)) throw new AppError(400, 'VALIDATION_ERROR', `${field.label} 必须为 true 或 false。`);
      env[field.key] = field.type === 'password' ? value : value.slice(0, 256);
    }
    for (const key of Object.keys(body.ports ?? {})) {
      if (!manifest.ports.some((port) => port.name === key)) throw new AppError(400, 'VALIDATION_ERROR', `模板未声明端口 ${key}。`);
    }
    const ports = manifest.ports.map((port) => ({ ...port, hostPort: body.ports?.[port.name] ?? port.hostPort }));
    const bindings = new Set<string>();
    for (const port of ports) {
      const binding = `${port.protocol}:${port.hostPort}`;
      if (bindings.has(binding)) throw new AppError(400, 'APP_PORT_CONFLICT', `同一应用的多个端口不能同时绑定主机 ${port.hostPort}/${port.protocol}。`);
      bindings.add(binding);
    }
    return { manifest, instanceName: body.instanceName, env, ports, bindIp };
  }

  async install(input: unknown): Promise<InstalledApp> {
    return this.mutex.exclusive(() => this.installUnlocked(input));
  }

  private async installUnlocked(input: unknown): Promise<InstalledApp> {
    const { manifest, instanceName, env, ports, bindIp } = this.validateInstall(input);
    const snapshot = await this.backend.snapshot();
    if (!snapshot.engine.available) throw new AppError(503, 'CONTAINER_ENGINE_UNAVAILABLE', '容器引擎当前不可用，无法安装应用。');
    const containerName = `vantage-${instanceName}`;
    if (snapshot.containers.some((container) => container.labels['vantage.instance'] === instanceName || container.name === containerName)) {
      throw new AppError(409, 'APP_INSTANCE_EXISTS', `实例标识 ${instanceName} 已被使用，请换一个名称。`);
    }
    if (snapshot.containers.some((container) => container.state === 'removing')) throw new AppError(409, 'CONTAINER_BUSY', '有容器正在移除，请稍后重试。');
    for (const port of ports) {
      const conflict = snapshot.containers.find((container) => container.ports.some((existing) => existing.hostPort === port.hostPort && existing.protocol === port.protocol));
      if (conflict) throw new AppError(409, 'APP_PORT_CONFLICT', `主机端口 ${port.hostPort}/${port.protocol} 已被容器 ${conflict.name} 占用（即使已停止也会保留端口映射）。`);
    }
    const volumeBindings: { name: string; mountPath: string }[] = [];
    const volumeLabels: Record<string, string> = {};
    for (const volume of manifest.volumes) {
      const name = `vantage-${instanceName}-${volume.name}`;
      if (!NETWORK_NAME.test(name)) throw new AppError(400, 'VALIDATION_ERROR', `存储卷名称 ${name} 超过 Docker/Podman 命名长度限制，请缩短实例标识。`);
      volumeBindings.push({ name, mountPath: volume.containerPath });
      volumeLabels[`vantage.volume.${volume.name}`] = name;
    }
    const secretKeys = manifest.env.filter((field) => field.type === 'password' && env[field.key] !== undefined).map((field) => field.key);
    const labels: Record<string, string> = {
      'vantage.managed': 'true',
      'vantage.app': manifest.id,
      'vantage.instance': instanceName,
      'vantage.version': manifest.version,
      'vantage.displayName': manifest.name,
      'vantage.secretKeys': secretKeys.join(','),
      'vantage.volumes': volumeBindings.map((volume) => volume.name).join(','),
      ...volumeLabels,
    };
    for (const field of manifest.env) {
      if (env[field.key] !== undefined && field.type !== 'password') labels[`vantage.setting.${field.key}`] = encodeURIComponent(env[field.key]).slice(0, 1024);
    }
    for (const port of ports) labels[`vantage.port.${port.name}`] = String(port.hostPort);
    const spec: ContainerSpec = {
      name: containerName, image: manifest.image, env, labels, command: manifest.command,
      ports: ports.map((port) => ({ name: port.name, hostPort: port.hostPort, containerPort: port.containerPort, protocol: port.protocol, hostIp: bindIp })),
      volumes: volumeBindings,
    };
    const created = await this.backend.createAndStart(spec);
    const state = await this.installedState();
    const app = state.apps.find((item) => item.containerId === created.id || item.id === instanceName);
    if (!app) throw new AppError(502, 'APP_STATE_MISMATCH', '容器已创建，但未能在引擎状态中找到它，请刷新容器列表。');
    return app;
  }

  private async requireInstalled(id: string): Promise<InstalledApp> {
    if (!/^[a-z][a-z0-9-]{0,23}$/.test(id)) throw new AppError(404, 'APP_NOT_FOUND', '应用实例不存在。');
    const { apps } = await this.installedState();
    const app = apps.find((item) => item.id === id);
    if (!app) throw new AppError(404, 'APP_NOT_FOUND', '应用实例不存在。');
    return app;
  }

  async appAction(id: string, action: 'start' | 'stop' | 'restart'): Promise<InstalledApp> {
    return this.mutex.exclusive(() => this.appActionUnlocked(id, action));
  }

  private async appActionUnlocked(id: string, action: 'start' | 'stop' | 'restart'): Promise<InstalledApp> {
    const app = await this.requireInstalled(id);
    await this.backend[action](app.containerId);
    return this.requireInstalled(id);
  }

  /** Engine `v=1` only drops anonymous volumes, so app-owned named volumes are removed explicitly after the container. */
  private async removeNamedVolumes(names: string[]): Promise<void> {
    if (names.length === 0) return;
    const snapshot = await this.backend.snapshot();
    for (const name of names) {
      if (!snapshot.volumes.some((volume) => volume.name === name)) continue;
      try {
        await this.backend.removeVolume(name);
      } catch (error) {
        if (error instanceof AppError && error.status === 404) continue;
        if (error instanceof AppError && error.status === 409) continue;
        throw error;
      }
    }
  }

  async uninstall(id: string, removeVolumes: boolean): Promise<{ removed: InstalledApp; volumesRemoved: boolean }> {
    return this.mutex.exclusive(() => this.uninstallUnlocked(id, removeVolumes));
  }

  private async uninstallUnlocked(id: string, removeVolumes: boolean): Promise<{ removed: InstalledApp; volumesRemoved: boolean }> {
    const app = await this.requireInstalled(id);
    await this.removeBackendContainer(app.containerId, removeVolumes);
    if (removeVolumes) await this.removeNamedVolumes(app.volumes.map((volume) => volume.name));
    return { removed: app, volumesRemoved: removeVolumes };
  }

  async logs(reference: string, tail = 200): Promise<ContainerLogs> {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(reference)) throw new AppError(400, 'VALIDATION_ERROR', '容器引用格式无效。');
    return this.backend.logs(reference, tail);
  }

  async containerAction(reference: string, action: 'start' | 'stop' | 'restart'): Promise<DockerContainer> {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(reference)) throw new AppError(400, 'VALIDATION_ERROR', '容器引用格式无效。');
    return this.backend[action](reference);
  }

  async removeContainer(reference: string, removeVolumes: boolean): Promise<{ id: string; name: string }> {
    return this.mutex.exclusive(() => this.removeContainerUnlocked(reference, removeVolumes));
  }

  private async removeContainerUnlocked(reference: string, removeVolumes: boolean): Promise<{ id: string; name: string }> {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(reference)) throw new AppError(400, 'VALIDATION_ERROR', '容器引用格式无效。');
    const snapshot = await this.backend.snapshot();
    const container = snapshot.containers.find((item) => item.id === reference || item.name === reference);
    const ownedVolumes = container?.labels['vantage.managed'] === 'true' ? (container.labels['vantage.volumes'] ?? '').split(',').filter(Boolean) : [];
    const removed = await this.removeBackendContainer(reference, removeVolumes);
    if (removeVolumes) await this.removeNamedVolumes(ownedVolumes);
    return removed;
  }

  private async removeBackendContainer(reference: string, removeVolumes: boolean): Promise<{ id: string; name: string }> {
    const snapshot = await this.backend.snapshot();
    const container = snapshot.containers.find((item) => item.id === reference || item.name === reference);
    // Real Podman/Docker refuse to delete a running container unless it is stopped first.
    if (container && (container.state === 'running' || container.state === 'restarting' || container.state === 'paused')) {
      await this.backend.stop(container.id);
    }
    return this.backend.removeContainer(reference, removeVolumes);
  }

  async removeImage(reference: string): Promise<{ id: string; tags: string[] }> {
    if (!/^[A-Za-z0-9_.:/@-]{1,256}$/.test(reference)) throw new AppError(400, 'VALIDATION_ERROR', '镜像引用格式无效。');
    return this.backend.removeImage(reference);
  }

  async pruneImages(): Promise<{ removed: number; reclaimedBytes: number }> {
    return this.backend.pruneImages();
  }

  async createNetwork(input: unknown): Promise<DockerNetwork> {
    const body = parseInput(networkSchema, input);
    let subnet: string | undefined;
    let gateway: string | undefined;
    if (body.subnet) {
      const normalized = normalizeIpv4Cidr(body.subnet);
      subnet = normalized.subnet;
    }
    if (body.gateway) {
      if (!subnet) throw new AppError(400, 'VALIDATION_ERROR', '指定网关时必须同时指定子网。');
      gateway = normalizeGateway(body.gateway, subnet);
    }
    return this.backend.createNetwork({ name: body.name, subnet, gateway, internal: body.internal ?? false });
  }

  async removeNetwork(reference: string): Promise<{ id: string; name: string }> {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(reference)) throw new AppError(400, 'VALIDATION_ERROR', '网络引用格式无效。');
    return this.backend.removeNetwork(reference);
  }

  async createVolume(input: unknown): Promise<DockerVolume> {
    const body = parseInput(volumeSchema, input);
    return this.backend.createVolume(body.name);
  }

  async removeVolume(name: string): Promise<{ name: string }> {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/.test(name)) throw new AppError(400, 'VALIDATION_ERROR', '存储卷名称格式无效。');
    return this.backend.removeVolume(name);
  }
}

export { shortId };
