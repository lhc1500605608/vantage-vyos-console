import { randomBytes } from 'node:crypto';
import type {
  ContainerLogs,
  ContainerState,
  DockerContainer,
  DockerEngineInfo,
  DockerImage,
  DockerNetwork,
  DockerVolume,
  OperatingMode,
} from '../../shared/types';
import { AppError } from '../errors';
import { getKv, setKv, type Db } from '../db';
import type { ContainerSpec, DockerBackend, DockerSnapshot, NetworkSpec } from './backend';

const STATE_KEY = 'docker.state.v1';
const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

interface StoredContainer extends DockerContainer {
  logs: string[];
  healthcheckConfigured: boolean;
}

interface StoredState {
  version: 1;
  containers: StoredContainer[];
  images: DockerImage[];
  networks: DockerNetwork[];
  volumes: DockerVolume[];
}

function hashText(text: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function idFor(seed: string): string {
  return hashText(seed).toString(16).padStart(8, '0').repeat(8);
}

function seedState(now = Date.now()): StoredState {
  const baseImages: [string, number][] = [
    ['adguard/adguardhome:latest', 180 * MIB],
    ['jc21/nginx-proxy-manager:latest', 1.1 * GIB],
    ['louislam/uptime-kuma:1', 460 * MIB],
    ['ghcr.io/home-assistant/home-assistant:stable', 1.45 * GIB],
    ['filebrowser/filebrowser:latest', 96 * MIB],
    ['syncthing/syncthing:latest', 88 * MIB],
    ['ghcr.io/tailscale/tailscale:stable', 92 * MIB],
    ['henrygd/beszel:latest', 48 * MIB],
    ['cloudflare/cloudflared:latest', 64 * MIB],
    ['jeessy/ddns-go:latest', 36 * MIB],
    ['gdy666/lucky:latest', 42 * MIB],
    ['openspeedtest/latest:latest', 58 * MIB],
    ['vaultwarden/server:latest', 240 * MIB],
  ];
  const images: DockerImage[] = baseImages.map(([tag, size], index) => ({
    id: `sha256:${idFor(`image:${tag}`)}`,
    repoTags: [tag],
    sizeBytes: Math.round(size),
    createdAt: now - (18 - index) * 86_400_000,
    containers: 0,
    dangling: false,
  }));
  const appContainers: {
    id: string;
    name: string;
    app: string;
    instance: string;
    image: string;
    state: ContainerState;
    ports: StoredContainer['ports'];
    cpu: number | null;
    memory: number | null;
    created: number;
    ageLabel: string;
  }[] = [
    {
      id: idFor('vantage-adguard'), name: 'vantage-adguard', app: 'adguard-home', instance: 'adguard', image: 'adguard/adguardhome:latest', state: 'running',
      ports: [
        { name: 'web', hostPort: 8081, containerPort: 3000, protocol: 'tcp', hostIp: '0.0.0.0' },
        { name: 'dns-udp', hostPort: 5353, containerPort: 53, protocol: 'udp', hostIp: '0.0.0.0' },
        { name: 'dns-tcp', hostPort: 5354, containerPort: 53, protocol: 'tcp', hostIp: '0.0.0.0' },
      ],
      cpu: 1.84, memory: 96 * MIB, created: now - 18 * 86_400_000, ageLabel: '运行 18 天',
    },
    {
      id: idFor('vantage-uptime'), name: 'vantage-uptime', app: 'uptime-kuma', instance: 'uptime', image: 'louislam/uptime-kuma:1', state: 'running',
      ports: [{ name: 'web', hostPort: 3001, containerPort: 3001, protocol: 'tcp', hostIp: '0.0.0.0' }],
      cpu: 0.42, memory: 142 * MIB, created: now - 9 * 86_400_000, ageLabel: '运行 9 天',
    },
    {
      id: idFor('vantage-npm'), name: 'vantage-nginx-proxy', app: 'nginx-proxy-manager', instance: 'nginx-proxy', image: 'jc21/nginx-proxy-manager:latest', state: 'exited',
      ports: [
        { name: 'web', hostPort: 8181, containerPort: 81, protocol: 'tcp', hostIp: '0.0.0.0' },
        { name: 'http', hostPort: 8088, containerPort: 80, protocol: 'tcp', hostIp: '0.0.0.0' },
        { name: 'https', hostPort: 8443, containerPort: 443, protocol: 'tcp', hostIp: '0.0.0.0' },
      ],
      cpu: null, memory: null, created: now - 4 * 86_400_000, ageLabel: '已停止',
    },
  ];
  const labelsFor = (app: string, instance: string, seed: Record<string, string>) => ({
    'vantage.managed': 'true', 'vantage.app': app, 'vantage.instance': instance, 'vantage.version': '1.0.0', ...seed,
  });
  const containers: StoredContainer[] = appContainers.map((item) => ({
    id: item.id,
    name: item.name,
    image: item.image,
    command: `/init · ${item.app}`,
    state: item.state,
    healthcheckConfigured: true,
    health: item.state === 'running' ? 'healthy' : 'none',
    statusText: item.ageLabel,
    createdAt: item.created,
    writableBytes: item.state === 'running' ? Math.round((3 + (hashText(item.name) % 48)) * MIB) : 0,
    startedAt: item.state === 'running' ? now - (now - item.created) : null,
    ports: item.ports,
    labels: labelsFor(item.app, item.instance, {
      'vantage.setting.TZ': 'Asia%2FShanghai',
      ...(item.app === 'adguard-home' ? { 'vantage.volume.work': 'vantage-adguard-work', 'vantage.volume.conf': 'vantage-adguard-conf', 'vantage.volumes': 'vantage-adguard-work,vantage-adguard-conf' } : {}),
      ...(item.app === 'uptime-kuma' ? { 'vantage.volume.data': 'vantage-uptime-data', 'vantage.volumes': 'vantage-uptime-data' } : {}),
      ...(item.app === 'nginx-proxy-manager' ? { 'vantage.volume.data': 'vantage-npm-data', 'vantage.volume.letsencrypt': 'vantage-npm-letsencrypt', 'vantage.volumes': 'vantage-npm-data,vantage-npm-letsencrypt' } : {}),
    }),
    appId: item.instance,
    cpuPercent: item.cpu,
    memoryBytes: item.memory,
    memoryLimitBytes: 2 * GIB,
    restartCount: item.state === 'running' ? 0 : 1,
    logs: demoLogLines(item.name, item.app, item.state, item.image),
  }));
  const volumes: DockerVolume[] = [
    ['vantage-adguard-work', 260 * MIB], ['vantage-adguard-conf', 1.4 * MIB], ['vantage-uptime-data', 18 * MIB],
    ['vantage-npm-data', 42 * MIB], ['vantage-npm-letsencrypt', 0.3 * MIB], ['old-config-backup', 12 * MIB],
  ].map(([name, size], index) => ({
    name: String(name), driver: 'local', mountpoint: `/var/lib/docker/volumes/${name}/_data`, createdAt: now - (index + 2) * 3_600_000,
    labels: {}, inUse: false, sizeBytes: Math.round(Number(size)),
  }));
  const networks: DockerNetwork[] = [
    { id: 'bridge', name: 'bridge', driver: 'bridge', scope: 'local', subnet: '172.17.0.0/16', gateway: '172.17.0.1', internal: false, containers: [], createdAt: 0, builtin: true },
    { id: 'host', name: 'host', driver: 'host', scope: 'local', subnet: null, gateway: null, internal: false, containers: [], createdAt: 0, builtin: true },
    { id: 'none', name: 'none', driver: 'null', scope: 'local', subnet: null, gateway: null, internal: true, containers: [], createdAt: 0, builtin: true },
    { id: idFor('network:vantage-apps'), name: 'vantage-apps', driver: 'bridge', scope: 'local', subnet: '172.28.0.0/16', gateway: '172.28.0.1', internal: false, containers: containers.map((item) => item.name), createdAt: now - 18 * 86_400_000, builtin: false },
  ];
  return { version: 1, containers, images, networks, volumes };
}

function demoLogLines(name: string, app: string, state: ContainerState, image: string): string[] {
  const lines = [
    `[vantage-demo] simulated container ${name} (${image})`,
    `[vantage-demo] app=${app} · 此容器运行于演示 Docker 引擎，不占用真实端口或磁盘`,
    `[info] configuration loaded · timezone=Asia/Shanghai`,
    `[info] network attached: vantage-apps (172.28.0.0/16)`,
    `[info] volume mounts ready`,
  ];
  if (state === 'running') {
    lines.push('[info] health probe passed', '[info] http service listening', '[info] background worker started', '[info] metrics snapshot refreshed');
  } else {
    lines.push('[warn] service stopped by administrator', '[info] waiting for start signal');
  }
  return lines;
}

/** Stateful Docker simulator. It never contacts a real daemon, publishes ports or persists environment secrets. */
export class DemoDockerBackend implements DockerBackend {
  readonly simulated = true;
  private state: StoredState;

  constructor(private readonly db: Db) {
    this.state = this.load();
  }

  private load(): StoredState {
    const raw = getKv(this.db, STATE_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as StoredState;
        if (parsed.version === 1 && Array.isArray(parsed.containers) && Array.isArray(parsed.images) && Array.isArray(parsed.networks) && Array.isArray(parsed.volumes)) return parsed;
      } catch {
        // Fall through to a clean simulated engine if persisted scratch state is unreadable.
      }
    }
    const seeded = seedState();
    setKv(this.db, STATE_KEY, JSON.stringify(seeded));
    return seeded;
  }

  private save(): void {
    setKv(this.db, STATE_KEY, JSON.stringify(this.state));
  }

  private engine(): DockerEngineInfo {
    const running = this.state.containers.filter((item) => item.state === 'running').length;
    return {
      available: true, simulated: true, engine: 'simulated', endpoint: 'demo://simulated-podman', version: '5.4.2-simulated', apiVersion: '1.41',
      os: 'linux', architecture: process.arch === 'arm64' ? 'arm64' : 'amd64', cpus: 8, memoryBytes: 8 * GIB, storageDriver: 'overlay2 (simulated)',
      containersRunning: running, containersStopped: this.state.containers.length - running, images: this.state.images.length, error: null,
    };
  }

  private volumeInUse(name: string): boolean {
    return this.state.containers.some((container) => {
      if (container.state === 'dead') return false;
      if (container.labels['vantage.volumes']?.split(',').includes(name)) return true;
      const prefix = `vantage-${container.appId ?? 'app'}-`;
      return container.labels['vantage.volumes'] ? false : name.startsWith(prefix);
    });
  }

  async snapshot(): Promise<DockerSnapshot> {
    const containers = this.state.containers.map(({ logs: _logs, healthcheckConfigured: _hc, ...container }) => ({
      ...container,
      ports: container.ports.map((port) => ({ ...port })),
      labels: { ...container.labels },
    }));
    const images = this.state.images.map((image) => ({
      ...image,
      repoTags: [...image.repoTags],
      containers: this.state.containers.filter((container) => container.image === image.repoTags[0]).length,
    }));
    const networks = this.state.networks.map((network) => ({ ...network, containers: [...network.containers] }));
    const volumes = this.state.volumes.map((volume) => ({ ...volume, labels: { ...volume.labels }, inUse: this.volumeInUse(volume.name) }));
    return { engine: this.engine(), containers: containers.map((container) => ({ ...container, appId: container.labels['vantage.instance'] ?? null })), images, networks, volumes };
  }

  private find(reference: string): StoredContainer {
    const match = this.state.containers.find((item) => item.id === reference || item.name === reference)
      ?? this.state.containers.find((item) => reference.length >= 4 && item.id.startsWith(reference));
    if (!match) throw new AppError(404, 'DOCKER_NOT_FOUND', '找不到指定的 Docker 容器。');
    return match;
  }

  private refreshState(container: StoredContainer): void {
    const delay = Date.now() - container.createdAt;
    const hours = Math.floor(delay / 3_600_000);
    if (container.state === 'running') {
      container.health = container.healthcheckConfigured ? 'healthy' : 'none';
      container.statusText = hours >= 24 ? `运行 ${Math.floor(hours / 24)} 天` : hours >= 1 ? `运行 ${hours} 小时` : '运行中';
      container.cpuPercent = container.cpuPercent && container.cpuPercent > 0 ? container.cpuPercent : Number((0.15 + (hashText(container.name) % 180) / 100).toFixed(2));
      container.memoryBytes = container.memoryBytes && container.memoryBytes > 0 ? container.memoryBytes : Math.round((48 + (hashText(container.id) % 120)) * MIB);
    } else {
      container.cpuPercent = null;
      container.memoryBytes = null;
      container.health = 'none';
      container.writableBytes = container.writableBytes ?? 0;
      container.statusText = container.state === 'paused' ? '已暂停' : '已停止';
    }
  }

  async pullImage(reference: string, onProgress?: (progress: import('../../shared/types').ImagePullProgress) => void): Promise<import('./backend').ImagePullResult> {
    const [repo, tag = 'latest'] = reference.includes('@') ? [reference, 'digest'] : [reference.slice(0, reference.lastIndexOf(':') > reference.lastIndexOf('/') ? reference.lastIndexOf(':') : reference.length), reference.slice(reference.lastIndexOf(':') > reference.lastIndexOf('/') ? reference.lastIndexOf(':') + 1 : reference.length)];
    const fullTag = tag === 'latest' && !reference.slice(repo.length).startsWith(':') ? `${repo}:latest` : reference;
    const existing = this.state.images.find((image) => image.repoTags.includes(reference) || image.repoTags.includes(fullTag));
    const total = existing?.sizeBytes ?? Math.round((128 + (hashText(reference) % 780)) * MIB);
    const layers = [0.08, 0.31, 0.57, 0.83, 1];
    for (const ratio of layers) {
      onProgress?.({ status: ratio < 1 ? (existing ? '检查镜像层（模拟）' : '下载镜像层（模拟）') : '镜像已就绪（模拟）', current: Math.round(total * ratio), total, percent: Math.round(ratio * 100) });
      await new Promise((resolve) => setTimeout(resolve, 65));
    }
    let image = existing;
    if (!image) {
      image = { id: `sha256:${idFor(`image:${reference}`)}`, repoTags: [fullTag], sizeBytes: total, createdAt: Date.now(), containers: 0, dangling: false };
      this.state.images.push(image);
      this.save();
    }
    return { reference: fullTag, imageId: image.id, tags: [...image.repoTags], sizeBytes: image.sizeBytes };
  }

  async logs(reference: string, tail: number): Promise<ContainerLogs> {
    const container = this.find(reference);
    const all = container.logs.length > 0 ? container.logs : demoLogLines(container.name, container.labels['vantage.app'] ?? 'app', container.state, container.image);
    return { containerId: container.id, name: container.name, lines: all.slice(-tail), tail, truncated: all.length > tail, simulated: true };
  }

  async createAndStart(spec: ContainerSpec): Promise<DockerContainer> {
    if (this.state.containers.some((item) => item.name === spec.name)) throw new AppError(409, 'DOCKER_CONFLICT', `容器名称 ${spec.name} 已存在。`);
    for (const port of spec.ports) {
      const conflict = this.state.containers.find((item) => item.state === 'running' && item.ports.some((existing) => existing.hostPort === port.hostPort && existing.protocol === port.protocol));
      if (conflict) throw new AppError(409, 'DOCKER_PORT_CONFLICT', `主机端口 ${port.hostPort}/${port.protocol} 已被容器 ${conflict.name} 使用。`);
    }
    if (!this.state.images.some((image) => image.repoTags.includes(spec.image))) {
      const tag = spec.image;
      this.state.images.push({ id: `sha256:${idFor(`image:${tag}`)}`, repoTags: [tag], sizeBytes: 320 * MIB, createdAt: Date.now(), containers: 0, dangling: false });
    }
    const now = Date.now();
    const id = randomBytes(32).toString('hex');
    // Deliberately do not persist spec.env: secrets supplied at install time exist only in memory during this call.
    const app = spec.labels['vantage.app'] ?? 'app';
    const container: StoredContainer = {
      id, name: spec.name, image: spec.image, command: spec.command?.join(' ') || spec.entrypoint?.join(' ') || `/init · ${app}`, state: 'running', healthcheckConfigured: Boolean(spec.healthcheck), health: spec.healthcheck ? 'healthy' : 'none', statusText: '运行中', createdAt: now, startedAt: now,
      writableBytes: Math.round((2 + (hashText(spec.name) % 30)) * MIB),
      ports: spec.ports.map((port) => ({ ...port, hostIp: port.hostIp || '0.0.0.0' })), labels: { ...spec.labels }, appId: spec.labels['vantage.instance'] ?? null,
      cpuPercent: Number((0.2 + (hashText(spec.name) % 160) / 100).toFixed(2)), memoryBytes: Math.round((52 + (hashText(id) % 110)) * MIB), memoryLimitBytes: 2 * GIB, restartCount: 0,
      logs: demoLogLines(spec.name, app, 'running', spec.image),
    };
    for (const volume of spec.volumes) {
      if (!this.state.volumes.some((item) => item.name === volume.name)) {
        this.state.volumes.push({ name: volume.name, driver: 'local', mountpoint: `/var/lib/docker/volumes/${volume.name}/_data`, createdAt: now, labels: { 'vantage.managed': 'true' }, inUse: true, sizeBytes: 24 * MIB });
      }
    }
    this.state.containers.push(container);
    const networkNames = spec.networks?.length ? spec.networks : ['vantage-apps'];
    for (const networkName of networkNames) {
      const network = this.state.networks.find((item) => item.name === networkName);
      if (network && !network.containers.includes(spec.name)) network.containers.push(spec.name);
    }
    this.save();
    const { logs: _logs, healthcheckConfigured: _hc, ...clean } = container;
    return clean;
  }

  async start(reference: string): Promise<DockerContainer> {
    const container = this.find(reference);
    if (container.state === 'running') return this.clean(container);
    container.state = 'running';
    container.startedAt = Date.now();
    container.health = container.healthcheckConfigured ? 'healthy' : 'none';
    container.logs.push(`[info] container started at ${new Date().toISOString()}`, '[info] http service listening');
    this.refreshState(container);
    this.save();
    return this.clean(container);
  }

  async stop(reference: string): Promise<DockerContainer> {
    const container = this.find(reference);
    if (container.state !== 'running') return this.clean(container);
    container.state = 'exited';
    container.logs.push(`[info] graceful stop requested`, '[info] service stopped');
    this.refreshState(container);
    this.save();
    return this.clean(container);
  }

  async restart(reference: string): Promise<DockerContainer> {
    const container = this.find(reference);
    container.state = 'running';
    container.startedAt = Date.now();
    container.restartCount = (container.restartCount ?? 0) + 1;
    container.health = container.healthcheckConfigured ? 'healthy' : 'none';
    container.logs.push(`[info] container restarted at ${new Date().toISOString()}`, '[info] http service listening');
    this.refreshState(container);
    this.save();
    return this.clean(container);
  }

  private clean(container: StoredContainer): DockerContainer {
    const { logs: _logs, ...rest } = container;
    return { ...rest, ports: rest.ports.map((port) => ({ ...port })), labels: { ...rest.labels } };
  }

  async removeContainer(reference: string, removeVolumes: boolean): Promise<{ id: string; name: string }> {
    const container = this.find(reference);
    this.state.containers = this.state.containers.filter((item) => item.id !== container.id);
    for (const network of this.state.networks) network.containers = network.containers.filter((name) => name !== container.name);
    if (removeVolumes) {
      const prefixes = new Set<string>([`vantage-${container.name.replace(/^vantage-/, '')}-`]);
      for (const volume of container.labels['vantage.volumes']?.split(',') ?? []) prefixes.add(volume);
      this.state.volumes = this.state.volumes.filter((volume) => ![...prefixes].some((item) => item && (item.endsWith('-') ? volume.name.startsWith(item) : volume.name === item)));
    }
    this.save();
    return { id: container.id, name: container.name };
  }

  async removeImage(reference: string): Promise<{ id: string; tags: string[] }> {
    const image = this.state.images.find((item) => item.id === reference || item.repoTags.includes(reference));
    if (!image) throw new AppError(404, 'DOCKER_NOT_FOUND', '找不到指定的 Docker 镜像。');
    if (this.state.containers.some((container) => container.image === image.repoTags[0])) throw new AppError(409, 'DOCKER_IMAGE_IN_USE', '镜像仍被容器使用，无法删除。');
    this.state.images = this.state.images.filter((item) => item.id !== image.id);
    this.save();
    return { id: image.id, tags: image.repoTags };
  }

  async pruneImages(): Promise<{ removed: number; reclaimedBytes: number }> {
    const unused = this.state.images.filter((image) => image.dangling && !this.state.containers.some((container) => container.image === image.repoTags[0]));
    this.state.images = this.state.images.filter((image) => !unused.includes(image));
    this.save();
    return { removed: unused.length, reclaimedBytes: unused.reduce((sum, image) => sum + image.sizeBytes, 0) };
  }

  async createNetwork(spec: NetworkSpec): Promise<DockerNetwork> {
    if (this.state.networks.some((item) => item.name === spec.name)) throw new AppError(409, 'DOCKER_CONFLICT', `网络名称 ${spec.name} 已存在。`);
    const number = 30 + this.state.networks.filter((item) => !item.builtin).length;
    if (number > 254) throw new AppError(409, 'DOCKER_LIMIT', '演示网络地址池已用尽。');
    const network: DockerNetwork = {
      id: randomBytes(16).toString('hex'), name: spec.name, driver: 'bridge', scope: 'local', subnet: spec.subnet ?? `172.${number}.0.0/24`, gateway: spec.gateway ?? `172.${number}.0.1`,
      internal: spec.internal, containers: [], createdAt: Date.now(), builtin: false,
    };
    this.state.networks.push(network);
    this.save();
    return { ...network, containers: [] };
  }

  async removeNetwork(reference: string): Promise<{ id: string; name: string }> {
    const network = this.state.networks.find((item) => item.id === reference || item.name === reference);
    if (!network) throw new AppError(404, 'DOCKER_NOT_FOUND', '找不到指定的 Docker 网络。');
    if (network.builtin) throw new AppError(409, 'DOCKER_NETWORK_BUILTIN', 'Docker 内置网络不能删除。');
    if (network.containers.length > 0) throw new AppError(409, 'DOCKER_NETWORK_IN_USE', '仍有容器连接到该网络，不能删除。');
    this.state.networks = this.state.networks.filter((item) => item.id !== network.id);
    this.save();
    return { id: network.id, name: network.name };
  }

  async createVolume(name: string): Promise<DockerVolume> {
    if (this.state.volumes.some((item) => item.name === name)) throw new AppError(409, 'DOCKER_CONFLICT', `存储卷 ${name} 已存在。`);
    const volume: DockerVolume = { name, driver: 'local', mountpoint: `/var/lib/docker/volumes/${name}/_data`, createdAt: Date.now(), labels: {}, inUse: false, sizeBytes: Math.round((2 + (hashText(name) % 18)) * MIB) };
    this.state.volumes.push(volume);
    this.save();
    return { ...volume, labels: {} };
  }

  async removeVolume(name: string): Promise<{ name: string }> {
    const volume = this.state.volumes.find((item) => item.name === name);
    if (!volume) throw new AppError(404, 'DOCKER_NOT_FOUND', '找不到指定的 Docker 存储卷。');
    if (this.volumeInUse(name)) throw new AppError(409, 'DOCKER_VOLUME_IN_USE', '存储卷正在被容器使用，不能删除。');
    this.state.volumes = this.state.volumes.filter((item) => item.name !== name);
    this.save();
    return { name };
  }
}

export const DEMO_DOCKER_MODE: OperatingMode = 'demo';
