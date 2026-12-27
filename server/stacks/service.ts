import { z } from 'zod';
import type { ComposeServiceStatus, ComposeStack, ComposeStackData, ComposeStackStatus, ComposeValidationResult } from '../../shared/types';
import { decryptSecret, encryptSecret, isEncryptedSecret, parseDataKey, type DataKey } from '../data-crypto';
import { getKv, secureDatabaseFiles, setKv, type Db } from '../db';
import type { ContainerSpec, DockerBackend, DockerSnapshot } from '../docker/backend';
import { AppError, errorMessage } from '../errors';
import type { AppConfig } from '../config';
import { AsyncMutex } from '../mutex';
import { SECRET_NAME_PATTERN, SecretVault } from '../secret-vault';
import { composeSummary, parseComposeYaml, type ComposeService, type ParsedCompose } from './compose';

const STACKS_KEY = 'container.stacks.v1';
const STACK_NAME = /^[a-z][a-z0-9-]{1,19}$/;
const SAMPLE_PLACEHOLDERS = ['change-this-database-password', 'change-this-redis-password'] as const;
const VALID_REFERENCE_SCAN = /\$\{SECRET:([a-z][a-z0-9_]{1,63})\}/g;

export interface StoredStack {
  name: string;
  description: string;
  composeYaml: string;
  createdAt: number;
  updatedAt: number;
  lastError: string | null;
}

const deploySchema = z.object({ name: z.string().max(40), description: z.string().trim().max(160).optional(), composeYaml: z.string().max(131_072) }).strict();
const redeploySchema = z.object({ description: z.string().trim().max(160).optional(), composeYaml: z.string().max(131_072) }).strict();
const downSchema = z.object({ removeVolumes: z.boolean().optional() }).strict();

function actualNetwork(stack: string, network: string): string {
  return `vantage-stack-${stack}-${network}`;
}
function actualVolume(stack: string, volume: string): string {
  return `vantage-stack-${stack}-${volume}`;
}
function containerName(stack: string, service: string): string {
  return `vantage-stack-${stack}-${service}`;
}
function errorText(error: unknown): string {
  return errorMessage(error).slice(0, 240);
}

interface EnvironmentOwner {
  name: string;
  environment: Record<string, string>;
}

function invalidValidation(error: string): ComposeValidationResult {
  return { valid: false, name: null, services: [], networks: [], volumes: [], warnings: [], secretRefs: [], error };
}

function assertNoSamplePlaceholders(services: readonly EnvironmentOwner[], source: 'raw' | 'resolved'): void {
  const affected: string[] = [];
  for (const service of services) {
    for (const [key, value] of Object.entries(service.environment)) {
      if (SAMPLE_PLACEHOLDERS.some((placeholder) => value.includes(placeholder))) {
        affected.push(`服务 ${service.name} 的环境变量 ${key}`);
        break;
      }
    }
  }
  if (affected.length === 0) return;
  if (source === 'raw') {
    throw new AppError(400, 'VALIDATION_ERROR', `${affected.join('、')} 仍包含示例占位密码，请先修改为强密码后再部署（不要使用 change-this-database-password 或 change-this-redis-password）。`);
  }
  // Never echo resolved values: a vault secret may itself be the rejected placeholder.
  throw new AppError(400, 'VALIDATION_ERROR', `${affected.join('、')} 经密钥库解析后仍包含示例占位密码，请更换为强密码后再部署。`);
}

/** Native multi-container stack orchestrator over the Podman-compatible backend. Compose is never passed to a host shell. */
export class StacksService {
  private stacks: StoredStack[];
  private readonly mutex = new AsyncMutex();
  private readonly dataKey: DataKey | null;

  constructor(
    private readonly backend: DockerBackend,
    private readonly db: Db,
    private readonly config: AppConfig,
    private readonly vault: SecretVault = new SecretVault(db, config),
  ) {
    this.dataKey = parseDataKey(this.config.vantageDataKey);
    this.stacks = this.load();
  }

  private load(): StoredStack[] {
    const raw = getKv(this.db, STACKS_KEY);
    if (!raw) return [];
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw) as unknown;
    } catch {
      return [];
    }
    if (!Array.isArray(parsed)) return [];
    const stacks: StoredStack[] = [];
    for (const item of parsed) {
      if (item === null || typeof item !== 'object') continue;
      const candidate = item as Partial<StoredStack>;
      if (typeof candidate.name !== 'string' || !STACK_NAME.test(candidate.name)
        || typeof candidate.composeYaml !== 'string' || typeof candidate.createdAt !== 'number'
        || typeof candidate.updatedAt !== 'number') continue;
      // Decryption failures and a missing key must surface as startup errors, never as an empty stack list.
      const composeYaml = isEncryptedSecret(candidate.composeYaml)
        ? decryptSecret(candidate.composeYaml, this.dataKey)
        : candidate.composeYaml;
      stacks.push({
        name: candidate.name,
        description: typeof candidate.description === 'string' ? candidate.description : '',
        composeYaml,
        createdAt: candidate.createdAt,
        updatedAt: candidate.updatedAt,
        lastError: typeof candidate.lastError === 'string' ? candidate.lastError : null,
      });
    }
    return stacks;
  }

  private save(): void {
    const key = this.dataKey;
    const persisted = key
      ? this.stacks.map((stack) => ({ ...stack, composeYaml: encryptSecret(stack.composeYaml, key) }))
      : this.stacks;
    setKv(this.db, STACKS_KEY, JSON.stringify(persisted));
    if (this.config.dbPath !== ':memory:') secureDatabaseFiles(this.config.dbPath);
  }

  private collectReferences(parsed: ParsedCompose): string[] {
    const names = new Set<string>();
    for (const service of parsed.services) {
      for (const value of Object.values(service.environment)) {
        for (const name of this.vault.extractReferences(value)) names.add(name);
      }
    }
    return [...names].sort();
  }

  validate(input: unknown): ComposeValidationResult {
    const body = z.object({ name: z.string().max(40), composeYaml: z.string().max(131_072) }).strict().safeParse(input);
    if (!body.success) return invalidValidation(body.error.issues[0]?.message ?? '校验参数无效。');
    try {
      const parsed = parseComposeYaml(body.data.composeYaml, body.data.name);
      const secretRefs = this.collectReferences(parsed);
      const result = composeSummary(parsed, secretRefs);
      if (secretRefs.length > 0) {
        if (!this.vault.available()) {
          result.warnings.push(`密钥库不可用：未配置有效的 VANTAGE_DATA_KEY，无法解析引用的密钥 ${secretRefs.join('、')}；部署前请配置数据加密密钥并定义这些密钥。`);
        } else {
          for (const name of secretRefs) {
            if (!this.vault.has(name)) result.warnings.push(`引用的密钥 ${name} 尚未在密钥库中定义。`);
          }
        }
      }
      return result;
    } catch (error) {
      if (error instanceof AppError) return invalidValidation(error.message);
      return invalidValidation('Compose 校验失败。');
    }
  }

  /** Resolves `${SECRET:name}` in environment values only. The returned copies are ephemeral and never persisted. */
  private resolveEnvironments(parsed: ParsedCompose): Map<string, Record<string, string>> {
    const resolved = new Map<string, Record<string, string>>();
    for (const service of parsed.services) {
      const environment: Record<string, string> = {};
      for (const [key, value] of Object.entries(service.environment)) {
        const references = this.vault.extractReferences(value);
        environment[key] = references.length > 0 ? this.vault.resolveReferences(value) : value;
      }
      resolved.set(service.name, environment);
    }
    return resolved;
  }

  private resolvedOwners(parsed: ParsedCompose, resolved: Map<string, Record<string, string>>): EnvironmentOwner[] {
    return parsed.services.map((service) => ({ name: service.name, environment: resolved.get(service.name) ?? {} }));
  }

  /** Secret values are only gathered on the error path to scrub backend messages before persistence/throw. */
  private resolvedSecretValues(parsed: ParsedCompose, resolved: Map<string, Record<string, string>>): string[] {
    const values = new Set<string>();
    try {
      for (const service of parsed.services) {
        for (const [key, raw] of Object.entries(service.environment)) {
          if (!raw.includes('${SECRET:')) continue;
          for (const name of this.vault.extractReferences(raw)) {
            values.add(this.vault.resolveReferences(`\${SECRET:${name}}`));
          }
          const full = resolved.get(service.name)?.[key];
          if (full) values.add(full);
        }
      }
    } catch {
      // Resolution already succeeded before creation; never mask the original create failure here.
    }
    return [...values].filter((value) => value.length > 0).sort((left, right) => right.length - left.length);
  }

  private scrubSecretValues(text: string, secrets: readonly string[]): string {
    let result = text;
    for (const secret of secrets) result = result.split(secret).join('<redacted-secret>');
    return result;
  }

  /** Sorted stack names whose stored raw definitions reference the given vault secret. Never returns values. */
  namesUsingSecret(name: string): string[] {
    if (!SECRET_NAME_PATTERN.test(name)) return [];
    return this.secretReferences()[name] ?? [];
  }

  /** Map of vault secret name to sorted stack names, derived only from stored raw Compose definitions. */
  secretReferences(): Record<string, string[]> {
    const bySecret = new Map<string, Set<string>>();
    for (const stored of this.stacks) {
      let parsed: ParsedCompose;
      try {
        parsed = this.parseStored(stored);
      } catch {
        continue;
      }
      const stackRefs = new Set<string>();
      for (const service of parsed.services) {
        for (const value of Object.values(service.environment)) {
          try {
            for (const name of this.vault.extractReferences(value)) stackRefs.add(name);
          } catch {
            // Stored definitions were validated on write; keep legacy/malformed values from hiding valid references.
            for (const match of value.matchAll(VALID_REFERENCE_SCAN)) stackRefs.add(match[1]!);
          }
        }
      }
      for (const name of stackRefs) {
        let stacks = bySecret.get(name);
        if (!stacks) {
          stacks = new Set<string>();
          bySecret.set(name, stacks);
        }
        stacks.add(stored.name);
      }
    }
    const result: Record<string, string[]> = {};
    for (const name of [...bySecret.keys()].sort()) result[name] = [...bySecret.get(name)!].sort();
    return result;
  }

  private requireStored(name: string): StoredStack {
    const stored = this.stacks.find((item) => item.name === name);
    if (!stored) throw new AppError(404, 'STACK_NOT_FOUND', 'Compose 栈不存在。');
    return stored;
  }

  private parseStored(stored: StoredStack): ParsedCompose {
    return parseComposeYaml(stored.composeYaml, stored.name);
  }

  private derive(stored: StoredStack, snapshot: DockerSnapshot): ComposeStack {
    let parsed: ParsedCompose | null = null;
    let parseError: string | null = null;
    try {
      parsed = this.parseStored(stored);
    } catch (error) {
      parseError = errorText(error);
    }
    const services: ComposeServiceStatus[] = (parsed?.services ?? []).map((service) => {
      const name = containerName(stored.name, service.name);
      const container = snapshot.containers.find((item) => item.labels['vantage.stack'] === stored.name && item.labels['vantage.service'] === service.name)
        ?? snapshot.containers.find((item) => item.name === name);
      return {
        name: service.name,
        containerName: name,
        containerId: container?.id ?? null,
        image: service.image,
        state: container?.state ?? 'missing',
        statusText: container?.statusText ?? '容器不存在',
        health: container?.health ?? 'none',
        ports: container?.ports.map((port) => ({ ...port })) ?? service.ports.map((port, index) => ({ name: `port-${index + 1}`, hostPort: port.hostPort, containerPort: port.containerPort, protocol: port.protocol, hostIp: port.hostIp })),
        dependsOn: [...service.dependsOn],
        cpuPercent: container?.cpuPercent ?? null,
        memoryBytes: container?.memoryBytes ?? null,
      };
    });
    const runningCount = services.filter((service) => service.state === 'running').length;
    const totalCount = services.length;
    let status: ComposeStackStatus;
    if (parseError || parseError === null && stored.lastError && runningCount === 0) status = 'failed';
    else if (totalCount === 0) status = 'unknown';
    else if (runningCount === totalCount && services.every((service) => service.health !== 'unhealthy')) status = 'running';
    else if (runningCount === 0 && services.every((service) => ['exited', 'stopped', 'created', 'dead'].includes(service.state))) status = 'stopped';
    else if (runningCount === 0 && services.some((service) => service.state === 'missing')) status = 'failed';
    else status = 'degraded';
    return {
      name: stored.name,
      description: stored.description,
      status,
      services,
      runningCount,
      totalCount,
      networks: parsed?.networks.map((network) => actualNetwork(stored.name, network.name)) ?? [],
      volumes: parsed?.volumes.map((volume) => actualVolume(stored.name, volume)) ?? [],
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
      composeYaml: stored.composeYaml,
      simulated: this.backend.simulated,
      lastError: parseError ?? stored.lastError,
    };
  }

  async list(): Promise<ComposeStackData> {
    const snapshot = await this.backend.snapshot();
    return { mode: this.config.mode, engine: snapshot.engine, stacks: this.stacks.map((stored) => this.derive(stored, snapshot)).sort((a, b) => a.name.localeCompare(b.name)) };
  }

  async get(name: string): Promise<ComposeStack> {
    const stored = this.requireStored(name);
    return this.derive(stored, await this.backend.snapshot());
  }

  private validateAgainstEngine(parsed: ParsedCompose, snapshot: DockerSnapshot, redeploy: boolean): void {
    if (!snapshot.engine.available) throw new AppError(503, 'CONTAINER_ENGINE_UNAVAILABLE', '容器引擎当前不可用，无法部署 Compose 栈。');
    for (const service of parsed.services) {
      const name = containerName(parsed.name, service.name);
      const conflict = snapshot.containers.find((container) => container.name === name || container.labels['vantage.stack'] === parsed.name);
      if (conflict) throw new AppError(409, 'STACK_CONFLICT', `容器名称 ${name} 已被占用。`);
    }
    const seenPorts = new Map<string, string>();
    for (const service of parsed.services) {
      for (const port of service.ports) {
        const key = `${port.protocol}:${port.hostPort}`;
        const localConflict = seenPorts.get(key);
        if (localConflict) throw new AppError(409, 'STACK_PORT_CONFLICT', `栈内主机端口 ${port.hostPort}/${port.protocol} 被 ${localConflict} 与 ${service.name} 重复使用。`);
        seenPorts.set(key, service.name);
        const existing = snapshot.containers.find((container) => container.ports.some((binding) => binding.hostPort === port.hostPort && binding.protocol === port.protocol));
        if (existing) throw new AppError(409, 'STACK_PORT_CONFLICT', `主机端口 ${port.hostPort}/${port.protocol} 已被容器 ${existing.name} 占用（包括停止容器保留的映射）。`);
      }
    }
    for (const network of parsed.networks) {
      const name = actualNetwork(parsed.name, network.name);
      if (snapshot.networks.some((item) => item.name === name) && !redeploy) throw new AppError(409, 'STACK_RESOURCE_CONFLICT', `网络 ${name} 已存在，请先清理同名残留栈。`);
    }
  }

  private serviceSpec(parsed: ParsedCompose, service: ComposeService, environment: Record<string, string>): ContainerSpec {
    const volumeNames = service.volumes.map((volume) => ({ name: actualVolume(parsed.name, volume.source), mountPath: volume.target }));
    return {
      name: containerName(parsed.name, service.name),
      image: service.image,
      env: { ...environment },
      ports: service.ports.map((port, index) => ({ name: `port-${index + 1}`, hostPort: port.hostPort, containerPort: port.containerPort, protocol: port.protocol, hostIp: port.hostIp })),
      volumes: volumeNames,
      labels: {
        ...service.labels,
        'vantage.compose': 'true', 'vantage.stack': parsed.name, 'vantage.service': service.name, 'vantage.restart': service.restart,
        'vantage.volumes': volumeNames.map((volume) => volume.name).join(','),
      },
      command: service.command,
      entrypoint: service.entrypoint,
      networks: service.networks.map((network) => actualNetwork(parsed.name, network)),
      restartPolicy: service.restart,
      healthcheck: service.healthcheck,
    };
  }

  private async cleanupCreated(containerIds: string[], volumeNames: string[], networkNames: string[]): Promise<void> {
    for (const id of [...containerIds].reverse()) {
      try { await this.backend.removeContainer(id, false); } catch { /* best-effort rollback */ }
    }
    for (const volume of [...volumeNames].reverse()) {
      try { await this.backend.removeVolume(volume); } catch { /* volume may be in use or already removed */ }
    }
    for (const network of [...networkNames].reverse()) {
      try { await this.backend.removeNetwork(network); } catch { /* network may still be in use */ }
    }
  }

  private async createResources(stored: StoredStack, parsed: ParsedCompose, resolved: Map<string, Record<string, string>>): Promise<void> {
    const snapshot = await this.backend.snapshot();
    this.validateAgainstEngine(parsed, snapshot, true);
    const createdNetworks: string[] = [];
    const createdVolumes: string[] = [];
    const createdContainers: string[] = [];
    try {
      for (const network of parsed.networks) {
        const name = actualNetwork(stored.name, network.name);
        if (!snapshot.networks.some((item) => item.name === name)) {
          await this.backend.createNetwork({ name, internal: network.internal });
          createdNetworks.push(name);
        }
      }
      for (const volume of parsed.volumes) {
        const name = actualVolume(stored.name, volume);
        if (!snapshot.volumes.some((item) => item.name === name)) {
          await this.backend.createVolume(name);
          createdVolumes.push(name);
        }
      }
      for (const service of parsed.services) {
        const environment = resolved.get(service.name) ?? {};
        const container = await this.backend.createAndStart(this.serviceSpec(parsed, service, environment));
        createdContainers.push(container.id);
      }
    } catch (error) {
      await this.cleanupCreated(createdContainers, createdVolumes, createdNetworks);
      // Backend/engine messages must never persist or return resolved vault values.
      const secrets = this.resolvedSecretValues(parsed, resolved);
      if (error instanceof AppError) {
        const safeMessage = this.scrubSecretValues(error.message, secrets);
        if (safeMessage !== error.message) throw new AppError(error.status, error.code, safeMessage);
        throw error;
      }
      const safeDetail = this.scrubSecretValues(errorMessage(error), secrets).slice(0, 240);
      throw new AppError(502, 'STACK_DEPLOY_FAILED', `Compose 栈部署失败，已回滚本次创建的容器与资源：${safeDetail}`);
    }
  }

  async deploy(input: unknown): Promise<ComposeStack> {
    return this.mutex.exclusive(() => this.deployUnlocked(input));
  }

  private async deployUnlocked(input: unknown): Promise<ComposeStack> {
    const parsedInput = deploySchema.safeParse(input);
    if (!parsedInput.success) throw new AppError(400, 'VALIDATION_ERROR', parsedInput.error.issues[0]?.message ?? '部署参数无效。');
    const { name, description = '', composeYaml } = parsedInput.data;
    if (this.stacks.some((item) => item.name === name)) throw new AppError(409, 'STACK_EXISTS', `Compose 栈 ${name} 已存在；请编辑后重新部署或先下线。`);
    const parsed = parseComposeYaml(composeYaml, name);
    assertNoSamplePlaceholders(parsed.services, 'raw');
    const resolved = this.resolveEnvironments(parsed);
    assertNoSamplePlaceholders(this.resolvedOwners(parsed, resolved), 'resolved');
    const now = Date.now();
    const stored: StoredStack = { name, description, composeYaml, createdAt: now, updatedAt: now, lastError: null };
    try {
      await this.createResources(stored, parsed, resolved);
    } catch (error) {
      stored.lastError = errorText(error);
      if (!this.stacks.some((item) => item.name === name)) {
        this.stacks.push(stored);
        this.save();
      }
      throw error;
    }
    this.stacks.push(stored);
    this.save();
    return this.get(name);
  }

  async redeploy(name: string, input: unknown): Promise<ComposeStack> {
    return this.mutex.exclusive(() => this.redeployUnlocked(name, input));
  }

  private async redeployUnlocked(name: string, input: unknown): Promise<ComposeStack> {
    const stored = this.requireStored(name);
    const body = redeploySchema.safeParse(input);
    if (!body.success) throw new AppError(400, 'VALIDATION_ERROR', body.error.issues[0]?.message ?? '重新部署参数无效。');
    const parsed = parseComposeYaml(body.data.composeYaml, name);
    assertNoSamplePlaceholders(parsed.services, 'raw');
    // Resolve and validate all vault references before touching the running containers.
    const resolved = this.resolveEnvironments(parsed);
    assertNoSamplePlaceholders(this.resolvedOwners(parsed, resolved), 'resolved');
    await this.removeStackContainers(name);
    stored.composeYaml = body.data.composeYaml;
    if (body.data.description !== undefined) stored.description = body.data.description;
    stored.updatedAt = Date.now();
    stored.lastError = null;
    try {
      await this.createResources(stored, parsed, resolved);
    } catch (error) {
      stored.lastError = errorText(error);
      this.save();
      throw error;
    }
    this.save();
    return this.get(name);
  }

  private async removeStackContainers(name: string): Promise<void> {
    const snapshot = await this.backend.snapshot();
    const owned = snapshot.containers.filter((item) => item.labels['vantage.stack'] === name).reverse();
    for (const container of owned) {
      // Real Podman/Docker reject deleting a running container; demo used to hide this during redeploy/down.
      if (container.state === 'running' || container.state === 'restarting' || container.state === 'paused') {
        await this.backend.stop(container.id);
      }
      await this.backend.removeContainer(container.id, false);
    }
  }

  private async containersByService(stored: StoredStack, parsed: ParsedCompose): Promise<Map<string, string>> {
    const snapshot = await this.backend.snapshot();
    const map = new Map<string, string>();
    for (const service of parsed.services) {
      const container = snapshot.containers.find((item) => item.labels['vantage.stack'] === stored.name && item.labels['vantage.service'] === service.name);
      if (!container) throw new AppError(409, 'STACK_SERVICE_MISSING', `服务 ${service.name} 的容器不存在；请重新部署栈。`);
      map.set(service.name, container.id);
    }
    return map;
  }

  async lifecycle(name: string, action: 'start' | 'stop' | 'restart'): Promise<ComposeStack> {
    return this.mutex.exclusive(() => this.lifecycleUnlocked(name, action));
  }

  private async lifecycleUnlocked(name: string, action: 'start' | 'stop' | 'restart'): Promise<ComposeStack> {
    const stored = this.requireStored(name);
    const parsed = this.parseStored(stored);
    const containers = await this.containersByService(stored, parsed);
    const ordered = action === 'stop' ? [...parsed.services].reverse() : parsed.services;
    try {
      for (const service of ordered) {
        const id = containers.get(service.name)!;
        await this.backend[action === 'restart' ? 'restart' : action](id);
      }
      stored.lastError = null;
      stored.updatedAt = Date.now();
      this.save();
    } catch (error) {
      stored.lastError = errorText(error);
      stored.updatedAt = Date.now();
      this.save();
      throw error;
    }
    return this.get(name);
  }

  async down(name: string, input: unknown): Promise<{ removed: true; name: string; volumesRemoved: string[] }> {
    return this.mutex.exclusive(() => this.downUnlocked(name, input));
  }

  private async downUnlocked(name: string, input: unknown): Promise<{ removed: true; name: string; volumesRemoved: string[] }> {
    const stored = this.requireStored(name);
    const body = downSchema.safeParse(input ?? {});
    if (!body.success) throw new AppError(400, 'VALIDATION_ERROR', body.error.issues[0]?.message ?? '下线参数无效。');
    const parsed = this.parseStored(stored);
    await this.removeStackContainers(name);
    const volumesRemoved: string[] = [];
    const snapshot = await this.backend.snapshot();
    if (body.data.removeVolumes === true) {
      for (const volume of parsed.volumes) {
        const actual = actualVolume(name, volume);
        if (!snapshot.volumes.some((item) => item.name === actual)) continue;
        try {
          await this.backend.removeVolume(actual);
          volumesRemoved.push(actual);
        } catch (error) {
          if (!(error instanceof AppError && (error.status === 404 || error.status === 409))) throw error;
        }
      }
    }
    for (const network of parsed.networks) {
      const actual = actualNetwork(name, network.name);
      if (!snapshot.networks.some((item) => item.name === actual)) continue;
      try { await this.backend.removeNetwork(actual); } catch (error) { if (!(error instanceof AppError && (error.status === 404 || error.status === 409))) throw error; }
    }
    this.stacks = this.stacks.filter((item) => item.name !== name);
    this.save();
    return { removed: true, name, volumesRemoved };
  }
}

export { composeSummary };
