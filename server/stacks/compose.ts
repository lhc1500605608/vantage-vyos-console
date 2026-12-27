import { isIP } from 'node:net';
import { parseDocument } from 'yaml';
import type { ComposeValidationResult } from '../../shared/types';
import { AppError } from '../errors';
import { normalizeImageReference } from '../docker/pulls';
import type { ContainerHealthcheck } from '../docker/backend';

export type ComposePort = { hostIp: string; hostPort: number; containerPort: number; protocol: 'tcp' | 'udp' };
export type ComposeRestartPolicy = 'no' | 'always' | 'unless-stopped' | 'on-failure';
export interface ComposeService {
  name: string;
  image: string;
  command?: string[];
  entrypoint?: string[];
  environment: Record<string, string>;
  ports: ComposePort[];
  volumes: { source: string; target: string }[];
  networks: string[];
  dependsOn: string[];
  restart: ComposeRestartPolicy;
  labels: Record<string, string>;
  healthcheck?: ContainerHealthcheck;
}
export interface ComposeNetwork { name: string; internal: boolean }
export interface ParsedCompose {
  name: string;
  /** Topological start order. */
  services: ComposeService[];
  networks: ComposeNetwork[];
  volumes: string[];
  warnings: string[];
}

const STACK_NAME = /^[a-z][a-z0-9-]{1,19}$/;
const SERVICE_NAME = /^[a-z][a-z0-9_-]{0,19}$/;
const RESOURCE_NAME = /^[a-z0-9][a-z0-9_.-]{0,39}$/;
const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const MAX_YAML_BYTES = 128 * 1024;
const MAX_SERVICES = 16;
const DEFAULT_PORT_HOST_IP = '127.0.0.1';
const TOP_KEYS = new Set(['name', 'version', 'services', 'networks', 'volumes']);
const SERVICE_KEYS = new Set(['image', 'restart', 'command', 'entrypoint', 'environment', 'ports', 'volumes', 'depends_on', 'networks', 'labels', 'healthcheck']);
const DANGEROUS_KEYS = new Set(['privileged', 'network_mode', 'pid', 'ipc', 'uts', 'cap_add', 'cap_drop', 'devices', 'device_cgroup_rules', 'security_opt', 'user', 'userns_mode', 'sysctls', 'cgroup_parent', 'volumes_from', 'extends', 'build', 'deploy', 'secrets', 'configs', 'runtime']);

function bad(message: string): never {
  throw new AppError(400, 'COMPOSE_INVALID', message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function scalarString(value: unknown, label: string, max = 2048): string {
  if (typeof value === 'string') {
    if (value.includes('\0')) bad(`${label} 包含非法字符。`);
    if (value.length > max) bad(`${label} 超过 ${max} 字符。`);
    return value;
  }
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  bad(`${label} 必须是字符串、数字或布尔值（不支持从宿主环境透传）。`);
}

function stringList(value: unknown, label: string, maxItems = 32): string[] {
  if (typeof value === 'string') return [value];
  if (!Array.isArray(value) || value.length > maxItems) bad(`${label} 必须是字符串列表（最多 ${maxItems} 项）。`);
  return value.map((item, index) => {
    if (typeof item !== 'string') bad(`${label}[${index}] 必须是字符串。`);
    return item;
  });
}

export function parseComposeDuration(raw: unknown, label: string, fallbackMs: number): number {
  if (raw === undefined || raw === null) return fallbackMs;
  const text = typeof raw === 'number' ? `${raw}s` : raw;
  if (typeof text !== 'string' || !/^(?:\d+(?:\.\d+)?(?:ms|s|m|h))+$/.test(text.trim())) bad(`${label} 不是有效的 Compose 时长（示例 30s、1m30s、500ms）。`);
  let total = 0;
  for (const match of text.trim().matchAll(/(\d+(?:\.\d+)?)(ms|s|m|h)/g)) {
    const amount = Number(match[1]);
    total += amount * ({ ms: 1, s: 1000, m: 60_000, h: 3_600_000 }[match[2] as 'ms' | 's' | 'm' | 'h']);
  }
  return Math.round(total);
}

function commandValue(raw: unknown, label: string): string[] | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === 'string') {
    if (!raw.trim()) return undefined;
    if (raw.length > 4096 || raw.includes('\0')) bad(`${label} 长度无效或包含非法字符。`);
    return ['/bin/sh', '-c', raw];
  }
  const list = stringList(raw, label, 64);
  if (list.length === 0 || list.some((item) => item.length > 2048 || item.includes('\0')) || list.join(' ').length > 8192) bad(`${label} 必须是非空字符串数组，单参数不超过 2048 字符。`);
  return list;
}

function parsePort(raw: unknown, label: string): ComposePort {
  if (isRecord(raw)) {
    const allowed = new Set(['target', 'published', 'protocol', 'mode', 'host_ip']);
    for (const key of Object.keys(raw)) if (!allowed.has(key)) bad(`${label} 长语法不支持字段 ${key}。`);
    if (raw.mode !== undefined && raw.mode !== 'host') bad(`${label} 仅支持 mode: host。`);
    const target = Number(raw.target);
    const host = Number(raw.published);
    const protocol = raw.protocol === undefined ? 'tcp' : raw.protocol;
    if (!Number.isInteger(target) || target < 1 || target > 65535 || !Number.isInteger(host) || host < 1 || host > 65535) bad(`${label} target 与 published 必须是 1–65535 的整数端口。`);
    if (protocol !== 'tcp' && protocol !== 'udp') bad(`${label} protocol 仅支持 tcp 或 udp。`);
    const hostIp = raw.host_ip === undefined ? DEFAULT_PORT_HOST_IP : String(raw.host_ip);
    if (isIP(hostIp) !== 4) bad(`${label} host_ip 仅支持 IPv4 地址。`);
    return { hostIp, hostPort: host, containerPort: target, protocol };
  }
  if (typeof raw === 'number' && Number.isInteger(raw)) bad(`${label} 请写成 "主机端口:容器端口"，例如 "8080:80"；不支持仅声明容器端口。`);
  if (typeof raw !== 'string') bad(`${label} 端口映射格式无效。`);
  const [mappingPart, protocolPart = 'tcp', ...rest] = raw.trim().split('/');
  if (rest.length > 0 || (protocolPart !== 'tcp' && protocolPart !== 'udp')) bad(`${label} 协议仅支持 tcp 或 udp。`);
  const parts = mappingPart!.split(':');
  if (parts.length < 2 || parts.length > 3) bad(`${label} 请使用 "主机端口:容器端口" 或 "绑定IP:主机端口:容器端口"。`);
  const hostIp = parts.length === 3 ? parts[0]! : DEFAULT_PORT_HOST_IP;
  if (parts.length === 3 && isIP(hostIp) !== 4) bad(`${label} 绑定 IP 仅支持 IPv4。`);
  const hostText = parts.at(-2)!;
  const targetText = parts.at(-1)!;
  if (!/^\d+$/.test(hostText) || !/^\d+$/.test(targetText)) bad(`${label} 仅支持固定数字端口，不支持范围、变量或随机端口。`);
  const hostPort = Number(hostText);
  const containerPort = Number(targetText);
  if (hostPort < 1 || hostPort > 65535 || containerPort < 1 || containerPort > 65535) bad(`${label} 端口必须在 1–65535 之间。`);
  return { hostIp, hostPort, containerPort, protocol: protocolPart };
}

function parseEnvironment(raw: unknown, label: string): Record<string, string> {
  const env: Record<string, string> = {};
  if (raw === undefined || raw === null) return env;
  const entries: [string, unknown][] = [];
  if (Array.isArray(raw)) {
    if (raw.length > 50) bad(`${label} 最多 50 项。`);
    for (const [index, item] of raw.entries()) {
      if (typeof item !== 'string') bad(`${label}[${index}] 必须是 KEY=VALUE 字符串。`);
      const at = item.indexOf('=');
      if (at <= 0) bad(`${label}[${index}] 需要 KEY=VALUE；不支持从宿主环境透传变量。`);
      entries.push([item.slice(0, at), item.slice(at + 1)]);
    }
  } else if (isRecord(raw)) {
    if (Object.keys(raw).length > 50) bad(`${label} 最多 50 项。`);
    for (const [key, value] of Object.entries(raw)) entries.push([key, value]);
  } else bad(`${label} 必须是键值映射或 KEY=VALUE 列表。`);
  for (const [key, value] of entries) {
    if (!ENV_KEY.test(key)) bad(`${label} 变量名 ${key} 无效。`);
    env[key] = scalarString(value, `${label}.${key}`);
  }
  return env;
}

function parseLabels(raw: unknown, label: string): Record<string, string> {
  const labels: Record<string, string> = {};
  if (raw === undefined || raw === null) return labels;
  const entries: [string, unknown][] = [];
  if (Array.isArray(raw)) {
    if (raw.length > 30) bad(`${label} 最多 30 项。`);
    for (const item of raw) {
      if (typeof item !== 'string' || item.indexOf('=') <= 0) bad(`${label} 列表项必须是 KEY=VALUE。`);
      entries.push([item.slice(0, item.indexOf('=')), item.slice(item.indexOf('=') + 1)]);
    }
  } else if (isRecord(raw)) {
    if (Object.keys(raw).length > 30) bad(`${label} 最多 30 项。`);
    for (const [key, value] of Object.entries(raw)) entries.push([key, value]);
  } else bad(`${label} 必须是映射或 KEY=VALUE 列表。`);
  for (const [key, value] of entries) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/.test(key)) bad(`${label} 标签名 ${key} 无效。`);
    if (key.startsWith('vantage.')) bad(`${label} 不能使用保留前缀 vantage.。`);
    labels[key] = scalarString(value, `${label}.${key}`, 256);
  }
  return labels;
}

function parseHealthcheck(raw: unknown, serviceName: string): ContainerHealthcheck | undefined {
  if (raw === undefined || raw === null) return undefined;
  const label = `services.${serviceName}.healthcheck`;
  if (!isRecord(raw)) bad(`${label} 必须是映射。`);
  const allowed = new Set(['test', 'interval', 'timeout', 'retries', 'start_period', 'disable']);
  for (const key of Object.keys(raw)) if (!allowed.has(key)) bad(`${label} 不支持字段 ${key}。`);
  if (raw.disable === true) return undefined;
  if (raw.disable !== undefined && raw.disable !== false) bad(`${label}.disable 必须是布尔值。`);
  let test: string[];
  if (typeof raw.test === 'string') {
    if (!raw.test.trim() || raw.test.length > 2048 || raw.test.includes('\0')) bad(`${label}.test 无效。`);
    test = ['CMD-SHELL', raw.test];
  } else {
    test = stringList(raw.test, `${label}.test`, 32);
    if (test.length === 0 || test.some((item) => item.length > 2048 || item.includes('\0'))) bad(`${label}.test 必须非空。`);
    if (test[0] === 'NONE') return undefined;
    if (test[0] !== 'CMD' && test[0] !== 'CMD-SHELL') bad(`${label}.test 必须以 CMD、CMD-SHELL 或 NONE 开头。`);
    if (test[0] === 'CMD-SHELL' && (test.length !== 2)) bad(`${label}.test 的 CMD-SHELL 形式只接受一个命令字符串。`);
    if (test[0] === 'CMD' && test.length < 2) bad(`${label}.test 的 CMD 形式至少需要一个命令。`);
  }
  const intervalMs = parseComposeDuration(raw.interval, `${label}.interval`, 30_000);
  const timeoutMs = parseComposeDuration(raw.timeout, `${label}.timeout`, 5_000);
  const startPeriodMs = parseComposeDuration(raw.start_period, `${label}.start_period`, 0);
  const retries = raw.retries === undefined ? 3 : Number(raw.retries);
  if (intervalMs < 1000 || intervalMs > 86_400_000 || timeoutMs < 1000 || timeoutMs > 3_600_000 || startPeriodMs > 3_600_000) bad(`${label} 的时间间隔超出允许范围（interval 1s–24h、timeout 1s–1h、start_period ≤1h）。`);
  if (!Number.isInteger(retries) || retries < 1 || retries > 100) bad(`${label}.retries 必须是 1–100 的整数。`);
  return { test, intervalMs, timeoutMs, startPeriodMs, retries };
}

/** Parse a documented, deliberately restricted Docker Compose subset. No host binds, privileged mode, devices or host namespaces. */
export function parseComposeYaml(yamlText: string, stackName: string): ParsedCompose {
  if (!STACK_NAME.test(stackName) || stackName.endsWith('-')) bad('栈名称须以小写字母开头，仅含小写字母、数字和短横线，长度 2–20，不能以短横线结尾。');
  if (typeof yamlText !== 'string' || !yamlText.trim()) bad('Compose YAML 不能为空。');
  if (Buffer.byteLength(yamlText, 'utf8') > MAX_YAML_BYTES) bad('Compose YAML 超过 128 KB 上限。');
  let doc;
  try {
    doc = parseDocument(yamlText, { uniqueKeys: true });
  } catch (error) {
    bad(`Compose YAML 解析失败：${(error instanceof Error ? error.message : '语法错误').slice(0, 160)}`);
  }
  if (doc.errors.length > 0) bad(`Compose YAML 解析失败：${doc.errors[0]!.message.slice(0, 200)}`);
  if (doc.warnings.length > 0) bad(`Compose YAML 含有不受支持或歧义的写法：${doc.warnings[0]!.message.slice(0, 160)}`);
  let raw: unknown;
  try {
    raw = doc.toJS({ maxAliasCount: 80 });
  } catch {
    bad('Compose YAML 别名或结构过于复杂，无法安全解析。');
  }
  if (!isRecord(raw)) bad('Compose 顶层必须是键值映射。');
  for (const key of Object.keys(raw)) if (!TOP_KEYS.has(key)) bad(`Compose 顶层不支持字段 ${key}；本版支持 services、networks、volumes。`);
  const warnings: string[] = [];
  if (raw.version !== undefined) warnings.push('version 字段仅为兼容旧版 Compose，已忽略。');
  if (raw.name !== undefined) warnings.push('栈名称由 Vantage 的栈名字段管理，Compose 内的 name 已忽略。');
  if (!isRecord(raw.services) || Object.keys(raw.services).length === 0) bad('Compose 至少需要定义一个 services 服务。');
  if (Object.keys(raw.services).length > MAX_SERVICES) bad(`单个栈最多支持 ${MAX_SERVICES} 个服务。`);

  const networkSpecs = new Map<string, ComposeNetwork>();
  if (raw.networks !== undefined && raw.networks !== null) {
    if (!isRecord(raw.networks)) bad('networks 必须是映射。');
    for (const [name, value] of Object.entries(raw.networks)) {
      if (!RESOURCE_NAME.test(name)) bad(`网络名称 ${name} 无效。`);
      if (value !== null && value !== undefined && !isRecord(value)) bad(`networks.${name} 必须是映射或空值。`);
      const config = isRecord(value) ? value : {};
      for (const key of Object.keys(config)) if (!['driver', 'internal'].includes(key)) bad(`networks.${name} 不支持字段 ${key}（禁止 external/name/driver_opts 等）。`);
      if (config.driver !== undefined && config.driver !== 'bridge') bad(`networks.${name}: 只支持 bridge 驱动。`);
      if (config.internal !== undefined && typeof config.internal !== 'boolean') bad(`networks.${name}.internal 必须是布尔值。`);
      if (networkSpecs.size >= 10) bad('单个栈最多支持 10 个网络。');
      networkSpecs.set(name, { name, internal: config.internal === true });
    }
  }

  const volumeNames = new Set<string>();
  if (raw.volumes !== undefined && raw.volumes !== null) {
    if (!isRecord(raw.volumes)) bad('volumes 必须是命名卷映射。');
    for (const [name, value] of Object.entries(raw.volumes)) {
      if (!RESOURCE_NAME.test(name)) bad(`卷名称 ${name} 无效。`);
      if (value !== null && value !== undefined && !isRecord(value)) bad(`volumes.${name} 必须是映射或空值。`);
      const config = isRecord(value) ? value : {};
      for (const key of Object.keys(config)) if (!['driver', 'driver_opts', 'external', 'name'].includes(key)) bad(`volumes.${name} 不支持字段 ${key}。`);
      if (config.driver !== undefined && config.driver !== 'local') bad(`volumes.${name}: 只支持 local 驱动。`);
      if (config.driver_opts !== undefined && (!isRecord(config.driver_opts) || Object.keys(config.driver_opts).length > 0)) bad(`volumes.${name}: 禁止 driver_opts（可能挂载宿主路径）。`);
      if (config.external === true) bad(`volumes.${name}: 不支持外部卷。`);
      if (config.external !== undefined && config.external !== false) bad(`volumes.${name}.external 必须是布尔值。`);
      if (config.name !== undefined && config.name !== name) bad(`volumes.${name}: 不支持自定义外部卷名。`);
      if (`vantage-stack-${stackName}-${name}`.length > 63) bad(`volumes.${name}: 生成的引擎卷名超过 63 字符，请缩短栈名或卷名。`);
      if (volumeNames.size >= 15) bad('单个栈最多支持 15 个命名卷。');
      volumeNames.add(name);
    }
  }

  const services: ComposeService[] = [];
  for (const [name, rawService] of Object.entries(raw.services)) {
    if (!SERVICE_NAME.test(name)) bad(`服务名称 ${name} 无效（小写字母开头，可含数字、下划线、短横线，最多 20 字符）。`);
    if (!isRecord(rawService)) bad(`services.${name} 必须是映射。`);
    for (const key of Object.keys(rawService)) {
      if (DANGEROUS_KEYS.has(key)) bad(`services.${name}.${key} 属于高权限或宿主耦合能力，本版 Compose 安全子集禁止使用。`);
      if (!SERVICE_KEYS.has(key)) bad(`services.${name} 不支持字段 ${key}。`);
    }
    if (typeof rawService.image !== 'string' || !rawService.image.trim()) bad(`services.${name}.image 必填。`);
    let image: string;
    try {
      image = normalizeImageReference(rawService.image);
    } catch (error) {
      bad(`services.${name}.image 无效：${error instanceof Error ? error.message : '格式错误'}`);
    }
    const restartRaw = rawService.restart ?? 'no';
    if (!['no', 'always', 'unless-stopped', 'on-failure'].includes(String(restartRaw))) bad(`services.${name}.restart 仅支持 no、always、unless-stopped、on-failure。`);
    const environment = parseEnvironment(rawService.environment, `services.${name}.environment`);
    const labels = parseLabels(rawService.labels, `services.${name}.labels`);
    const ports: ComposePort[] = [];
    const portBindings = new Set<string>();
    if (rawService.ports !== undefined && rawService.ports !== null) {
      if (!Array.isArray(rawService.ports) || rawService.ports.length > 20) bad(`services.${name}.ports 必须是最多 20 项的列表。`);
      for (const [index, item] of rawService.ports.entries()) {
        const port = parsePort(item, `services.${name}.ports[${index}]`);
        const protocolKey = `${port.protocol}:${port.hostPort}`;
        if (portBindings.has(protocolKey)) bad(`services.${name}.ports 重复绑定主机端口 ${port.hostPort}/${port.protocol}。`);
        portBindings.add(protocolKey);
        ports.push(port);
        if (port.hostIp === '0.0.0.0') {
          warnings.push(`服务 ${name} 的端口 ${port.hostPort}/${port.protocol} 显式绑定 0.0.0.0（所有网口），在软路由/多网卡宿主机上可能通过 PREROUTING DNAT 绕过 VyOS INPUT 防火墙；建议改用 127.0.0.1 或指定内网地址。`);
        }
      }
    }
    const volumes: { source: string; target: string }[] = [];
    if (rawService.volumes !== undefined && rawService.volumes !== null) {
      if (!Array.isArray(rawService.volumes) || rawService.volumes.length > 20) bad(`services.${name}.volumes 必须是最多 20 项的列表。`);
      const targets = new Set<string>();
      for (const [index, item] of rawService.volumes.entries()) {
        let source = '';
        let target = '';
        if (typeof item === 'string') {
          const parts = item.split(':');
          if (parts.length !== 2) bad(`services.${name}.volumes[${index}] 仅支持 "命名卷:容器路径"，禁止宿主目录 bind 与额外挂载选项。`);
          [source, target] = parts as [string, string];
        } else if (isRecord(item)) {
          for (const key of Object.keys(item)) if (!['type', 'source', 'target', 'read_only'].includes(key)) bad(`services.${name}.volumes[${index}] 不支持字段 ${key}。`);
          if (item.type !== 'volume') bad(`services.${name}.volumes[${index}] 仅支持 type: volume（禁止 bind/tmpfs）。`);
          if (item.read_only === true) bad(`services.${name}.volumes[${index}] 暂不支持只读挂载。`);
          if (item.read_only !== undefined && item.read_only !== false) bad(`services.${name}.volumes[${index}].read_only 必须是布尔值。`);
          source = typeof item.source === 'string' ? item.source : '';
          target = typeof item.target === 'string' ? item.target : '';
        } else bad(`services.${name}.volumes[${index}] 格式无效。`);
        if (!RESOURCE_NAME.test(source) || source.includes('..')) bad(`services.${name}.volumes[${index}] 的源必须是合法命名卷；宿主目录 bind 被禁止。`);
        if (!target.startsWith('/') || target.includes('..') || target.includes('\0') || !/^\/[A-Za-z0-9._/-]+$/.test(target) || target === '/') bad(`services.${name}.volumes[${index}] 的容器路径必须是安全的绝对 POSIX 路径。`);
        if (targets.has(target)) bad(`services.${name}.volumes 重复挂载目标 ${target}。`);
        if (!volumeNames.has(source)) {
          if (volumeNames.size >= 15) bad('单个栈最多支持 15 个命名卷。');
          volumeNames.add(source);
          warnings.push(`命名卷 ${source} 已在顶层自动声明。`);
        }
        const actualVolumeName = `vantage-stack-${stackName}-${source}`;
        if (actualVolumeName.length > 63) bad(`命名卷 ${source} 生成的引擎名称超过 63 字符，请缩短栈名或卷名。`);
        targets.add(target);
        volumes.push({ source, target });
      }
    }
    const dependsOn = rawService.depends_on === undefined || rawService.depends_on === null ? [] : stringList(rawService.depends_on, `services.${name}.depends_on`, 15);
    if (new Set(dependsOn).size !== dependsOn.length || dependsOn.includes(name)) bad(`services.${name}.depends_on 含重复或自依赖。`);
    for (const dependency of dependsOn) if (!(dependency in raw.services)) bad(`services.${name}.depends_on 引用了不存在的服务 ${dependency}。`);
    let networks: string[];
    if (rawService.networks === undefined || rawService.networks === null) networks = ['default'];
    else if (Array.isArray(rawService.networks)) networks = stringList(rawService.networks, `services.${name}.networks`, 10);
    else if (isRecord(rawService.networks)) {
      networks = Object.keys(rawService.networks);
      for (const [network, value] of Object.entries(rawService.networks)) {
        if (value !== null && value !== undefined && !(isRecord(value) && Object.keys(value).length === 0)) bad(`services.${name}.networks.${network}: 暂不支持 aliases/ipv4_address 等高级选项。`);
      }
    } else bad(`services.${name}.networks 必须是网络名称列表或映射。`);
    if (new Set(networks).size !== networks.length || networks.length === 0) bad(`services.${name}.networks 不能为空或重复。`);
    for (const network of networks) {
      if (!RESOURCE_NAME.test(network)) bad(`服务 ${name} 的网络名称 ${network} 无效。`);
      if (!networkSpecs.has(network)) {
        if (networkSpecs.size >= 10) bad('单个栈最多支持 10 个网络。');
        networkSpecs.set(network, { name: network, internal: false });
      }
      if (`vantage-stack-${stackName}-${network}`.length > 63) bad(`网络 ${network} 生成的引擎名称超过 63 字符，请缩短栈名或网络名。`);
    }
    services.push({
      name, image,
      command: commandValue(rawService.command, `services.${name}.command`),
      entrypoint: commandValue(rawService.entrypoint, `services.${name}.entrypoint`),
      environment, ports, volumes, networks, dependsOn,
      restart: String(restartRaw) as ComposeRestartPolicy, labels,
      healthcheck: parseHealthcheck(rawService.healthcheck, name),
    });
  }

  // Stable Kahn topological order; ties keep YAML declaration order.
  const ordered: ComposeService[] = [];
  const remaining = new Map(services.map((service) => [service.name, service]));
  while (remaining.size > 0) {
    const next = services.find((service) => remaining.has(service.name) && service.dependsOn.every((dependency) => !remaining.has(dependency)));
    if (!next) bad('services.depends_on 存在循环依赖或自依赖，无法确定启动顺序。');
    remaining.delete(next.name);
    ordered.push(next);
  }
  if (!networkSpecs.has('default') && ordered.some((service) => service.networks.includes('default'))) networkSpecs.set('default', { name: 'default', internal: false });
  return { name: stackName, services: ordered, networks: [...networkSpecs.values()], volumes: [...volumeNames], warnings: [...new Set(warnings)] };
}

export function composeSummary(parsed: ParsedCompose, secretRefs: readonly string[] = []): ComposeValidationResult {
  return {
    valid: true, name: parsed.name,
    services: parsed.services.map((service) => ({ name: service.name, image: service.image, ports: service.ports.length, dependsOn: service.dependsOn, hasHealthcheck: Boolean(service.healthcheck) })),
    networks: parsed.networks.map((network) => network.name), volumes: parsed.volumes, warnings: [...parsed.warnings],
    secretRefs: [...new Set(secretRefs)].sort(), error: null,
  };
}

export function validateComposeDocument(yamlText: unknown, stackName: unknown): ComposeValidationResult {
  try {
    if (typeof stackName !== 'string' || typeof yamlText !== 'string') bad('需要字符串类型的 name 与 composeYaml。');
    return composeSummary(parseComposeYaml(yamlText, stackName));
  } catch (error) {
    if (error instanceof AppError) return { valid: false, name: null, services: [], networks: [], volumes: [], warnings: [], secretRefs: [], error: error.message };
    return { valid: false, name: null, services: [], networks: [], volumes: [], warnings: [], secretRefs: [], error: 'Compose 校验失败。' };
  }
}
