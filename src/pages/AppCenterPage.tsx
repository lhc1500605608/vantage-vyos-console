import { useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  Box,
  Boxes,
  Database,
  Download,
  ExternalLink,
  Folder,
  Globe,
  House,
  Info,
  LayoutGrid,
  Lock,
  MemoryStick,
  Network,
  Play,
  PowerOff,
  RefreshCw,
  RefreshCcw,
  RotateCw,
  Route,
  ScanLine,
  Search,
  Server,
  ShieldCheck,
  Square,
  Terminal,
  Trash2,
  type LucideIcon,
} from 'lucide-react';
import {
  Badge,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  Notice,
  PageHeader,
  SearchInput,
  Spinner,
  Switch,
} from '../components/ui';
import { api, errorMessage } from '../api';
import { isAdmin as isAdminRole, useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { ContainerPullDialog } from '../components/ContainerPullDialog';
import { useApi } from '../hooks/useApi';
import { cx, formatBytes, formatCount } from '../lib/format';
import { isLoopbackHost, toBrowserUrl } from '../lib/containerUrls';
import { hasPermission } from '../../shared/permissions';
import type {
  AppCategory,
  AppCenterData,
  AppTemplateStatus,
  ContainerHealth,
  ContainerState,
  ImagePullJob,
  InstalledApp,
} from '../../shared/types';

const APP_ICONS: Record<string, LucideIcon> = {
  'shield-check': ShieldCheck,
  route: Route,
  activity: Activity,
  house: House,
  folder: Folder,
  'refresh-cw': RefreshCw,
  server: Server,
  globe: Globe,
  database: Database,
  box: Box,
  network: Network,
  terminal: Terminal,
};

const CATEGORY_ORDER: AppCategory[] = ['dns', 'proxy', 'monitoring', 'storage', 'home', 'network', 'security', 'utility'];

const CATEGORY_META: Record<AppCategory, { label: string; icon: LucideIcon }> = {
  dns: { label: 'DNS 服务', icon: Globe },
  proxy: { label: '反向代理', icon: Route },
  monitoring: { label: '可用性监控', icon: Activity },
  storage: { label: '存储与同步', icon: Database },
  home: { label: '智能家居', icon: House },
  network: { label: '网络', icon: Network },
  security: { label: '安全', icon: ShieldCheck },
  utility: { label: '实用工具', icon: Boxes },
};

const STATUS_META: Record<ContainerState, { label: string; tone: string }> = {
  running: { label: '运行中', tone: 'success' },
  restarting: { label: '重启中', tone: 'info' },
  paused: { label: '已暂停', tone: 'warning' },
  exited: { label: '已停止', tone: 'neutral' },
  stopped: { label: '已停止', tone: 'neutral' },
  dead: { label: '异常终止', tone: 'danger' },
  created: { label: '已创建', tone: 'info' },
  removing: { label: '移除中', tone: 'warning' },
  unknown: { label: '未知', tone: 'neutral' },
};

const PREFERRED_INSTANCE: Record<string, string> = {
  'adguard-home': 'adguard',
  'uptime-kuma': 'uptime',
  'nginx-proxy-manager': 'nginx-proxy',
};

type AppAction = 'start' | 'stop' | 'restart';

const ACTION_LABEL: Record<AppAction, string> = { start: '启动', stop: '停止', restart: '重启' };
const ACTION_DONE: Record<AppAction, string> = { start: '已启动', stop: '已停止', restart: '已重启' };

function statusMeta(state: ContainerState): { label: string; tone: string } {
  return STATUS_META[state] ?? { label: '未知', tone: 'neutral' };
}

type AppHealthKind = 'healthy' | 'unhealthy' | 'starting' | 'online' | 'offline';

interface AppHealthInfo {
  kind: AppHealthKind;
  label: string;
  tone: string;
  title: string;
}

function appHealthInfo(status: ContainerState, health: ContainerHealth): AppHealthInfo {
  if (status === 'running') {
    switch (health) {
      case 'healthy':
        return { kind: 'healthy', label: '健康', tone: 'success', title: '容器正在运行，引擎健康检查通过' };
      case 'unhealthy':
        return { kind: 'unhealthy', label: '健康检查异常', tone: 'danger', title: '容器正在运行，但引擎健康检查未通过' };
      case 'starting':
        return { kind: 'starting', label: '健康检查中', tone: 'info', title: '容器已启动，健康检查尚在预热或等待首次结果' };
      case 'none':
        return { kind: 'online', label: '在线运行', tone: 'neutral', title: '容器正在运行，未配置健康检查' };
      default:
        return { kind: 'online', label: '在线运行', tone: 'neutral', title: '容器正在运行，引擎未报告健康检查状态' };
    }
  }
  if (status === 'restarting') return { kind: 'offline', label: '离线', tone: 'neutral', title: '容器正在重启，服务暂不可用' };
  if (status === 'paused') return { kind: 'offline', label: '离线', tone: 'neutral', title: '容器已暂停，服务当前不可用' };
  return { kind: 'offline', label: '离线', tone: 'neutral', title: '容器未在运行' };
}

function AppGlyph({ icon, size = 20 }: { icon: string; size?: number }) {
  const Icon = APP_ICONS[icon] ?? Boxes;
  return <Icon size={size} strokeWidth={1.9} aria-hidden="true" />;
}

function formatCpuPercent(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return `${value.toFixed(2)}%`;
}

function shortImage(image: string): string {
  const withoutDigest = image.split('@')[0] ?? image;
  const slash = withoutDigest.lastIndexOf('/');
  return slash >= 0 ? withoutDigest.slice(slash + 1) : withoutDigest;
}

function formatMemoryMb(mb: number): string {
  if (mb >= 1024) {
    const gb = mb / 1024;
    return `${Number.isInteger(gb) ? gb : gb.toFixed(1)} GB`;
  }
  return `${mb} MB`;
}

function displayEndpoint(endpoint: string | null | undefined): string {
  if (!endpoint) return '已脱敏或未提供';
  return endpoint.replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@]*@)/, '$1').replace(/[?#].*$/, '');
}

type BindIpPreset = '127.0.0.1' | '0.0.0.0' | 'custom';

const LOOPBACK_BIND = '127.0.0.1';
const ALL_INTERFACES_BIND = '0.0.0.0';

function bindPresetFor(address: string): BindIpPreset {
  const trimmed = address.trim();
  if (trimmed === LOOPBACK_BIND) return LOOPBACK_BIND;
  if (trimmed === ALL_INTERFACES_BIND) return ALL_INTERFACES_BIND;
  return 'custom';
}

/** Basic dotted-quad IPv4 validation mirroring the server-side bindIp check. */
function isValidIPv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    const octet = Number(part);
    return octet >= 0 && octet <= 255;
  });
}

function defaultInstanceName(templateId: string): string {
  const preferred = PREFERRED_INSTANCE[templateId];
  if (preferred) return preferred;
  let slug = templateId.toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/-+/g, '-').replace(/^-+/, '');
  if (!/^[a-z]/.test(slug)) slug = `app-${slug}`;
  slug = slug.slice(0, 24).replace(/-+$/, '');
  return slug || 'app';
}

function uniqueInstanceName(base: string, taken: Set<string>): string {
  if (!taken.has(base)) return base;
  for (let index = 2; index < 100; index += 1) {
    const suffix = `-${index}`;
    const candidate = `${base.slice(0, 24 - suffix.length).replace(/-+$/, '')}${suffix}`;
    if (!taken.has(candidate)) return candidate;
  }
  return base;
}

function initialEnvValues(template: AppTemplateStatus): Record<string, string> {
  const values: Record<string, string> = {};
  for (const field of template.env) {
    if (field.default !== undefined) {
      values[field.key] = field.default;
    } else if (field.type === 'boolean') {
      values[field.key] = 'false';
    } else if (field.type === 'select') {
      values[field.key] = field.required ? field.options?.[0]?.value ?? '' : '';
    } else {
      values[field.key] = '';
    }
  }
  return values;
}

export function AppCenterPage() {
  useDocumentTitle('Docker 商店');
  const { user } = useAuth();
  const toast = useToast();
  const admin = isAdminRole(user?.role);
  const canOperate = hasPermission(user, 'containers.managed.operate');
  const { data, error, loading, refreshing, refetch } = useApi<AppCenterData>('/apps', { refreshMs: 15000 });
  const catalogRef = useRef<HTMLElement>(null);

  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<'all' | AppCategory>('all');
  const [reloading, setReloading] = useState(false);
  const reloadingRef = useRef(false);
  const [pullOpen, setPullOpen] = useState(false);
  const [pullReference, setPullReference] = useState('');

  const [actionBusy, setActionBusy] = useState<Record<string, AppAction>>({});
  const actionBusyRef = useRef<Set<string>>(new Set());

  const [uninstallTarget, setUninstallTarget] = useState<InstalledApp | null>(null);
  const [removeVolumes, setRemoveVolumes] = useState(false);
  const [uninstalling, setUninstalling] = useState(false);
  const uninstallingRef = useRef(false);

  const [installTemplate, setInstallTemplate] = useState<AppTemplateStatus | null>(null);
  const [instanceName, setInstanceName] = useState('');
  const [portValues, setPortValues] = useState<Record<string, string>>({});
  const [envValues, setEnvValues] = useState<Record<string, string>>({});
  const [bindPreset, setBindPreset] = useState<BindIpPreset>(LOOPBACK_BIND);
  const [bindCustom, setBindCustom] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [installing, setInstalling] = useState(false);
  const installingRef = useRef(false);

  const engine = data?.engine;
  const publicHost = data?.publicHost ?? null;
  const consoleHostname = typeof window === 'undefined' ? null : window.location.hostname;
  const loopbackFallback = isLoopbackHost(consoleHostname);
  const bindIp = bindPreset === 'custom' ? bindCustom.trim() : bindPreset;
  const simulated = Boolean(data && (data.mode === 'demo' || engine?.simulated || engine?.engine === 'simulated'));
  const engineReady = Boolean(engine?.available);
  const engineName = engine?.engine === 'docker' ? 'Docker' : 'Podman';
  const installed = data?.installed ?? [];
  const catalog = data?.catalog ?? [];
  const runningCount = installed.filter((app) => app.status === 'running').length;
  const stoppedCount = installed.length - runningCount;
  const healthKinds = installed.map((app) => appHealthInfo(app.status, app.health).kind);
  const healthyCount = healthKinds.filter((kind) => kind === 'healthy').length;
  const unhealthyCount = healthKinds.filter((kind) => kind === 'unhealthy').length;
  const startingCount = healthKinds.filter((kind) => kind === 'starting').length;
  const onlineUncheckedCount = healthKinds.filter((kind) => kind === 'online').length;
  const offlineCount = healthKinds.filter((kind) => kind === 'offline').length;
  const builtinCount = catalog.filter((item) => item.source === 'builtin').length;
  const localCount = catalog.length - builtinCount;
  const categories = CATEGORY_ORDER.filter((item) => catalog.some((template) => template.category === item));
  const needle = search.trim().toLowerCase();
  const filtering = needle.length > 0 || category !== 'all';
  const filteredTemplates = catalog.filter((template) => {
    if (category !== 'all' && template.category !== category) return false;
    if (!needle) return true;
    const haystack = `${template.name}\n${template.description}\n${template.id}\n${template.tags.join(' ')}`.toLowerCase();
    return haystack.includes(needle);
  });
  const previewInstance = installTemplate ? instanceName.trim() || defaultInstanceName(installTemplate.id) : '';

  const clearFilters = () => {
    setSearch('');
    setCategory('all');
  };

  const handleReload = async () => {
    if (!admin || reloadingRef.current) return;
    reloadingRef.current = true;
    setReloading(true);
    try {
      const result = await api<{ loaded: number; errors: { file: string; message: string }[] }>('/apps/reload', { method: 'POST' });
      if (result.errors.length > 0) {
        toast.warning(`已加载 ${result.loaded} 个模板，发现 ${result.errors.length} 个无效清单，详情见页面提示。`, '插件目录已重新扫描');
      } else {
        toast.success(`已加载 ${result.loaded} 个应用模板，全部清单有效。`, '插件目录已重新扫描');
      }
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '重新扫描插件失败');
    } finally {
      reloadingRef.current = false;
      setReloading(false);
    }
  };

  const runAction = async (app: InstalledApp, action: AppAction) => {
    if (!canOperate || !engineReady || actionBusyRef.current.has(app.id)) return;
    actionBusyRef.current.add(app.id);
    setActionBusy((prev) => ({ ...prev, [app.id]: action }));
    try {
      await api<InstalledApp>(`/apps/${encodeURIComponent(app.id)}/${action}`, { method: 'POST' });
      toast.success(`${ACTION_DONE[action]}“${app.name}”。`, `${ACTION_LABEL[action]}成功`);
    } catch (err) {
      toast.error(errorMessage(err), `${ACTION_LABEL[action]}失败`);
    } finally {
      actionBusyRef.current.delete(app.id);
      setActionBusy((prev) => {
        const next = { ...prev };
        delete next[app.id];
        return next;
      });
      refetch();
    }
  };

  const openUninstall = (app: InstalledApp) => {
    if (!admin || !engineReady) return;
    setRemoveVolumes(false);
    setUninstallTarget(app);
  };

  const handleUninstall = async () => {
    const target = uninstallTarget;
    if (!target || !admin || uninstallingRef.current) return;
    uninstallingRef.current = true;
    setUninstalling(true);
    const remove = removeVolumes && target.volumes.length > 0;
    try {
      await api<{ ok: boolean; volumesRemoved: boolean }>(`/apps/${encodeURIComponent(target.id)}/uninstall`, {
        method: 'POST',
        body: { removeVolumes: remove },
      });
      toast.success(
        remove ? `“${target.name}”已卸载，应用专属命名卷已一并删除。` : `“${target.name}”已卸载，应用专属命名卷已保留。`,
        '卸载成功',
      );
      setUninstallTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '卸载失败');
    } finally {
      uninstallingRef.current = false;
      setUninstalling(false);
      refetch();
    }
  };

  const openInstall = (template: AppTemplateStatus) => {
    if (!admin || !engineReady) return;
    const taken = new Set(installed.map((app) => app.id));
    setInstallTemplate(template);
    setInstanceName(uniqueInstanceName(defaultInstanceName(template.id), taken));
    setPortValues(Object.fromEntries(template.ports.map((port) => [port.name, String(port.hostPort)])));
    setEnvValues(initialEnvValues(template));
    const defaultBind = data?.defaultBindIp?.trim() || LOOPBACK_BIND;
    const preset = bindPresetFor(defaultBind);
    setBindPreset(preset);
    setBindCustom(preset === 'custom' ? defaultBind : '');
    setFormError(null);
  };

  const updateEnv = (key: string, value: string) => {
    setEnvValues((prev) => ({ ...prev, [key]: value }));
    if (formError) setFormError(null);
  };

  const updatePort = (name: string, value: string) => {
    setPortValues((prev) => ({ ...prev, [name]: value }));
    if (formError) setFormError(null);
  };

  const handleInstall = async (event: FormEvent) => {
    event.preventDefault();
    const template = installTemplate;
    if (!template || installingRef.current) return;
    if (!admin) {
      setFormError('仅管理员可以安装应用。');
      return;
    }
    if (!data?.engine.available) {
      setFormError('容器引擎当前不可用，暂时无法安装应用。');
      return;
    }
    const name = instanceName.trim();
    if (!name) {
      setFormError('请填写实例标识。');
      return;
    }
    if (name.length > 24) {
      setFormError('实例标识不能超过 24 个字符。');
      return;
    }
    if (!/^[a-z][a-z0-9-]*$/.test(name)) {
      setFormError('实例标识须以小写字母开头，只能包含小写字母、数字和短横线。');
      return;
    }
    if (name.endsWith('-')) {
      setFormError('实例标识不能以短横线结尾。');
      return;
    }
    if (installed.some((app) => app.id === name)) {
      setFormError(`实例标识“${name}”已被使用，请换一个名称（例如 ${name}-2）。`);
      return;
    }
    if (bindPreset === 'custom') {
      if (!bindCustom.trim()) {
        setFormError('请填写自定义监听 IPv4 地址，或选择 127.0.0.1 / 0.0.0.0 预设。');
        return;
      }
      if (!isValidIPv4(bindCustom.trim())) {
        setFormError('监听地址必须是合法 IPv4 地址（例如 192.168.1.10），不会自动回退到其他地址。');
        return;
      }
    } else if (!isValidIPv4(bindIp)) {
      setFormError('监听地址预设无效，请重新选择。');
      return;
    }

    const portBody: Record<string, number> = {};
    const bindings = new Map<string, string>();
    for (const port of template.ports) {
      const raw = (portValues[port.name] ?? '').trim();
      if (!/^\d+$/.test(raw)) {
        setFormError(`请为“${port.label}”填写 1–65535 的整数主机端口。`);
        return;
      }
      const number = Number(raw);
      if (!Number.isInteger(number) || number < 1 || number > 65535) {
        setFormError(`“${port.label}”的主机端口必须在 1–65535 之间。`);
        return;
      }
      const binding = `${port.protocol}:${number}`;
      const previous = bindings.get(binding);
      if (previous) {
        setFormError(`主机端口 ${number}/${port.protocol} 在本次安装中被“${previous}”与“${port.label}”重复使用。`);
        return;
      }
      bindings.set(binding, port.label);
      portBody[port.name] = number;
    }
    for (const port of template.ports) {
      const number = portBody[port.name];
      const conflict = installed.find((app) => app.ports.some((existing) => existing.hostPort === number && existing.protocol === port.protocol));
      if (conflict) {
        const label = conflict.name + (conflict.status === 'running' ? '' : '（已停止，仍保留端口映射）');
        setFormError(`主机端口 ${number}/${port.protocol} 已被“${label}”（@${conflict.id}）占用，请修改“${port.label}”的主机端口。`);
        return;
      }
    }

    const settings: Record<string, string> = {};
    for (const field of template.env) {
      const value = envValues[field.key] ?? '';
      if (field.type === 'number' && value.trim() !== '' && !/^-?\d+(?:\.\d+)?$/.test(value.trim())) {
        setFormError(`“${field.label}”必须是数字。`);
        return;
      }
      if (field.required && field.type !== 'boolean' && value.trim() === '') {
        setFormError(`请填写必填项：${field.label}。`);
        return;
      }
      settings[field.key] = field.type === 'number' ? value.trim() : value;
    }

    installingRef.current = true;
    setInstalling(true);
    setFormError(null);
    try {
      const created = await api<InstalledApp>('/apps/install', {
        method: 'POST',
        body: { templateId: template.id, instanceName: name, settings, ports: portBody, bindIp },
      });
      toast.success(`“${created.name}”已安装${created.status === 'running' ? '并启动' : ''}，实例 @${created.id}。`, '安装成功');
      setInstallTemplate(null);
      setInstanceName('');
      setPortValues({});
      setEnvValues({});
      setBindPreset(LOOPBACK_BIND);
      setBindCustom('');
    } catch (err) {
      const message = errorMessage(err);
      setFormError(message);
      toast.error(message, '安装失败');
    } finally {
      installingRef.current = false;
      setInstalling(false);
      refetch();
    }
  };

  const openPull = (reference = '') => {
    if (!admin || !engineReady) return;
    setPullReference(reference);
    setPullOpen(true);
  };

  const handlePullDone = (job: ImagePullJob) => {
    refetch();
    if (job.status === 'done') {
      toast.success(job.simulated ? `模拟拉取完成：“${job.reference}”已加入模拟镜像库。` : `“${job.reference}”已拉取到本机镜像库。`, '镜像已就绪');
    } else {
      toast.error(job.error ?? '镜像拉取失败。', '拉取镜像失败');
    }
  };

  return (
    <div className="page apps-page">
      <PageHeader
        eyebrow={<><ScanLine size={13} /> DOCKER STORE · PODMAN READY</>}
        title="Docker 商店"
        description="面向 Podman 引擎的容器应用商店，按 Docker 镜像分发，一键安装常见路由、NAS 与家庭服务。每个应用都是 Vantage 声明式的 Podman 容器模板：固定镜像、命名卷与桥接端口，不执行 ipk / apk、LuCI 插件或宿主脚本。"
        actions={
          <>
            {admin && (
              <>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => openPull('')}
                  disabled={!engineReady || loading}
                  title={!engineReady ? '容器引擎不可用，暂时无法拉取镜像' : '从镜像仓库拉取任意公开镜像到本机引擎'}
                >
                  <Download size={15} /> 拉取镜像
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleReload()}
                  disabled={reloading || loading}
                  title="重新读取本机插件目录中的 *.vapp.json 声明式清单"
                >
                  <RefreshCcw size={15} className={reloading ? 'spin' : undefined} />
                  重新扫描插件
                </button>
              </>
            )}
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing || (loading && !data)}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
          </>
        }
      />

      {loading && !data && <LoadingState label="正在读取应用模板与已安装实例…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {simulated ? (
            <Notice tone="info" title="演示模式 · Podman 兼容模拟引擎，不会拉取镜像或占用真实端口">
              安装、拉取镜像、启动、停止、重启、卸载与重新扫描都可放心体验；所有变更只写入本地演示状态。
            </Notice>
          ) : engineReady ? (
            <Notice tone="success" compact>
              已连接 <b className="apps-engine-name">{engineName === 'Docker' ? 'Docker 兼容引擎' : 'Podman 引擎'}</b> {engine?.version ?? '版本未知'}
              {engine?.apiVersion ? ` · API ${engine.apiVersion}` : ''} · 端点 <code className="mono">{displayEndpoint(engine?.endpoint)}</code>
            </Notice>
          ) : (
            <Notice tone="warning" title="容器引擎不可用">
              <div>{engine?.error ?? '未能连接本机容器引擎。'} 安装、启动、停止、重启与卸载已暂时禁用。</div>
              <div className="apps-socket-hint">
                实时模式通过本机 Podman 兼容 socket 连接：请确认 Podman 已安装并启动 API 服务，例如用户级 <code>systemctl --user enable --now podman.socket</code>，或临时运行 <code>podman system service --time=0</code>；随后刷新本页。
              </div>
            </Notice>
          )}

          {error && (
            <Notice tone="warning" compact title="刷新应用状态失败">
              {error} 当前显示的是上次读取的数据，可稍后点击“刷新”重试。
            </Notice>
          )}

          {data.pluginErrors.length > 0 && (
            <Notice tone="warning" title={`发现 ${data.pluginErrors.length} 个无效的本地插件清单`}>
              <ul className="apps-plugin-errors">
                {data.pluginErrors.map((item, index) => (
                  <li key={`${item.file}-${index}`}><code className="mono">{item.file}</code><span>{item.message}</span></li>
                ))}
              </ul>
            </Notice>
          )}

          {!publicHost && (
            <Notice
              tone={loopbackFallback ? 'info' : 'warning'}
              compact
              title={loopbackFallback ? '容器访问地址与 Cookie 隔离建议' : '尚未配置容器访问主机名'}
            >
              <div>
                {loopbackFallback
                  ? '尚未设置 CONTAINER_PUBLIC_HOST：当前通过本机回环地址访问控制台，“打开界面”会回退使用当前回环主机名，仅适合单机调试。'
                  : '尚未设置 CONTAINER_PUBLIC_HOST，且当前并非通过本机回环地址访问控制台：为避免生成错误或不可达的链接，“打开界面”已停用。请在服务端设置 CONTAINER_PUBLIC_HOST 后刷新。'}
              </div>
              <div>建议为控制台配置独立域名与 HTTPS，或设置 CONTAINER_PUBLIC_HOST，避免在同主机多端口间共享 Cookie 作用域。</div>
            </Notice>
          )}

          {!admin && (
            <Notice tone="info" compact>
              {canOperate
                ? '当前账号已获“托管容器操作与日志”权限：可以启动、停止和重启已安装应用；安装、拉取镜像、卸载与重新扫描插件仍仅限管理员。'
                : '当前账号未获“托管容器操作与日志”权限：Docker 商店为只读视图，可浏览模板与实例，但不能变更应用状态；安装、拉取镜像、卸载与重新扫描插件仅限管理员。'}
            </Notice>
          )}

          <section className="metric-strip apps-metrics" aria-label="Docker 商店概览">
            <div className="metric-tile">
              <span className="metric-icon tone-blue"><Boxes size={17} /></span>
              <div>
                <span>已安装应用</span>
                <strong>{formatCount(installed.length)}<small>个</small></strong>
                <em>{simulated ? '演示实例 · 声明式托管' : '由声明式模板托管'}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-green"><Activity size={17} /></span>
              <div>
                <span>运行中</span>
                <strong>{formatCount(runningCount)}<small>个</small></strong>
                <em>{simulated ? '模拟运行状态' : '当前正在运行'}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-slate"><PowerOff size={17} /></span>
              <div>
                <span>已停止</span>
                <strong>{formatCount(stoppedCount)}<small>个</small></strong>
                <em>未运行的应用实例</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-violet"><ScanLine size={17} /></span>
              <div>
                <span>可用模板</span>
                <strong>{formatCount(catalog.length)}<small>个</small></strong>
                <em>{localCount > 0 ? `内置 ${builtinCount} · 本地插件 ${localCount}` : `内置 ${builtinCount} 个`}</em>
              </div>
            </div>
          </section>

          <section className="card apps-installed" aria-labelledby="apps-installed-title">
            <header className="apps-panel-head">
              <div>
                <div className="apps-panel-title">
                  <Boxes size={16} />
                  <h2 id="apps-installed-title">已安装应用</h2>
                  <span className="table-count">{installed.length} 个实例</span>
                </div>
                <p className="apps-panel-sub">由声明式模板创建的实例；状态、健康与资源数据来自{simulated ? '模拟引擎' : engineName === 'Docker' ? ' Docker 兼容引擎' : ' Podman 引擎'}。</p>
              </div>
              {installed.length > 0 && (
                <div className="apps-health-summary" aria-label="应用健康概览">
                  {healthyCount > 0 && <span className="apps-health-pill is-ok"><i aria-hidden="true" />健康 {healthyCount}</span>}
                  {unhealthyCount > 0 && <span className="apps-health-pill is-bad"><i aria-hidden="true" />异常 {unhealthyCount}</span>}
                  {startingCount > 0 && <span className="apps-health-pill is-info"><i aria-hidden="true" />检查中 {startingCount}</span>}
                  {onlineUncheckedCount > 0 && <span className="apps-health-pill is-online" title="在线运行，但未配置健康检查或引擎未报告健康状态"><i aria-hidden="true" />在线 {onlineUncheckedCount}</span>}
                  {offlineCount > 0 && <span className="apps-health-pill is-offline"><i aria-hidden="true" />离线 {offlineCount}</span>}
                  {simulated && <span className="apps-health-pill is-sim">模拟数据</span>}
                </div>
              )}
            </header>

            {installed.length === 0 ? (
              <EmptyState
                icon={Boxes}
                title="还没有安装应用"
                description={
                  !engineReady && admin
                    ? '容器引擎当前不可用，恢复引擎连接并刷新后，即可从模板商店安装应用。'
                    : admin
                      ? '从下方模板商店选择常用路由服务，一键部署为声明式 Podman 容器。也可以先重新扫描插件，加载本机模板。'
                      : canOperate
                        ? '当前还没有已安装实例。安装应用需要管理员账号；已获“托管容器操作与日志”权限的账号可对已安装应用执行启动、停止与重启。'
                        : '当前还没有已安装实例。请管理员从模板商店选择常用路由服务并一键部署；启停应用需要“托管容器操作与日志”权限。'
                }
                action={admin && engineReady ? (
                  <button type="button" className="btn btn-primary" onClick={() => catalogRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })}>
                    <Download size={15} /> 浏览可安装模板
                  </button>
                ) : undefined}
              />
            ) : (
              <div className="apps-installed-body">
                <div className="apps-installed-grid">
                  {installed.map((app) => {
                    const meta = statusMeta(app.status);
                    const health = appHealthInfo(app.status, app.health);
                    const busy = actionBusy[app.id];
                    const openUrl = toBrowserUrl(app.webUrl, publicHost);
                    const hasWebUi = Boolean(app.webUrl);
                    const disabledReason = !engineReady
                      ? '容器引擎不可用，暂时无法操作应用'
                      : !canOperate
                        ? '当前账号未获“托管容器操作与日志”权限，无法启停应用'
                        : null;
                    const canStart = app.status === 'exited' || app.status === 'stopped' || app.status === 'created';
                    const canStop = app.status === 'running' || app.status === 'restarting';
                    const canRestart = app.status !== 'removing';
                    const actionTitle = (allowed: boolean, stateHint: string, idleTitle: string) => (
                      busy ? '正在处理该应用，请稍候…' : disabledReason ?? (allowed ? idleTitle : stateHint)
                    );
                    const actionDisabled = (allowed: boolean) => Boolean(busy) || Boolean(disabledReason) || !allowed;
                    return (
                      <article className="apps-installed-card" key={app.id} data-app={app.id}>
                        <div className="apps-installed-head">
                          <span className={cx('apps-icon', `apps-tone-${app.category}`)}><AppGlyph icon={app.icon} size={21} /></span>
                          <div className="apps-installed-title">
                            <div className="apps-installed-name-row">
                              <h3>{app.name}</h3>
                              <div className="apps-installed-badges">
                                <Badge tone={meta.tone} dot>{meta.label}</Badge>
                                <span className="apps-health-tip" title={health.title}><Badge tone={health.tone}>{health.label}</Badge></span>
                              </div>
                            </div>
                            <div className="apps-installed-sub">
                              <code title={`实例标识 @${app.id}`}>@{app.id}</code>
                              <span>v{app.version}</span>
                              <span className="apps-installed-status" title={app.statusText || meta.label}>{app.statusText || meta.label}</span>
                            </div>
                          </div>
                        </div>

                        <p className="apps-installed-desc" title={app.description}>{app.description}</p>

                        <div className="apps-installed-facts">
                          <div className="apps-fact apps-fact-image">
                            <span>镜像</span>
                            <code title={app.image}>{shortImage(app.image)}</code>
                          </div>
                          <div className="apps-fact">
                            <span>CPU</span>
                            <strong>{formatCpuPercent(app.cpuPercent)}</strong>
                          </div>
                          <div className="apps-fact">
                            <span>内存</span>
                            <strong>{formatBytes(app.memoryBytes)}</strong>
                          </div>
                        </div>
                        {app.simulated && (
                          <div className="apps-facts-note"><Info size={12} aria-hidden="true" /> CPU 与内存为模拟数据，由模拟引擎生成，不代表真实资源占用。</div>
                        )}

                        <div className="apps-installed-ports">
                          <span className="apps-ports-label">端口</span>
                          {app.ports.length > 0 ? (
                            <div className="apps-port-chips">
                              {app.ports.map((port) => {
                                const hostIp = port.hostIp && port.hostIp !== '0.0.0.0' && port.hostIp !== '::' ? `${port.hostIp}:` : '';
                                return (
                                  <code
                                    className="apps-port-chip"
                                    key={`${port.name}-${port.hostPort}-${port.containerPort}-${port.protocol}`}
                                    title={`主机 ${port.hostIp || '0.0.0.0'}:${port.hostPort} → 容器 ${port.containerPort}/${port.protocol}（${port.name}）`}
                                  >
                                    {hostIp}{port.hostPort} <span className="apps-port-arrow" aria-hidden="true">→</span> {port.containerPort}/{port.protocol}
                                  </code>
                                );
                              })}
                            </div>
                          ) : (
                            <span className="apps-muted-note">无主机端口映射</span>
                          )}
                        </div>

                        <footer className="apps-installed-foot">
                          {openUrl ? (
                            <a
                              className="btn btn-secondary btn-sm apps-open-btn"
                              href={openUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              title={!engineReady ? '容器引擎不可用，应用界面可能无法访问' : app.status === 'running' ? `在新标签页打开 ${openUrl}` : '应用当前未运行，界面可能无法访问'}
                            >
                              <ExternalLink size={14} /> 打开界面
                            </a>
                          ) : hasWebUi ? (
                            <span
                              className="apps-muted-note apps-host-unconfigured"
                              title={
                                publicHost
                                  ? `服务端配置的容器访问主机名（CONTAINER_PUBLIC_HOST）无效：${publicHost}`
                                  : '请设置 CONTAINER_PUBLIC_HOST，或通过本机回环地址访问控制台进行单机调试'
                              }
                            >
                              <Globe size={12} aria-hidden="true" /> 待配置访问主机（CONTAINER_PUBLIC_HOST）
                            </span>
                          ) : (
                            <span className="apps-muted-note">未提供 Web 界面</span>
                          )}
                          <div className="apps-installed-actions">
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs apps-control-btn apps-control-start"
                              onClick={() => void runAction(app, 'start')}
                              disabled={actionDisabled(canStart)}
                              title={actionTitle(canStart, app.status === 'removing' ? '应用正在移除，无法启动' : app.status === 'paused' ? '应用已暂停，请使用重启恢复' : '应用已在运行或正在重启', '启动应用')}
                            >
                              {busy === 'start' ? <Spinner size={13} /> : <Play size={13} />} 启动
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs apps-control-btn"
                              onClick={() => void runAction(app, 'stop')}
                              disabled={actionDisabled(canStop)}
                              title={actionTitle(canStop, '应用未在运行，无需停止', '停止应用')}
                            >
                              {busy === 'stop' ? <Spinner size={13} /> : <Square size={13} />} 停止
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs apps-control-btn"
                              onClick={() => void runAction(app, 'restart')}
                              disabled={actionDisabled(canRestart)}
                              title={actionTitle(canRestart, '应用正在移除，无法重启', '重启应用')}
                            >
                              {busy === 'restart' ? <Spinner size={13} /> : <RotateCw size={13} />} 重启
                            </button>
                            {admin && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-xs apps-uninstall-btn"
                                onClick={() => openUninstall(app)}
                                disabled={Boolean(busy) || !engineReady}
                                title={!engineReady ? '容器引擎不可用，暂时无法卸载' : busy ? '正在处理该应用，请稍候…' : `卸载应用 ${app.name}`}
                              >
                                <Trash2 size={13} /> 卸载
                              </button>
                            )}
                          </div>
                        </footer>
                      </article>
                    );
                  })}
                </div>
              </div>
            )}
          </section>

          <section className="card apps-catalog" ref={catalogRef} aria-labelledby="apps-catalog-title">
            <header className="apps-panel-head apps-catalog-head">
              <div>
                <div className="apps-panel-title">
                  <LayoutGrid size={16} />
                  <h2 id="apps-catalog-title">模板商店</h2>
                  <span className="table-count">{catalog.length} 个模板</span>
                </div>
                <p className="apps-panel-sub">按 Docker 镜像分发的声明式模板：固定镜像、命名卷与桥接端口；来自 Vantage 内置目录或本机插件目录。</p>
              </div>
              <div className="apps-catalog-tags">
                <Badge tone="neutral">内置 {formatCount(builtinCount)}</Badge>
                <Badge tone={localCount > 0 ? 'info' : 'neutral'}>本地插件 {formatCount(localCount)}</Badge>
              </div>
            </header>

            <div className="apps-catalog-toolbar">
              <SearchInput
                value={search}
                onChange={setSearch}
                placeholder="搜索模板名称、描述或标签…"
                ariaLabel="搜索应用模板"
                className="apps-search"
              />
              <div className="apps-cats" role="group" aria-label="按分类筛选模板">
                <button type="button" className={cx('apps-cat', category === 'all' && 'is-active')} aria-pressed={category === 'all'} onClick={() => setCategory('all')}>
                  <LayoutGrid size={13} aria-hidden="true" /> 全部 <span className="apps-cat-count">{catalog.length}</span>
                </button>
                {categories.map((item) => {
                  const info = CATEGORY_META[item];
                  const CategoryIcon = info.icon;
                  return (
                    <button
                      type="button"
                      key={item}
                      className={cx('apps-cat', category === item && 'is-active')}
                      aria-pressed={category === item}
                      onClick={() => setCategory(item)}
                    >
                      <CategoryIcon size={13} aria-hidden="true" /> {info.label} <span className="apps-cat-count">{catalog.filter((template) => template.category === item).length}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {filtering && catalog.length > 0 && (
              <div className="apps-result-bar" role="status">
                <span>
                  找到 <strong>{filteredTemplates.length}</strong> 个匹配模板
                  {category !== 'all' ? ` · ${CATEGORY_META[category].label}` : ''}
                  {search.trim() ? ` · 关键词“${search.trim()}”` : ''}
                </span>
                <button type="button" className="apps-text-btn" onClick={clearFilters}>清除筛选</button>
              </div>
            )}

            {catalog.length === 0 ? (
              <EmptyState
                icon={LayoutGrid}
                title="模板目录为空"
                description={admin ? '本机插件目录中还没有可用的声明式应用模板。可点击“重新扫描插件”重新读取，或检查插件目录配置。' : '本机插件目录中还没有可用的声明式应用模板，请联系管理员检查插件目录。'}
                action={admin ? (
                  <button type="button" className="btn btn-secondary" onClick={() => void handleReload()} disabled={reloading}>
                    <RefreshCcw size={15} className={reloading ? 'spin' : undefined} /> 重新扫描插件
                  </button>
                ) : undefined}
              />
            ) : filteredTemplates.length === 0 ? (
              <EmptyState
                icon={Search}
                title="没有匹配的模板"
                description="没有找到符合当前关键词或分类的模板，试试其他名称、标签，或切换回全部分类。"
                action={<button type="button" className="btn btn-secondary btn-sm" onClick={clearFilters}>清除筛选</button>}
              />
            ) : (
              <div className="apps-template-grid">
                {filteredTemplates.map((template) => {
                  const categoryInfo = CATEGORY_META[template.category] ?? CATEGORY_META.utility;
                  const canInstall = admin && engineReady;
                  const installLabel = !admin ? '仅管理员安装' : !engineReady ? '引擎不可用' : template.installedCount > 0 ? '再装一个' : '安装';
                  const shownPorts = template.ports.slice(0, 4);
                  const extraPorts = template.ports.slice(4);
                  return (
                    <article className="apps-template-card" key={template.id} data-template={template.id}>
                      <header className="apps-template-head">
                        <span className={cx('apps-icon', `apps-tone-${template.category}`)}><AppGlyph icon={template.icon} size={21} /></span>
                        <div className="apps-template-title">
                          <h3 title={template.name}>{template.name}</h3>
                          <div className="apps-template-sub">
                            <span className="mono">v{template.version}</span>
                            <Badge tone={template.source === 'builtin' ? 'neutral' : 'info'} className="apps-source-badge">{template.source === 'builtin' ? '内置模板' : '本地插件'}</Badge>
                            <span className="apps-template-cat">{categoryInfo.label}</span>
                          </div>
                        </div>
                      </header>

                      <p className="apps-template-desc" title={template.description}>{template.description}</p>

                      {template.tags.length > 0 && (
                        <div className="apps-tags" aria-label="模板标签">
                          {template.tags.map((tag, index) => <span className="apps-tag" key={`${tag}-${index}`}>#{tag}</span>)}
                        </div>
                      )}

                      <div className="apps-template-specs">
                        <div className="apps-spec-row">
                          <span className="apps-spec-label">镜像</span>
                          <div className="apps-spec-value apps-spec-image-cell">
                            <code className="apps-spec-image mono" title={template.image}>{template.image}</code>
                            {template.imagePresent ? (
                              <div className="apps-image-state is-ready" title="本机引擎已存在该镜像标签">
                                <Badge tone="success">镜像已就绪</Badge>
                                {template.imageSizeBytes !== null && <span className="apps-image-size">{formatBytes(template.imageSizeBytes)}</span>}
                              </div>
                            ) : (
                              <div className="apps-image-state is-missing" title="本机引擎尚未缓存该镜像，安装时将尝试拉取">
                                <Badge tone="info">安装时拉取镜像</Badge>
                              </div>
                            )}
                          </div>
                        </div>
                        <div className="apps-spec-row">
                          <span className="apps-spec-label">端口</span>
                          <div className="apps-spec-value apps-spec-ports">
                            {shownPorts.length > 0 ? (
                              <>
                                {shownPorts.map((port) => (
                                  <span className="apps-spec-port mono" key={port.name} title={`${port.label}：主机 ${port.hostPort}/${port.protocol} → 容器 ${port.containerPort}`}>
                                    {port.hostPort}<span aria-hidden="true">→</span>{port.containerPort}/{port.protocol}
                                  </span>
                                ))}
                                {extraPorts.length > 0 && (
                                  <span className="apps-spec-port apps-spec-more" title={extraPorts.map((port) => `${port.label}：${port.hostPort}→${port.containerPort}/${port.protocol}`).join('\n')}>+{extraPorts.length}</span>
                                )}
                              </>
                            ) : (
                              <span className="apps-spec-empty">不暴露主机端口</span>
                            )}
                          </div>
                        </div>
                        {template.minMemoryMB !== undefined && (
                          <div className="apps-spec-row">
                            <span className="apps-spec-label">内存</span>
                            <span className="apps-spec-value apps-spec-mem"><MemoryStick size={12} aria-hidden="true" /> 建议至少 {formatMemoryMb(template.minMemoryMB)}</span>
                          </div>
                        )}
                      </div>

                      <footer className="apps-template-foot">
                        <span
                          className="apps-installs"
                          title={template.installedIds.length > 0 ? `已安装实例：${template.installedIds.join('、')}` : '尚未安装任何实例'}
                        >
                          <Download size={12} aria-hidden="true" /> 已安装 {formatCount(template.installedCount)} 次
                        </span>
                        <div className="apps-template-actions">
                          {admin && !template.imagePresent && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm apps-template-pull"
                              onClick={() => openPull(template.image)}
                              disabled={!engineReady || loading}
                              title={!engineReady ? '容器引擎不可用，暂时无法拉取镜像' : `预填镜像 ${template.image} 并打开拉取窗口`}
                            >
                              <Download size={13} /> 拉取镜像
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-primary btn-sm apps-template-install"
                            onClick={() => openInstall(template)}
                            disabled={!canInstall}
                            title={!admin ? '仅管理员可以安装应用模板' : !engineReady ? '容器引擎不可用，暂时无法安装' : template.installedCount > 0 ? `使用 ${template.name} 模板再安装一个实例` : `安装 ${template.name}`}
                          >
                            {admin ? <Download size={14} /> : <Lock size={14} />}
                            {installLabel}
                          </button>
                        </div>
                      </footer>
                    </article>
                  );
                })}
              </div>
            )}

            <div className="apps-catalog-foot">
              <ShieldCheck size={14} aria-hidden="true" />
              <span>
                <strong>VA 清单兼容边界：</strong>模板按 Docker 镜像分发，但使用 Vantage 自有的声明式 App Manifest v1（并非 Docker Compose 定义），不原生兼容 iStoreOS / OpenWrt 的 ipk、apk、LuCI 插件或安装脚本。模板只能声明固定镜像、命名卷、桥接端口与环境变量，不支持特权容器、host 网络或任意宿主路径。
              </span>
            </div>
          </section>

          <Modal
            open={Boolean(installTemplate)}
            onClose={() => { if (!installing) setInstallTemplate(null); }}
            title={installTemplate ? `安装 ${installTemplate.name}` : '安装应用'}
            subtitle="配置实例标识、端口映射与环境变量；提交后由容器引擎创建并启动实例。"
            icon={installTemplate ? <AppGlyph icon={installTemplate.icon} size={20} /> : <Download size={20} />}
            size="lg"
            closeDisabled={installing}
            footer={
              <>
                <button type="button" className="btn btn-secondary" onClick={() => { if (!installing) setInstallTemplate(null); }} disabled={installing}>取消</button>
                <button type="submit" form="app-install-form" className="btn btn-primary" disabled={installing}>
                  {installing ? <Spinner size={15} /> : <Download size={15} />}
                  {installing ? '正在安装…' : '安装并启动'}
                </button>
              </>
            }
          >
            {installTemplate && (
              <form id="app-install-form" className="form-stack apps-install-form" onSubmit={(event) => void handleInstall(event)} noValidate>
                <div className="apps-install-summary">
                  <span className={cx('apps-icon', `apps-tone-${installTemplate.category}`)}><AppGlyph icon={installTemplate.icon} size={21} /></span>
                  <div className="apps-install-summary-copy">
                    <p>{installTemplate.description}</p>
                    <div className="apps-install-meta">
                      <Badge tone={installTemplate.source === 'builtin' ? 'neutral' : 'info'} className="apps-source-badge">{installTemplate.source === 'builtin' ? '内置模板' : '本地插件'}</Badge>
                      <span className="apps-summary-meta-item mono">v{installTemplate.version}</span>
                      <span className="apps-summary-meta-item">{CATEGORY_META[installTemplate.category]?.label ?? '应用'}</span>
                      {installTemplate.minMemoryMB !== undefined && (
                        <span className="apps-summary-meta-item"><MemoryStick size={12} aria-hidden="true" /> 建议至少 {formatMemoryMb(installTemplate.minMemoryMB)} 内存</span>
                      )}
                    </div>
                  </div>
                </div>

                {installTemplate.notes && installTemplate.notes.length > 0 && (
                  <ul className="apps-install-notes" aria-label="模板使用说明">
                    {installTemplate.notes.map((note, index) => <li key={`${index}-${note}`}>{note}</li>)}
                  </ul>
                )}

                <label className="field">
                  <span className="field-label"><span>实例标识 <em>*</em></span><code className="apps-env-key">instance</code></span>
                  <input
                    className="input mono"
                    value={instanceName}
                    onChange={(event) => { setInstanceName(event.target.value); if (formError) setFormError(null); }}
                    placeholder="例如 adguard-2"
                    maxLength={24}
                    disabled={installing}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    aria-describedby="apps-instance-hint"
                    data-autofocus
                  />
                  <span className="field-hint" id="apps-instance-hint">
                    小写字母开头，仅含小写字母、数字和短横线，最长 24 个字符且不能以短横线结尾。容器名将为 <code className="mono">vantage-{instanceName.trim() || '…'}</code>；同名实例不可重复。
                  </span>
                </label>

                {installTemplate.ports.length > 0 && (
                  <div className="apps-form-block apps-bind-block">
                    <div className="form-section-label"><Network size={14} /> 监听地址 <span>所有映射端口统一绑定此地址，默认仅本机</span></div>
                    <div className="apps-bind-grid">
                      <label className="field">
                        <span className="field-label"><span>监听地址预设 <em>*</em></span><code className="apps-env-key">bindIp</code></span>
                        <select
                          id="app-bind-ip-preset"
                          className="select"
                          value={bindPreset}
                          onChange={(event) => {
                            const next = event.target.value as BindIpPreset;
                            setBindPreset(next);
                            if (next !== 'custom') setBindCustom('');
                            if (formError) setFormError(null);
                          }}
                          disabled={installing}
                          aria-describedby="apps-bind-hint"
                        >
                          <option value="127.0.0.1">127.0.0.1（仅本机/反向代理，推荐）</option>
                          <option value="0.0.0.0">0.0.0.0（全部网口，注意软路由防火墙）</option>
                          <option value="custom">自定义 IPv4 地址…</option>
                        </select>
                        <span className="field-hint" id="apps-bind-hint">默认监听 127.0.0.1；如需局域网或公网访问，请显式选择并确认防火墙策略。</span>
                      </label>
                      {bindPreset === 'custom' && (
                        <label className="field">
                          <span className="field-label"><span>自定义 IPv4 地址 <em>*</em></span><code className="apps-env-key">IPv4</code></span>
                          <input
                            id="app-bind-ip-custom"
                            className="input mono"
                            value={bindCustom}
                            onChange={(event) => { setBindCustom(event.target.value); if (formError) setFormError(null); }}
                            placeholder="例如 192.168.1.10"
                            maxLength={15}
                            inputMode="decimal"
                            autoComplete="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            disabled={installing}
                            aria-invalid={bindCustom.trim() !== '' && !isValidIPv4(bindCustom.trim())}
                            aria-label="自定义监听 IPv4 地址"
                          />
                          <span className="field-hint">仅接受合法 IPv4 点分十进制地址（例如 192.168.1.10）；不会自动回退到其他地址。</span>
                        </label>
                      )}
                    </div>
                    {bindIp === ALL_INTERFACES_BIND ? (
                      <div className="apps-bind-warning" role="alert">
                        <Notice tone="warning" compact title="高风险：0.0.0.0 会将应用端口暴露到全部网口">
                          在软路由/多网卡宿主机上可能通过 <code>PREROUTING</code> DNAT 绕过 VyOS <code>INPUT</code> 防火墙。请确认宿主防火墙与转发策略，或改用 <code>127.0.0.1</code> 并配置反向代理。
                        </Notice>
                      </div>
                    ) : bindIp === LOOPBACK_BIND ? (
                      <p className="apps-bind-note">
                        <ShieldCheck size={13} aria-hidden="true" /> 推荐：仅监听本机回环地址 <code className="mono">127.0.0.1</code>，外部访问请通过反向代理；当前安装后将绑定 <code className="mono">127.0.0.1</code>。
                      </p>
                    ) : (
                      <p className="apps-bind-note">
                        <Info size={13} aria-hidden="true" /> 当前安装后所有映射端口将绑定到 <code className="mono">{bindCustom.trim() || '（待填写）'}</code>。
                      </p>
                    )}
                  </div>
                )}

                {installTemplate.ports.length > 0 && (
                  <div className="apps-form-block">
                    <div className="form-section-label"><Network size={14} /> 端口映射 <span>宿主机端口可修改，容器端口与协议固定</span></div>
                    <div className="apps-port-list">
                      {installTemplate.ports.map((port) => (
                        <div className="apps-port-row" key={port.name}>
                          <div className="apps-port-info">
                            <strong>{port.label}</strong>
                            <span className="mono">{port.name}</span>
                          </div>
                          <input
                            className="input mono apps-port-input"
                            type="number"
                            min={1}
                            max={65535}
                            step={1}
                            inputMode="numeric"
                            value={portValues[port.name] ?? ''}
                            onChange={(event) => updatePort(port.name, event.target.value)}
                            disabled={installing}
                            aria-label={`${port.label}的主机端口`}
                          />
                          <div className="apps-port-target" title={`映射到容器端口 ${port.containerPort}/${port.protocol}`}>
                            <span className="apps-port-arrow" aria-hidden="true">→</span>
                            <span>容器</span>
                            <code className="mono">{port.containerPort}/{port.protocol}</code>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {installTemplate.env.length > 0 && (
                  <div className="apps-form-block">
                    <div className="form-section-label"><Terminal size={14} /> 环境变量 <span>提交时统一以字符串传给容器；带 * 为必填</span></div>
                    <div className="apps-env-grid">
                      {installTemplate.env.map((field) => {
                        const value = envValues[field.key] ?? '';
                        if (field.type === 'boolean') {
                          return (
                            <div className="field apps-boolean-field" key={field.key}>
                              <div className="apps-boolean-copy">
                                <span className="field-label"><span>{field.label}{field.required && <em>*</em>}</span><code className="apps-env-key" title={field.key}>{field.key}</code></span>
                                {field.description && <span className="field-hint">{field.description}</span>}
                              </div>
                              <Switch
                                checked={value === 'true'}
                                onChange={(next) => updateEnv(field.key, next ? 'true' : 'false')}
                                disabled={installing}
                                label={field.label}
                                title={field.description ?? field.label}
                              />
                            </div>
                          );
                        }
                        return (
                          <label className="field" key={field.key}>
                            <span className="field-label"><span>{field.label}{field.required && <em>*</em>}</span><code className="apps-env-key" title={field.key}>{field.key}</code></span>
                            {field.type === 'select' ? (
                              <select className="select" value={value} onChange={(event) => updateEnv(field.key, event.target.value)} disabled={installing}>
                                {!field.required && <option value="">不设置（可选）</option>}
                                {(field.options ?? []).map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
                              </select>
                            ) : (
                              <input
                                className={cx('input', field.type !== 'text' && 'mono')}
                                type={field.type === 'password' ? 'password' : field.type === 'number' ? 'number' : 'text'}
                                value={value}
                                onChange={(event) => updateEnv(field.key, event.target.value)}
                                step={field.type === 'number' ? 'any' : undefined}
                                inputMode={field.type === 'number' ? 'decimal' : undefined}
                                autoComplete={field.type === 'password' ? 'new-password' : 'off'}
                                spellCheck={false}
                                maxLength={field.type === 'password' ? 512 : field.type === 'text' ? 256 : undefined}
                                disabled={installing}
                              />
                            )}
                            {field.description && <span className="field-hint">{field.description}</span>}
                          </label>
                        );
                      })}
                    </div>
                  </div>
                )}

                <div className="apps-form-block">
                  <div className="form-section-label"><Database size={14} /> 命名卷 <span>随实例创建或复用，卸载时默认保留</span></div>
                  {installTemplate.volumes.length > 0 ? (
                    <div className="apps-volume-list">
                      {installTemplate.volumes.map((volume) => {
                        const volumeName = `vantage-${previewInstance}-${volume.name}`;
                        return (
                          <div className="apps-volume-row" key={volume.name}>
                            <div className="apps-volume-copy">
                              <strong>{volume.label}</strong>
                              {volume.description && <span>{volume.description}</span>}
                            </div>
                            <div className="apps-volume-paths">
                              <code className="mono" title={volumeName}>{volumeName}</code>
                              <span aria-hidden="true">→</span>
                              <code className="mono" title={volume.containerPath}>{volume.containerPath}</code>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="apps-muted-note">此模板不使用持久化命名卷。</p>
                  )}
                </div>

                {formError && <Notice tone="danger" compact>{formError}</Notice>}

                <div className="apps-install-hints">
                  {simulated ? (
                    <Notice tone="info" compact>
                      演示模式：安装只写入模拟引擎状态，不会拉取镜像、写入磁盘或占用真实端口。
                    </Notice>
                  ) : (
                    <Notice tone="warning" compact>
                      实时模式：安装会通过 {engineName === 'Docker' ? 'Docker 兼容引擎' : 'Podman'} 真实拉取镜像、创建命名卷并映射主机端口，请确认镜像仓库可达且端口未被占用。
                    </Notice>
                  )}
                  <Notice tone="info" compact>
                    <ShieldCheck size={13} className="apps-inline-icon" aria-hidden="true" /> 仅管理员可安装。模板只能使用清单声明的固定镜像、命名卷和桥接端口，不支持特权容器、host 网络、任意宿主路径或安装脚本。
                  </Notice>
                </div>
              </form>
            )}
          </Modal>

          <ConfirmDialog
            open={Boolean(uninstallTarget)}
            title={uninstallTarget ? `卸载“${uninstallTarget.name}”？` : '卸载应用？'}
            description={uninstallTarget ? (
              <>
                将停止并移除容器 <strong className="mono">{uninstallTarget.containerName}</strong>，并从 Docker 商店移除实例 <strong>@{uninstallTarget.id}</strong>。
                {removeVolumes && uninstallTarget.volumes.length > 0
                  ? ' 应用专属命名卷也会一并删除，其中的数据无法恢复。'
                  : ' 默认保留应用专属命名卷，之后重新安装同名实例仍可使用原有数据。'}
              </>
            ) : undefined}
            confirmLabel={removeVolumes && uninstallTarget && uninstallTarget.volumes.length > 0 ? '卸载并删除卷' : '卸载并保留卷'}
            tone="danger"
            busy={uninstalling}
            onClose={() => { if (!uninstalling) setUninstallTarget(null); }}
            onConfirm={() => void handleUninstall()}
          >
            {uninstallTarget && (
              <div className="apps-uninstall-options">
                <label className={cx('apps-check', removeVolumes && uninstallTarget.volumes.length > 0 && 'is-danger')}>
                  <input
                    type="checkbox"
                    checked={removeVolumes && uninstallTarget.volumes.length > 0}
                    disabled={uninstalling || uninstallTarget.volumes.length === 0}
                    onChange={(event) => setRemoveVolumes(event.target.checked)}
                  />
                  <span>
                    <strong>同时删除应用专属命名卷（不可恢复）</strong>
                    <small>{uninstallTarget.volumes.length > 0 ? '保持不勾选时仅移除容器与实例记录，命名卷会保留供以后恢复使用。' : '该实例没有声明应用专属命名卷，卸载不会删除持久化数据。'}</small>
                  </span>
                </label>
                <div className="apps-uninstall-volumes">
                  <span>{uninstallTarget.volumes.length > 0 ? '相关命名卷' : '命名卷'}</span>
                  {uninstallTarget.volumes.length > 0 ? uninstallTarget.volumes.map((volume) => (
                    <code
                      className={cx('mono', removeVolumes && 'is-removing')}
                      key={`${volume.name}-${volume.mountPath}`}
                      title={`挂载到 ${volume.mountPath}`}
                    >
                      {volume.name}
                    </code>
                  )) : <em>该实例没有应用专属命名卷</em>}
                </div>
              </div>
            )}
          </ConfirmDialog>
        </>
      )}

      <ContainerPullDialog
        open={pullOpen}
        onClose={() => setPullOpen(false)}
        initialReference={pullReference}
        onDone={handlePullDone}
        canPull={admin && engineReady}
      />
    </div>
  );
}
