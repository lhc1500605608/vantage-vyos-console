import { useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertTriangle,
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
  RefreshCw,
  RefreshCcw,
  RotateCw,
  Route,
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
  Segmented,
  Spinner,
  Switch,
} from '../components/ui';
import { api, errorMessage } from '../api';
import { isAdmin as isAdminRole, useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { ContainerPullDialog } from '../components/ContainerPullDialog';
import { RegistryBrowser } from '../components/RegistryBrowser';
import '../styles/store.css';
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
        return { kind: 'healthy', label: '健康', tone: 'success', title: '健康检查通过' };
      case 'unhealthy':
        return { kind: 'unhealthy', label: '健康检查异常', tone: 'danger', title: '健康检查未通过' };
      case 'starting':
        return { kind: 'starting', label: '健康检查中', tone: 'info', title: '健康检查尚未就绪' };
      case 'none':
        return { kind: 'online', label: '在线运行', tone: 'neutral', title: '运行中，未配置健康检查' };
      default:
        return { kind: 'online', label: '在线运行', tone: 'neutral', title: '运行中，无健康检查信息' };
    }
  }
  if (status === 'restarting') return { kind: 'offline', label: '离线', tone: 'neutral', title: '正在重启' };
  if (status === 'paused') return { kind: 'offline', label: '离线', tone: 'neutral', title: '已暂停' };
  return { kind: 'offline', label: '离线', tone: 'neutral', title: '未在运行' };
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
  const { user, meta } = useAuth();
  const toast = useToast();
  const admin = isAdminRole(user?.role);
  const canOperate = hasPermission(user, 'containers.managed.operate');
  const { data, error, loading, refreshing, refetch } = useApi<AppCenterData>('/apps', { refreshMs: 15000 });
  const catalogRef = useRef<HTMLElement>(null);

  const [storeTab, setStoreTab] = useState<'installed' | 'catalog' | 'registry' | null>(null);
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
  const publicHost = data?.publicHost || (typeof window !== 'undefined' && window.location.hostname ? window.location.hostname : null);
  const consoleHostname = typeof window === 'undefined' ? null : window.location.hostname;
  const loopbackFallback = isLoopbackHost(consoleHostname);
  const bindIp = bindPreset === 'custom' ? bindCustom.trim() : bindPreset;
  const engineReady = Boolean(engine?.available);
  const installed = data?.installed ?? [];
  const catalog = data?.catalog ?? [];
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
        toast.warning(`已加载 ${result.loaded} 个模板，${result.errors.length} 个清单无效，详见页面提示。`, '扫描完成');
      } else {
        toast.success(`已加载 ${result.loaded} 个模板。`, '扫描完成');
      }
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '扫描插件失败');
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
        remove ? `“${target.name}”已卸载，命名卷已删除，数据无法恢复。` : `“${target.name}”已卸载，命名卷已保留。`,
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
      setFormError('容器引擎不可用，无法安装。');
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
        setFormError('请填写自定义 IPv4 地址。');
        return;
      }
      if (!isValidIPv4(bindCustom.trim())) {
        setFormError('监听地址须为合法 IPv4 地址（如 192.168.1.10）。');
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
        setFormError(`请为“${port.label}”填写 1–65535 的整数端口。`);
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
        setFormError(`主机端口 ${number}/${port.protocol} 被“${previous}”与“${port.label}”重复使用。`);
        return;
      }
      bindings.set(binding, port.label);
      portBody[port.name] = number;
    }
    for (const port of template.ports) {
      const number = portBody[port.name];
      const conflict = installed.find((app) => app.ports.some((existing) => existing.hostPort === number && existing.protocol === port.protocol));
      if (conflict) {
        const label = conflict.name + (conflict.status === 'running' ? '' : '（已停止）');
        setFormError(`主机端口 ${number}/${port.protocol} 已被“${label}”（@${conflict.id}）占用，请修改“${port.label}”的端口。`);
        return;
      }
    }

    const settings: Record<string, string> = {};
    for (const field of template.env) {
      const value = envValues[field.key] ?? '';
      if (field.type === 'number' && value.trim() !== '' && !/^-?\d+(?:\.\d+)?$/.test(value.trim())) {
        setFormError(`“${field.label}”须为数字。`);
        return;
      }
      if (field.required && field.type !== 'boolean' && value.trim() === '') {
        setFormError(`请填写“${field.label}”。`);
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
      setStoreTab('installed');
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
      toast.success(job.simulated ? `“${job.reference}”已就绪。` : `“${job.reference}”已拉取到本机。`, '镜像已就绪');
    } else {
      toast.error(job.error ?? '拉取失败。', '拉取镜像失败');
    }
  };

  const hasRegistry = meta?.features?.registry === true;
  const activeStoreTab: 'installed' | 'catalog' | 'registry' = (() => {
    if (storeTab === 'registry' && !hasRegistry) return 'catalog';
    if (storeTab) return storeTab;
    return installed.length > 0 ? 'installed' : 'catalog';
  })();

  const storeTabOptions = [
    { value: 'installed' as const, label: '已安装', count: installed.length },
    { value: 'catalog' as const, label: '模板商店', count: catalog.length },
    ...(hasRegistry ? [{ value: 'registry' as const, label: '镜像搜索' }] : []),
  ];

  return (
    <div className="page apps-page">
      <PageHeader
        title="Docker 商店"
        description="容器应用与模板管理"
        actions={
          <>
            {admin && (
              <>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => openPull('')}
                  disabled={!engineReady || loading}
                  title={!engineReady ? '容器引擎不可用' : '从镜像仓库拉取公开镜像'}
                >
                  <Download size={15} /> 拉取镜像
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleReload()}
                  disabled={reloading || loading}
                  title="重新扫描本机插件目录"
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

      {loading && !data && <LoadingState label="正在加载应用…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {!engineReady && (
            <div className="store-engine-alert" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <div className="store-engine-alert-copy">
                <strong>容器引擎不可用</strong>
                <span>
                  {engine?.error ?? '无法连接本机容器引擎。'} 安装与实例操作已暂停。请确认 Podman 服务已启动，例如 <code>systemctl --user enable --now podman.socket</code>。
                </span>
              </div>
              <button type="button" className="btn btn-secondary btn-sm store-engine-retry" onClick={refetch} disabled={refreshing}>
                <RefreshCw size={14} className={refreshing ? 'spin' : undefined} /> 重试
              </button>
            </div>
          )}

          {error && (
            <Notice tone="warning" compact title="刷新应用状态失败">
              {error}，当前为上次数据。
            </Notice>
          )}

          {data.pluginErrors.length > 0 && (
            <Notice tone="warning" compact title={`${data.pluginErrors.length} 个插件清单无效`}>
              <ul className="store-plugin-errors">
                {data.pluginErrors.map((item, index) => (
                  <li key={`${item.file}-${index}`}><code className="mono">{item.file}</code><span>{item.message}</span></li>
                ))}
              </ul>
            </Notice>
          )}

          {!publicHost && !loopbackFallback && (
            <Notice tone="warning" compact>
              未设置 CONTAINER_PUBLIC_HOST，“打开界面”不可用；请配置后刷新。
            </Notice>
          )}

          {!admin && (
            <Notice tone="info" compact>
              {canOperate
                ? '当前账号可启动、停止和重启应用；安装、卸载等操作仅限管理员。'
                : '只读视图：启停应用需“托管容器操作与日志”权限，安装与卸载仅限管理员。'}
            </Notice>
          )}

          <div className="store-tabs-row">
            <Segmented
              ariaLabel="Docker 商店分栏"
              value={activeStoreTab}
              onChange={setStoreTab}
              options={storeTabOptions}
            />
            {activeStoreTab === 'installed' && installed.length > 0 && (
              <div className="store-health-summary" aria-label="应用健康概览">
                {healthyCount > 0 && <span className="store-health-chip is-healthy"><i aria-hidden="true" />健康 {healthyCount}</span>}
                {unhealthyCount > 0 && <span className="store-health-chip is-unhealthy"><i aria-hidden="true" />异常 {unhealthyCount}</span>}
                {startingCount > 0 && <span className="store-health-chip is-starting"><i aria-hidden="true" />检查中 {startingCount}</span>}
                {onlineUncheckedCount > 0 && <span className="store-health-chip is-online" title="运行中，未配置健康检查或无健康数据"><i aria-hidden="true" />在线 {onlineUncheckedCount}</span>}
                {offlineCount > 0 && <span className="store-health-chip is-offline"><i aria-hidden="true" />离线 {offlineCount}</span>}
              </div>
            )}
          </div>

          {activeStoreTab === 'installed' && (
          <section className="apps-installed store-installed" aria-labelledby="apps-installed-title">
            <header className="store-section-head">
              <h2 className="store-section-title" id="apps-installed-title">已安装应用 ({installed.length})</h2>
            </header>

            {installed.length === 0 ? (
              <EmptyState
                icon={Boxes}
                title="还没有安装应用"
                description={
                  !engineReady && admin
                    ? '容器引擎恢复后即可安装应用。'
                    : admin
                      ? '从下方模板或镜像仓库选择应用安装。'
                      : canOperate
                        ? '暂无已安装应用，安装需要管理员账号。'
                        : '暂无已安装应用，请联系管理员安装。'
                }
                action={admin && engineReady ? (
                  <button type="button" className="btn btn-primary" onClick={() => setStoreTab('catalog')}>
                    <Download size={15} /> 浏览可安装模板
                  </button>
                ) : undefined}
              />
            ) : (
              <div className="store-installed-grid">
                {installed.map((app) => {
                  const meta = statusMeta(app.status);
                  const health = appHealthInfo(app.status, app.health);
                  const busy = actionBusy[app.id];
                  const openUrl = toBrowserUrl(app.webUrl, publicHost);
                  const hasWebUi = Boolean(app.webUrl);
                  const disabledReason = !engineReady
                    ? '容器引擎不可用'
                    : !canOperate
                      ? '缺少“托管容器操作与日志”权限'
                      : null;
                  const canStart = app.status === 'exited' || app.status === 'stopped' || app.status === 'created';
                  const canStop = app.status === 'running' || app.status === 'restarting';
                  const canRestart = app.status !== 'removing';
                  const actionTitle = (allowed: boolean, stateHint: string, idleTitle: string) => (
                    busy ? '正在处理…' : disabledReason ?? (allowed ? idleTitle : stateHint)
                  );
                  const actionDisabled = (allowed: boolean) => Boolean(busy) || Boolean(disabledReason) || !allowed;
                  return (
                    <article className="apps-installed-card" key={app.id} data-app={app.id}>
                      <header className="store-app-head">
                        <span className="store-icon"><AppGlyph icon={app.icon} size={19} /></span>
                        <div className="store-app-title">
                          <div className="store-app-name-row">
                            <h3>{app.name}</h3>
                            <div className="store-app-badges">
                              <Badge tone={meta.tone} dot>{meta.label}</Badge>
                              <span className="store-health-tip" title={health.title}><Badge tone={health.tone}>{health.label}</Badge></span>
                            </div>
                          </div>
                          <div className="store-app-sub">
                            <code title={`实例标识 @${app.id}`}>@{app.id}</code>
                            <span>{app.templateId.startsWith('registry:') ? app.version : `v${app.version}`}</span>
                            <span className="apps-installed-status" title={app.statusText || meta.label}>{app.statusText || meta.label}</span>
                          </div>
                        </div>
                      </header>

                      <p className="store-app-desc" title={app.description}>{app.description}</p>

                      <dl className="store-app-meta" aria-label="镜像与资源占用">
                        <div className="store-meta-item store-meta-image">
                          <dt>镜像</dt>
                          <dd><code title={app.image}>{shortImage(app.image)}</code></dd>
                        </div>
                        <div className="store-meta-item">
                          <dt>CPU</dt>
                          <dd>{formatCpuPercent(app.cpuPercent)}</dd>
                        </div>
                        <div className="store-meta-item">
                          <dt>内存</dt>
                          <dd>{formatBytes(app.memoryBytes)}</dd>
                        </div>
                      </dl>

                      <div className="store-app-ports">
                        <span className="store-ports-label">端口</span>
                        {app.ports.length > 0 ? (
                          <div className="store-port-chips">
                            {app.ports.map((port) => {
                              const hostIp = port.hostIp && port.hostIp !== '0.0.0.0' && port.hostIp !== '::' ? `${port.hostIp}:` : '';
                              return (
                                <code
                                  className="store-port-chip"
                                  key={`${port.name}-${port.hostPort}-${port.containerPort}-${port.protocol}`}
                                  title={`主机 ${port.hostIp || '0.0.0.0'}:${port.hostPort} → 容器 ${port.containerPort}/${port.protocol}（${port.name}）`}
                                >
                                  {hostIp}{port.hostPort} <span className="store-port-arrow" aria-hidden="true">→</span> {port.containerPort}/{port.protocol}
                                </code>
                              );
                            })}
                          </div>
                        ) : (
                          <span className="store-muted">无主机端口映射</span>
                        )}
                      </div>

                      <footer className="store-app-foot">
                        {openUrl ? (
                          <a
                            className="btn btn-secondary btn-sm store-open-btn"
                            href={openUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            title={!engineReady ? '容器引擎不可用，界面可能无法打开' : app.status === 'running' ? `在新标签页打开 ${openUrl}` : '应用未运行，界面可能无法打开'}
                          >
                            <ExternalLink size={14} /> 打开界面
                          </a>
                        ) : hasWebUi ? (
                          <span
                            className="store-host-note"
                            title={
                              publicHost
                                ? `CONTAINER_PUBLIC_HOST 无效：${publicHost}`
                                : '请设置 CONTAINER_PUBLIC_HOST'
                            }
                          >
                            <Globe size={12} aria-hidden="true" /> 待配置 CONTAINER_PUBLIC_HOST
                          </span>
                        ) : (
                          <span className="store-host-note">未提供 Web 界面</span>
                        )}
                        <div className="store-actions">
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs store-action apps-control-start"
                            onClick={() => void runAction(app, 'start')}
                            disabled={actionDisabled(canStart)}
                            title={actionTitle(canStart, app.status === 'removing' ? '正在移除，无法启动' : app.status === 'paused' ? '已暂停，请重启恢复' : '已在运行或正在重启', '启动')}
                          >
                            {busy === 'start' ? <Spinner size={13} /> : <Play size={13} />} 启动
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs store-action"
                            onClick={() => void runAction(app, 'stop')}
                            disabled={actionDisabled(canStop)}
                            title={actionTitle(canStop, '未在运行', '停止')}
                          >
                            {busy === 'stop' ? <Spinner size={13} /> : <Square size={13} />} 停止
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs store-action"
                            onClick={() => void runAction(app, 'restart')}
                            disabled={actionDisabled(canRestart)}
                            title={actionTitle(canRestart, '正在移除，无法重启', '重启')}
                          >
                            {busy === 'restart' ? <Spinner size={13} /> : <RotateCw size={13} />} 重启
                          </button>
                          {admin && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs store-action store-action-danger"
                              onClick={() => openUninstall(app)}
                              disabled={Boolean(busy) || !engineReady}
                              title={!engineReady ? '容器引擎不可用' : busy ? '正在处理…' : `卸载 ${app.name}`}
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
            )}
          </section>
          )}

          {activeStoreTab === 'registry' && hasRegistry && (
            <RegistryBrowser
              engineReady={engineReady}
              installedIds={installed.map((app) => app.id)}
              defaultBindIp={data.defaultBindIp?.trim() || '127.0.0.1'}
              onInstalled={() => {
                setStoreTab('installed');
                refetch();
              }}
            />
          )}

          {activeStoreTab === 'catalog' && (
          <section className="store-catalog" ref={catalogRef} aria-labelledby="apps-catalog-title">
            <header className="store-section-head">
              <h2 className="store-section-title" id="apps-catalog-title">模板商店 ({catalog.length})</h2>
              <div className="store-catalog-tags">
                <span className="store-stat-chip">内置 {formatCount(builtinCount)}</span>
                <span className="store-stat-chip">本地插件 {formatCount(localCount)}</span>
              </div>
            </header>

            <div className="store-toolbar">
              <SearchInput
                value={search}
                onChange={setSearch}
                placeholder="搜索模板…"
                ariaLabel="搜索应用模板"
                className="store-search"
              />
              <div className="store-cats" role="group" aria-label="按分类筛选模板">
                <button type="button" className={cx('store-cat', category === 'all' && 'is-active')} aria-pressed={category === 'all'} onClick={() => setCategory('all')}>
                  <LayoutGrid size={13} aria-hidden="true" /> 全部 <span className="store-cat-count">{catalog.length}</span>
                </button>
                {categories.map((item) => {
                  const info = CATEGORY_META[item];
                  const CategoryIcon = info.icon;
                  return (
                    <button
                      type="button"
                      key={item}
                      className={cx('store-cat', category === item && 'is-active')}
                      aria-pressed={category === item}
                      onClick={() => setCategory(item)}
                    >
                      <CategoryIcon size={13} aria-hidden="true" /> {info.label} <span className="store-cat-count">{catalog.filter((template) => template.category === item).length}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {filtering && catalog.length > 0 && (
              <div className="store-result-bar" role="status">
                <span>
                  找到 <strong>{filteredTemplates.length}</strong> 个匹配模板
                  {category !== 'all' ? ` · ${CATEGORY_META[category].label}` : ''}
                  {search.trim() ? ` · 关键词“${search.trim()}”` : ''}
                </span>
                <button type="button" className="store-text-btn" onClick={clearFilters}>清除筛选</button>
              </div>
            )}

            {catalog.length === 0 ? (
              <EmptyState
                icon={LayoutGrid}
                title="模板目录为空"
                description={admin ? '暂无可用模板，可重新扫描插件。' : '暂无可用模板，请联系管理员。'}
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
                description="换个关键词或分类试试。"
                action={<button type="button" className="btn btn-secondary btn-sm" onClick={clearFilters}>清除筛选</button>}
              />
            ) : (
              <div className="store-template-grid">
                {filteredTemplates.map((template) => {
                  const categoryInfo = CATEGORY_META[template.category] ?? CATEGORY_META.utility;
                  const canInstall = admin && engineReady;
                  const installLabel = !admin ? '仅管理员安装' : !engineReady ? '引擎不可用' : template.installedCount > 0 ? '再装一个' : '安装';
                  const shownPorts = template.ports.slice(0, 4);
                  const extraPorts = template.ports.slice(4);
                  return (
                    <article className="store-template-card" key={template.id} data-template={template.id}>
                      <header className="store-template-head">
                        <span className="store-icon"><AppGlyph icon={template.icon} size={19} /></span>
                        <div className="store-template-title">
                          <h3 title={template.name}>{template.name}</h3>
                          <div className="store-template-sub">
                            <span className="mono">v{template.version}</span>
                            <span className="store-meta-sep" aria-hidden="true">·</span>
                            <Badge tone="neutral">{template.source === 'builtin' ? '内置模板' : '本地插件'}</Badge>
                            <span className="store-meta-sep" aria-hidden="true">·</span>
                            <span className="store-template-cat">{categoryInfo.label}</span>
                          </div>
                        </div>
                      </header>

                      <p className="store-template-desc" title={template.description}>{template.description}</p>

                      {template.tags.length > 0 && (
                        <div className="store-tags" aria-label="模板标签">
                          {template.tags.map((tag, index) => <span className="store-tag" key={`${tag}-${index}`}>#{tag}</span>)}
                        </div>
                      )}

                      <dl className="store-template-specs">
                        <div className="store-spec-row">
                          <dt className="store-spec-label">镜像</dt>
                          <dd className="store-spec-value store-spec-image-cell">
                            <code className="store-spec-image mono" title={template.image}>{template.image}</code>
                            {template.imagePresent ? (
                              <div className="store-image-state is-ready" title="本机已有该镜像">
                                <Badge tone="success">镜像已就绪</Badge>
                                {template.imageSizeBytes !== null && <span className="store-image-size">{formatBytes(template.imageSizeBytes)}</span>}
                              </div>
                            ) : (
                              <div className="store-image-state is-missing" title="本机无此镜像，安装时会拉取">
                                <Badge tone="info">安装时拉取镜像</Badge>
                              </div>
                            )}
                          </dd>
                        </div>
                        <div className="store-spec-row">
                          <dt className="store-spec-label">端口</dt>
                          <dd className="store-spec-value store-spec-ports">
                            {shownPorts.length > 0 ? (
                              <>
                                {shownPorts.map((port) => (
                                  <span className="store-spec-port mono" key={port.name} title={`${port.label}：主机 ${port.hostPort}/${port.protocol} → 容器 ${port.containerPort}`}>
                                    {port.hostPort}<span aria-hidden="true">→</span>{port.containerPort}/{port.protocol}
                                  </span>
                                ))}
                                {extraPorts.length > 0 && (
                                  <span className="store-spec-port store-spec-more" title={extraPorts.map((port) => `${port.label}：${port.hostPort}→${port.containerPort}/${port.protocol}`).join('\n')}>+{extraPorts.length}</span>
                                )}
                              </>
                            ) : (
                              <span className="store-spec-empty">不暴露主机端口</span>
                            )}
                          </dd>
                        </div>
                        {template.minMemoryMB !== undefined && (
                          <div className="store-spec-row">
                            <dt className="store-spec-label">内存</dt>
                            <dd className="store-spec-value store-spec-mem"><MemoryStick size={12} aria-hidden="true" /> 建议至少 {formatMemoryMb(template.minMemoryMB)}</dd>
                          </div>
                        )}
                      </dl>

                      <footer className="store-template-foot">
                        <span
                          className="store-installs"
                          title={template.installedIds.length > 0 ? `已安装实例：${template.installedIds.join('、')}` : '尚未安装任何实例'}
                        >
                          <Download size={12} aria-hidden="true" /> 已安装 {formatCount(template.installedCount)} 次
                        </span>
                        <div className="store-template-actions">
                          {admin && !template.imagePresent && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm store-template-pull"
                              onClick={() => openPull(template.image)}
                              disabled={!engineReady || loading}
                              title={!engineReady ? '容器引擎不可用' : `拉取 ${template.image}`}
                            >
                              <Download size={13} /> 拉取镜像
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-primary btn-sm store-template-install"
                            onClick={() => openInstall(template)}
                            disabled={!canInstall}
                            title={!admin ? '仅管理员可安装' : !engineReady ? '容器引擎不可用' : template.installedCount > 0 ? `再安装一个 ${template.name}` : `安装 ${template.name}`}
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
          </section>
          )}

          <Modal
            open={Boolean(installTemplate)}
            onClose={() => { if (!installing) setInstallTemplate(null); }}
            title={installTemplate ? `安装 ${installTemplate.name}` : '安装应用'}
            subtitle="设置实例、端口与环境变量"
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
              <form id="app-install-form" className="form-stack store-form" onSubmit={(event) => void handleInstall(event)} noValidate>
                <div className="store-form-summary">
                  <span className="store-icon"><AppGlyph icon={installTemplate.icon} size={20} /></span>
                  <div className="store-form-summary-copy">
                    <p>{installTemplate.description}</p>
                    <div className="store-form-meta">
                      <Badge tone="neutral">{installTemplate.source === 'builtin' ? '内置模板' : '本地插件'}</Badge>
                      <span className="store-form-meta-item mono">v{installTemplate.version}</span>
                      <span className="store-form-meta-item">{CATEGORY_META[installTemplate.category]?.label ?? '应用'}</span>
                      {installTemplate.minMemoryMB !== undefined && (
                        <span className="store-form-meta-item"><MemoryStick size={12} aria-hidden="true" /> 建议至少 {formatMemoryMb(installTemplate.minMemoryMB)} 内存</span>
                      )}
                    </div>
                  </div>
                </div>

                {installTemplate.notes && installTemplate.notes.length > 0 && (
                  <ul className="store-form-notes" aria-label="模板使用说明">
                    {installTemplate.notes.map((note, index) => <li key={`${index}-${note}`}>{note}</li>)}
                  </ul>
                )}

                <label className="field">
                  <span className="field-label"><span>实例标识 <em>*</em></span><code className="store-key">instance</code></span>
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
                    小写字母开头，仅含小写字母、数字、短横线，最长 24 位，不能以短横线结尾；容器名 <code className="mono">vantage-{instanceName.trim() || '…'}</code>。
                  </span>
                </label>

                {installTemplate.ports.length > 0 && (
                  <div className="store-form-block">
                    <div className="form-section-label"><Network size={14} aria-hidden="true" /> 监听地址 <span>用于全部端口映射</span></div>
                    <div className="store-bind-grid">
                      <label className="field">
                        <span className="field-label"><span>监听地址预设 <em>*</em></span><code className="store-key">bindIp</code></span>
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
                          <option value="0.0.0.0">0.0.0.0（全部网口，慎用）</option>
                          <option value="custom">自定义 IPv4 地址…</option>
                        </select>
                        <span className="field-hint" id="apps-bind-hint">默认仅本机可访问；对外开放前请确认防火墙。</span>
                      </label>
                      {bindPreset === 'custom' && (
                        <label className="field">
                          <span className="field-label"><span>自定义 IPv4 地址 <em>*</em></span><code className="store-key">IPv4</code></span>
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
                          <span className="field-hint">例如 192.168.1.10</span>
                        </label>
                      )}
                    </div>
                    {bindIp === ALL_INTERFACES_BIND ? (
                      <div className="apps-bind-warning store-bind-warning" role="alert">
                        <AlertTriangle size={15} aria-hidden="true" />
                        <div className="store-bind-warning-copy">
                          <strong>0.0.0.0 会将应用端口暴露到全部网口</strong>
                          <span>路由器上可能经 <code>PREROUTING</code> DNAT 绕过 VyOS <code>INPUT</code> 防火墙，请先确认防火墙策略；无需外网访问时请改用 <code>127.0.0.1</code>。</span>
                        </div>
                      </div>
                    ) : bindIp === LOOPBACK_BIND ? (
                      <p className="store-bind-note">
                        <ShieldCheck size={13} aria-hidden="true" /> 映射端口仅绑定 <code className="mono">127.0.0.1</code>，外部访问请通过反向代理。
                      </p>
                    ) : (
                      <p className="store-bind-note">
                        <Info size={13} aria-hidden="true" /> 映射端口将绑定到 <code className="mono">{bindCustom.trim() || '（待填写）'}</code>。
                      </p>
                    )}
                  </div>
                )}

                {installTemplate.ports.length > 0 && (
                  <div className="store-form-block">
                    <div className="form-section-label"><Network size={14} aria-hidden="true" /> 端口映射 <span>仅宿主机端口可修改</span></div>
                    <div className="store-port-list">
                      {installTemplate.ports.map((port) => {
                        const entered = Number(portValues[port.name]);
                        const conflictApp = Number.isInteger(entered) && entered > 0
                          ? installed.find((app) =>
                              app.ports.some((p) => p.hostPort === entered && p.protocol === port.protocol),
                            )
                          : undefined;
                        const duplicateInForm = Number.isInteger(entered) && entered > 0 && installTemplate.ports.some(
                          (other) => other.name !== port.name && other.protocol === port.protocol && Number(portValues[other.name]) === entered,
                        );
                        const conflictReason = conflictApp
                          ? `端口 ${entered}/${port.protocol} 已被「${conflictApp.name}」占用`
                          : duplicateInForm
                            ? `端口 ${entered}/${port.protocol} 在当前表单中重复`
                            : null;
                        return (
                          <div className="store-port-row" key={port.name}>
                            <div className="store-port-info">
                              <strong>{port.label}</strong>
                              <span className="mono">{port.name}</span>
                              {conflictReason && (
                                <span className="field-error" role="alert">{conflictReason}</span>
                              )}
                            </div>
                            <input
                              className="input mono store-port-input"
                              type="number"
                              min={1}
                              max={65535}
                              step={1}
                              inputMode="numeric"
                              value={portValues[port.name] ?? ''}
                              onChange={(event) => updatePort(port.name, event.target.value)}
                              disabled={installing}
                              aria-label={`${port.label}的主机端口`}
                              aria-invalid={Boolean(conflictReason)}
                            />
                            <div className="store-port-target" title={`映射到容器端口 ${port.containerPort}/${port.protocol}`}>
                              <span className="store-port-arrow" aria-hidden="true">→</span>
                              <span>容器</span>
                              <code className="mono">{port.containerPort}/{port.protocol}</code>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {installTemplate.env.length > 0 && (
                  <div className="store-form-block">
                    <div className="form-section-label"><Terminal size={14} aria-hidden="true" /> 环境变量 <span>带 * 为必填</span></div>
                    <div className="store-env-grid">
                      {installTemplate.env.map((field) => {
                        const value = envValues[field.key] ?? '';
                        if (field.type === 'boolean') {
                          return (
                            <div className="field store-boolean-field" key={field.key}>
                              <div className="store-boolean-copy">
                                <span className="field-label"><span>{field.label}{field.required && <em>*</em>}</span><code className="store-key" title={field.key}>{field.key}</code></span>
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
                            <span className="field-label"><span>{field.label}{field.required && <em>*</em>}</span><code className="store-key" title={field.key}>{field.key}</code></span>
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

                <div className="store-form-block">
                  <div className="form-section-label"><Database size={14} aria-hidden="true" /> 命名卷 <span>卸载时默认保留</span></div>
                  {installTemplate.volumes.length > 0 ? (
                    <div className="store-volume-list">
                      {installTemplate.volumes.map((volume) => {
                        const volumeName = `vantage-${previewInstance}-${volume.name}`;
                        return (
                          <div className="store-volume-row" key={volume.name}>
                            <div className="store-volume-copy">
                              <strong>{volume.label}</strong>
                              {volume.description && <span>{volume.description}</span>}
                            </div>
                            <div className="store-volume-paths">
                              <code className="mono" title={volumeName}>{volumeName}</code>
                              <span aria-hidden="true">→</span>
                              <code className="mono" title={volume.containerPath}>{volume.containerPath}</code>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="store-muted">不使用命名卷。</p>
                  )}
                </div>

                {formError && <Notice tone="danger" compact>{formError}</Notice>}
              </form>
            )}
          </Modal>

          <ConfirmDialog
            open={Boolean(uninstallTarget)}
            title={uninstallTarget ? `卸载“${uninstallTarget.name}”？` : '卸载应用？'}
            description={uninstallTarget ? (
              <>
                将停止并移除容器 <strong className="mono">{uninstallTarget.containerName}</strong> 及实例 <strong>@{uninstallTarget.id}</strong>。
                {uninstallTarget.volumes.length > 0 && (
                  removeVolumes
                    ? ' 命名卷将一并删除，数据无法恢复。'
                    : ' 命名卷将保留。'
                )}
              </>
            ) : undefined}
            confirmLabel={removeVolumes && uninstallTarget && uninstallTarget.volumes.length > 0 ? '卸载并删除卷' : '卸载并保留卷'}
            tone="danger"
            busy={uninstalling}
            onClose={() => { if (!uninstalling) setUninstallTarget(null); }}
            onConfirm={() => void handleUninstall()}
          >
            {uninstallTarget && (
              <div className="store-uninstall-options">
                <label className={cx('store-check', removeVolumes && uninstallTarget.volumes.length > 0 && 'is-danger')}>
                  <input
                    type="checkbox"
                    checked={removeVolumes && uninstallTarget.volumes.length > 0}
                    disabled={uninstalling || uninstallTarget.volumes.length === 0}
                    onChange={(event) => setRemoveVolumes(event.target.checked)}
                  />
                  <span>
                    <strong>同时删除命名卷（不可恢复）</strong>
                    <small>{uninstallTarget.volumes.length > 0 ? '不勾选则仅移除容器与实例，保留命名卷。' : '此实例没有命名卷。'}</small>
                  </span>
                </label>
                <div className="store-uninstall-volumes">
                  <span>命名卷</span>
                  {uninstallTarget.volumes.length > 0 ? uninstallTarget.volumes.map((volume) => (
                    <code
                      className={cx('mono', removeVolumes && 'is-removing')}
                      key={`${volume.name}-${volume.mountPath}`}
                      title={`挂载到 ${volume.mountPath}`}
                    >
                      {volume.name}
                    </code>
                  )) : <em>没有命名卷</em>}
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
