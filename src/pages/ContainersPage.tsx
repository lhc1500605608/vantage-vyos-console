import { useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  Boxes,
  Clock3,
  Container,
  Download,
  FileText,
  HardDrive,
  Network,
  Play,
  Plus,
  PowerOff,
  RefreshCw,
  RotateCcw,
  RotateCw,
  Square,
  Terminal,
  Trash2,
  TriangleAlert,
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
  Segmented,
  Spinner,
  Switch,
} from '../components/ui';
import { ComposePanel } from '../components/ComposePanel';
import { ContainerPullDialog } from '../components/ContainerPullDialog';
import { api, errorMessage } from '../api';
import { isAdmin as isAdminRole, useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { useApi } from '../hooks/useApi';
import { cx, formatBytes, formatCount, formatDateTime, roleLabel } from '../lib/format';
import { hasPermission } from '../../shared/permissions';
import type {
  ContainerHealth,
  ContainerLogs,
  ContainerState,
  DockerContainer,
  DockerData,
  DockerImage,
  DockerNetwork,
  DockerVolume,
  ImagePullJob,
} from '../../shared/types';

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

const NETWORK_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/;

type TabKey = 'containers' | 'images' | 'networks' | 'volumes' | 'compose';
type ContainerAction = 'start' | 'stop' | 'restart';

const TAB_LABELS: Record<TabKey, string> = { containers: '容器', images: '镜像', networks: '网络', volumes: '存储卷', compose: 'Compose 栈' };
const CONTAINER_ACTION_LABEL: Record<ContainerAction, string> = { start: '启动', stop: '停止', restart: '重启' };
const CONTAINER_ACTION_DONE: Record<ContainerAction, string> = { start: '已启动', stop: '已停止', restart: '已重启' };

type ConfirmTarget =
  | { kind: 'container'; container: DockerContainer }
  | { kind: 'image'; image: DockerImage }
  | { kind: 'network'; network: DockerNetwork }
  | { kind: 'volume'; volume: DockerVolume }
  | { kind: 'prune' };

interface ConfirmCopy {
  title: string;
  description: ReactNode;
  confirmLabel: string;
  tone: 'primary' | 'danger';
}

function statusMeta(state: ContainerState): { label: string; tone: string } {
  return STATUS_META[state] ?? { label: '未知', tone: 'neutral' };
}

function containerHealthInfo(state: ContainerState, health: ContainerHealth): { label: string; tone: string; title: string } {
  if (state === 'running') {
    switch (health) {
      case 'healthy':
        return { label: '健康', tone: 'success', title: '容器正在运行，引擎健康检查通过' };
      case 'unhealthy':
        return { label: '健康检查异常', tone: 'danger', title: '容器正在运行，但引擎健康检查未通过' };
      case 'starting':
        return { label: '健康检查中', tone: 'info', title: '容器已启动，健康检查尚在预热或等待首次结果' };
      case 'none':
        return { label: '在线运行', tone: 'neutral', title: '容器正在运行，未配置健康检查' };
      default:
        return { label: '在线运行', tone: 'neutral', title: '容器正在运行，引擎未报告健康检查状态' };
    }
  }
  if (state === 'restarting') return { label: '离线', tone: 'neutral', title: '容器正在重启，服务暂不可用' };
  if (state === 'paused') return { label: '离线', tone: 'neutral', title: '容器已暂停，服务暂不可用' };
  return { label: '离线', tone: 'neutral', title: '容器未在运行' };
}

function formatShare(value: number, total: number): string {
  if (!Number.isFinite(value) || !Number.isFinite(total) || total <= 0 || value <= 0) return '0%';
  const percent = (value / total) * 100;
  if (percent < 1) return '<1%';
  return `${Math.round(percent)}%`;
}

function usageBarWidth(value: number, total: number): string {
  if (!Number.isFinite(value) || !Number.isFinite(total) || total <= 0 || value <= 0) return '0%';
  return `max(${((value / total) * 100).toFixed(2)}%, 4px)`;
}

function shortId(value: string): string {
  return value.replace(/^sha256:/, '').slice(0, 12);
}

function shortImage(image: string): string {
  const withoutDigest = image.split('@')[0] ?? image;
  const slash = withoutDigest.lastIndexOf('/');
  return slash >= 0 ? withoutDigest.slice(slash + 1) : withoutDigest;
}

function formatCpuPercent(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return `${value.toFixed(2)}%`;
}

function isoTime(ts: number | null | undefined): string | undefined {
  if (!ts || !Number.isFinite(ts)) return undefined;
  return new Date(ts).toISOString();
}

function displayEndpoint(endpoint: string | null | undefined): string {
  if (!endpoint) return '未配置或已脱敏';
  return endpoint.replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@]*@)/, '$1').replace(/[?#].*$/, '');
}

function isManagedContainer(container: DockerContainer): boolean {
  return container.labels?.['vantage.managed'] === 'true' || container.labels?.['vantage.compose'] === 'true';
}

function confirmCopy(target: ConfirmTarget): ConfirmCopy {
  switch (target.kind) {
    case 'container':
      return {
        title: `删除容器“${target.container.name}”？`,
        description: (
          <>
            将从引擎中移除容器 <strong className="mono">{target.container.name}</strong>（短 ID <span className="mono">{shortId(target.container.id)}</span>）。运行中的容器需先停止，引擎才允许删除；删除后容器可写层不可恢复。
          </>
        ),
        confirmLabel: '确认删除',
        tone: 'danger',
      };
    case 'image': {
      const label = target.image.repoTags[0] ?? shortId(target.image.id);
      return {
        title: '删除本地镜像？',
        description: (
          <>
            将从本地引擎移除镜像 <strong className="mono">{label}</strong>（<span className="mono">{shortId(target.image.id)}</span>）。仅未被任何容器使用的镜像可以删除，删除后如需使用需重新拉取。
          </>
        ),
        confirmLabel: '删除镜像',
        tone: 'danger',
      };
    }
    case 'network':
      return {
        title: `删除网络“${target.network.name}”？`,
        description: target.network.containers.length > 0 ? (
          <>
            该网络当前仍有 <strong>{target.network.containers.length}</strong> 个容器连接，引擎很可能会拒绝删除。请先断开或移除相关容器后再试。
          </>
        ) : (
          <>将删除自定义网络 <strong className="mono">{target.network.name}</strong>。内置网络与仍有容器连接的网络不能删除。</>
        ),
        confirmLabel: '删除网络',
        tone: 'danger',
      };
    case 'volume':
      return {
        title: `删除存储卷“${target.volume.name}”？`,
        description: (
          <>
            存储卷 <strong className="mono">{target.volume.name}</strong> 中的数据将被永久删除且不可恢复。正在被容器使用的存储卷无法删除。
          </>
        ),
        confirmLabel: '删除存储卷',
        tone: 'danger',
      };
    case 'prune':
    default:
      return {
        title: '清理悬空镜像？',
        description: '将清理所有无标签（dangling）且未被任何容器使用的镜像，并尝试回收其占用的磁盘空间。正在使用或带标签的镜像不会被删除。',
        confirmLabel: '开始清理',
        tone: 'primary',
      };
  }
}

export function ContainersPage() {
  useDocumentTitle('Podman 管理');
  const { user } = useAuth();
  const toast = useToast();
  const admin = isAdminRole(user?.role);
  const canManagedOperate = hasPermission(user, 'containers.managed.operate');
  const canUnmanagedRead = hasPermission(user, 'containers.unmanaged.read');
  const canUnmanagedLogs = hasPermission(user, 'containers.unmanaged.logs');
  const canUnmanagedOperate = hasPermission(user, 'containers.unmanaged.operate');
  const canUnmanagedAdmin = hasPermission(user, 'containers.unmanaged.admin');
  const canReadComposeYaml = hasPermission(user, 'compose.yaml.read');
  const canDeployCompose = hasPermission(user, 'compose.deploy');
  const manageEngine = admin || canUnmanagedAdmin;
  const canViewCompose = admin || canManagedOperate || canReadComposeYaml || canDeployCompose;
  const { data, error, loading, refreshing, refetch } = useApi<DockerData>('/containers', { refreshMs: 12000 });
  const [tab, setTab] = useState<TabKey>('containers');
  const [stackCount, setStackCount] = useState<number | null>(null);
  const [pullOpen, setPullOpen] = useState(false);
  const [pullReference, setPullReference] = useState('');

  const [actionBusy, setActionBusy] = useState<Record<string, ContainerAction>>({});
  const actionBusyRef = useRef<Set<string>>(new Set());

  const [confirmTarget, setConfirmTarget] = useState<ConfirmTarget | null>(null);
  const [removeVolumes, setRemoveVolumes] = useState(false);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const confirmBusyRef = useRef(false);

  const [networkOpen, setNetworkOpen] = useState(false);
  const [netName, setNetName] = useState('');
  const [netSubnet, setNetSubnet] = useState('');
  const [netGateway, setNetGateway] = useState('');
  const [netInternal, setNetInternal] = useState(false);
  const [netError, setNetError] = useState<string | null>(null);
  const [netSaving, setNetSaving] = useState(false);
  const netSavingRef = useRef(false);

  const [volumeOpen, setVolumeOpen] = useState(false);
  const [volumeName, setVolumeName] = useState('');
  const [volumeError, setVolumeError] = useState<string | null>(null);
  const [volumeSaving, setVolumeSaving] = useState(false);
  const volumeSavingRef = useRef(false);

  const [logsTarget, setLogsTarget] = useState<DockerContainer | null>(null);
  const [logsData, setLogsData] = useState<ContainerLogs | null>(null);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);
  const logsSeq = useRef(0);

  const engine = data?.engine;
  const simulated = Boolean(data && (data.mode === 'demo' || engine?.simulated || engine?.engine === 'simulated'));
  const engineReady = Boolean(engine?.available);
  const containers = data?.containers ?? [];
  const images = data?.images ?? [];
  const networks = data?.networks ?? [];
  const volumes = data?.volumes ?? [];
  const runningCount = containers.filter((item) => item.state === 'running').length;
  const stoppedCount = containers.length - runningCount;
  const danglingCount = images.filter((item) => item.dangling).length;
  const customNetworkCount = networks.filter((item) => !item.builtin).length;
  const usedVolumeCount = volumes.filter((item) => item.inUse).length;
  const engineTitle = simulated
    ? 'Podman 兼容模拟引擎'
    : engine?.engine === 'docker'
      ? 'Docker 兼容引擎'
      : engine?.engine === 'podman'
        ? 'Podman 容器引擎'
        : 'Podman 兼容容器引擎';
  const osArch = [engine?.os, engine?.architecture].filter(Boolean).join(' / ') || '—';
  const usage = data?.usage ?? null;
  const usageTotal = usage?.totalBytes ?? 0;
  const usagePartial = Boolean(usage && (!usage.volumesSizeKnown || !usage.containersWritableKnown));
  const reclaimableTotal = usage ? usage.reclaimableImagesBytes + usage.reclaimableVolumesBytes : 0;

  const containerCapabilities = (container: DockerContainer) => {
    const managed = isManagedContainer(container);
    return {
      managed,
      operate: managed ? canManagedOperate : canUnmanagedOperate,
      logs: managed ? canManagedOperate : canUnmanagedLogs,
      remove: managed ? admin : canUnmanagedAdmin,
    };
  };

  const canConfirmTarget = (target: ConfirmTarget): boolean => {
    if (target.kind === 'container') return containerCapabilities(target.container).remove;
    return manageEngine;
  };

  const grantedCapabilities: string[] = [];
  if (canManagedOperate) grantedCapabilities.push('启停/重启托管容器与 Compose 栈并查看其日志');
  if (canUnmanagedRead) grantedCapabilities.push('查看非托管容器');
  if (canUnmanagedLogs) grantedCapabilities.push('查看非托管容器日志');
  if (canUnmanagedOperate) grantedCapabilities.push('启停/重启非托管容器');
  if (canUnmanagedAdmin) grantedCapabilities.push('删除非托管容器并管理镜像、网络与存储卷');
  if (canReadComposeYaml) grantedCapabilities.push('查看 Compose 原始 YAML');
  if (canDeployCompose) grantedCapabilities.push('部署、重部署与下线 Compose 栈');
  const accessSummary = admin
    ? null
    : grantedCapabilities.length > 0
      ? `当前账号为${user ? roleLabel(user.role) : '访客'}，已获授权：${grantedCapabilities.join('；')}。未列出的操作不可用。`
      : '当前账号未获容器操作授权：仅可浏览只读状态，敏感字段由服务端脱敏；启停、日志、删除与 Compose 操作均需管理员在“用户与权限”中单独授权。';

  const runContainerAction = async (container: DockerContainer, action: ContainerAction) => {
    if (!containerCapabilities(container).operate || !engineReady || actionBusyRef.current.has(container.id)) return;
    actionBusyRef.current.add(container.id);
    setActionBusy((prev) => ({ ...prev, [container.id]: action }));
    try {
      await api<DockerContainer>(`/containers/${encodeURIComponent(container.id)}/${action}`, { method: 'POST' });
      toast.success(`${CONTAINER_ACTION_DONE[action]}容器“${container.name}”。`, `${CONTAINER_ACTION_LABEL[action]}成功`);
    } catch (err) {
      toast.error(errorMessage(err), `${CONTAINER_ACTION_LABEL[action]}失败`);
    } finally {
      actionBusyRef.current.delete(container.id);
      setActionBusy((prev) => {
        const next = { ...prev };
        delete next[container.id];
        return next;
      });
      refetch();
    }
  };

  const openConfirm = (target: ConfirmTarget) => {
    if (!canConfirmTarget(target) || !engineReady) return;
    if (target.kind === 'container') setRemoveVolumes(false);
    setConfirmTarget(target);
  };

  const handleConfirm = async () => {
    const target = confirmTarget;
    if (!target || !canConfirmTarget(target) || !engineReady || confirmBusyRef.current) return;
    confirmBusyRef.current = true;
    setConfirmBusy(true);
    let failureTitle = '操作失败';
    try {
      if (target.kind === 'container') {
        failureTitle = '删除容器失败';
        const remove = removeVolumes;
        await api<{ ok: boolean; id: string; name: string }>(`/containers/${encodeURIComponent(target.container.id)}`, {
          method: 'DELETE',
          body: { removeVolumes: remove },
        });
        toast.success(
          remove ? `容器“${target.container.name}”已删除，并已请求引擎清理关联存储卷。` : `容器“${target.container.name}”已删除，未请求删除存储卷。`,
          '删除容器成功',
        );
      } else if (target.kind === 'image') {
        failureTitle = '删除镜像失败';
        const label = target.image.repoTags[0] ?? shortId(target.image.id);
        await api<{ ok: boolean; id: string; tags: string[] }>(`/images/${encodeURIComponent(target.image.id)}`, { method: 'DELETE' });
        toast.success(`镜像“${label}”已从本地移除。`, '删除镜像成功');
      } else if (target.kind === 'network') {
        failureTitle = '删除网络失败';
        await api<{ ok: boolean; id: string; name: string }>(`/networks/${encodeURIComponent(target.network.id)}`, { method: 'DELETE' });
        toast.success(`网络“${target.network.name}”已删除。`, '删除网络成功');
      } else if (target.kind === 'volume') {
        failureTitle = '删除存储卷失败';
        await api<{ ok: boolean; name: string }>(`/volumes/${encodeURIComponent(target.volume.name)}`, { method: 'DELETE' });
        toast.success(`存储卷“${target.volume.name}”已删除。`, '删除存储卷成功');
      } else {
        failureTitle = '清理悬空镜像失败';
        const result = await api<{ removed: number; reclaimedBytes: number }>('/images/prune', { method: 'POST' });
        if (result.removed > 0) {
          toast.success(`已清理 ${result.removed} 个悬空镜像，回收 ${formatBytes(result.reclaimedBytes)} 空间。`, '清理完成');
        } else {
          toast.info('没有发现可清理的悬空镜像，未回收空间。', '清理完成');
        }
      }
    } catch (err) {
      toast.error(errorMessage(err), failureTitle);
    } finally {
      confirmBusyRef.current = false;
      setConfirmBusy(false);
      setConfirmTarget(null);
      refetch();
    }
  };

  const closeNetworkModal = () => {
    if (!netSavingRef.current) setNetworkOpen(false);
  };

  const openNetworkModal = () => {
    if (!manageEngine || !engineReady) return;
    setNetName('');
    setNetSubnet('');
    setNetGateway('');
    setNetInternal(false);
    setNetError(null);
    setNetworkOpen(true);
  };

  const handleCreateNetwork = async (event: FormEvent) => {
    event.preventDefault();
    if (!manageEngine || netSavingRef.current) return;
    const name = netName.trim();
    const subnet = netSubnet.trim();
    const gateway = netGateway.trim();
    if (!name) {
      setNetError('请填写网络名称。');
      return;
    }
    if (!NETWORK_NAME_RE.test(name)) {
      setNetError('网络名称须以字母或数字开头，仅含字母、数字、下划线、点和短横线，最长 63 个字符。');
      return;
    }
    if (gateway && !subnet) {
      setNetError('指定网关时必须同时填写子网。');
      return;
    }
    netSavingRef.current = true;
    setNetSaving(true);
    setNetError(null);
    try {
      await api<DockerNetwork>('/networks', {
        method: 'POST',
        body: { name, ...(subnet ? { subnet } : {}), ...(gateway ? { gateway } : {}), internal: netInternal },
      });
      toast.success(`网络“${name}”已创建。`, '新建网络成功');
      setNetworkOpen(false);
      setNetName('');
      setNetSubnet('');
      setNetGateway('');
      setNetInternal(false);
    } catch (err) {
      const message = errorMessage(err);
      setNetError(message);
      toast.error(message, '新建网络失败');
    } finally {
      netSavingRef.current = false;
      setNetSaving(false);
      refetch();
    }
  };

  const closeVolumeModal = () => {
    if (!volumeSavingRef.current) setVolumeOpen(false);
  };

  const openVolumeModal = () => {
    if (!manageEngine || !engineReady) return;
    setVolumeName('');
    setVolumeError(null);
    setVolumeOpen(true);
  };

  const handleCreateVolume = async (event: FormEvent) => {
    event.preventDefault();
    if (!manageEngine || volumeSavingRef.current) return;
    const name = volumeName.trim();
    if (!name) {
      setVolumeError('请填写存储卷名称。');
      return;
    }
    if (!NETWORK_NAME_RE.test(name)) {
      setVolumeError('存储卷名称须以字母或数字开头，仅含字母、数字、下划线、点和短横线，最长 63 个字符。');
      return;
    }
    volumeSavingRef.current = true;
    setVolumeSaving(true);
    setVolumeError(null);
    try {
      await api<DockerVolume>('/volumes', { method: 'POST', body: { name } });
      toast.success(`存储卷“${name}”已创建。`, '新建存储卷成功');
      setVolumeOpen(false);
      setVolumeName('');
    } catch (err) {
      const message = errorMessage(err);
      setVolumeError(message);
      toast.error(message, '新建存储卷失败');
    } finally {
      volumeSavingRef.current = false;
      setVolumeSaving(false);
      refetch();
    }
  };

  const fetchLogs = async (container: DockerContainer, reset: boolean) => {
    if (!containerCapabilities(container).logs) return;
    const seq = logsSeq.current + 1;
    logsSeq.current = seq;
    setLogsLoading(true);
    setLogsError(null);
    if (reset) setLogsData(null);
    try {
      const result = await api<ContainerLogs>(`/containers/${encodeURIComponent(container.id)}/logs?tail=200`);
      if (logsSeq.current !== seq) return;
      setLogsData(result);
    } catch (err) {
      if (logsSeq.current !== seq) return;
      setLogsError(errorMessage(err));
    } finally {
      if (logsSeq.current === seq) setLogsLoading(false);
    }
  };

  const openLogs = (container: DockerContainer) => {
    if (!containerCapabilities(container).logs || !engineReady) return;
    setLogsTarget(container);
    void fetchLogs(container, true);
  };

  const closeLogs = () => {
    logsSeq.current += 1;
    setLogsTarget(null);
    setLogsData(null);
    setLogsError(null);
    setLogsLoading(false);
  };

  const openPull = (reference = '') => {
    if (!admin || !engineReady) return;
    setPullReference(reference);
    setPullOpen(true);
  };

  const handlePullDone = (job: ImagePullJob) => {
    refetch();
    if (job.status === 'done') {
      const sizeText = job.sizeBytes !== null ? `（${formatBytes(job.sizeBytes)}）` : '';
      toast.success(job.simulated ? `模拟拉取完成：“${job.reference}”已加入模拟镜像库${sizeText}。` : `“${job.reference}”已拉取到本机镜像库${sizeText}。`, '镜像已就绪');
    } else {
      toast.error(job.error ?? '镜像拉取失败。', '拉取镜像失败');
    }
  };

  return (
    <div className="page ctr-page">
      <PageHeader
        eyebrow={<><Container size={13} /> PODMAN · CONTAINER SERVICE</>}
        title="Podman 管理"
        description="面向 Podman 的容器管理服务台，兼容 Docker Engine API。统一运维容器、镜像、网络、存储卷、Compose 栈与存储占用，集中查看健康状态、实时日志与镜像拉取进度。"
        actions={
          <>
            <Link to="/apps" className="btn btn-secondary"><Boxes size={15} /> Docker 商店</Link>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing || (loading && !data)}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} /> 刷新
            </button>
          </>
        }
      />

      {loading && !data && <LoadingState label="正在读取容器引擎数据…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {simulated ? (
            <Notice tone="info" title="演示模式 · Podman 兼容模拟引擎">
              以下容器、镜像、网络、存储卷与占用数据均由本地模拟器生成；启停、删除、清理、创建、拉取镜像与 Compose 编排只修改演示状态，不会操作真实容器、镜像或端口。
            </Notice>
          ) : !engineReady ? (
            <Notice tone="warning" title="容器引擎当前不可用">
              <div>{engine?.error ?? '未能连接本机容器引擎。'} 页面保留只读视图，启停、删除、创建、清理、拉取镜像与 Compose 操作已暂时禁用。</div>
              <div className="apps-socket-hint">
                实时模式通过本机 Podman 兼容 socket 连接：请确认 Podman 已安装并启动 API 服务，例如用户级 <code>systemctl --user enable --now podman.socket</code>，或临时运行 <code>podman system service --time=0</code>；随后刷新本页。
              </div>
            </Notice>
          ) : null}

          {error && (
            <Notice tone="warning" compact title="刷新容器引擎数据失败">
              {error} 当前显示的是上次读取的数据，可稍后点击“刷新”重试。
            </Notice>
          )}

          {accessSummary && (
            <Notice tone="info" compact title="基于权限的访问范围">
              {accessSummary}
            </Notice>
          )}

          <section
            className={cx('card ctr-engine', simulated && 'is-simulated', !engineReady && 'is-unavailable')}
            aria-label="容器引擎信息"
          >
            <div className="ctr-engine-main">
              <span className="ctr-engine-mark"><Container size={24} strokeWidth={1.8} /></span>
              <div className="ctr-engine-copy">
                <div className="ctr-engine-title-row">
                  <span className={cx('ctr-engine-led', simulated ? 'is-sim' : engineReady ? 'is-ok' : 'is-off')} aria-hidden="true" />
                  <h2>{engineTitle}</h2>
                  <Badge tone={simulated ? 'info' : engineReady ? 'success' : 'danger'} dot>
                    {simulated ? '演示模拟' : engineReady ? '已连接' : '不可用'}
                  </Badge>
                  {!simulated && engine?.engine === 'docker' && <Badge tone="neutral">Docker 兼容 API</Badge>}
                </div>
                <div className="ctr-engine-endpoint">
                  <span>端点</span>
                  <code className="mono" title={displayEndpoint(engine?.endpoint)}>{displayEndpoint(engine?.endpoint)}</code>
                </div>
                <div className="ctr-engine-facts">
                  <span className="ctr-engine-fact"><span>版本</span><strong className="mono">{engine?.version ?? '—'}</strong></span>
                  <span className="ctr-engine-fact"><span>API</span><strong className="mono">{engine?.apiVersion ?? '—'}</strong></span>
                  <span className="ctr-engine-fact"><span>系统</span><strong>{osArch}</strong></span>
                  <span className="ctr-engine-fact"><span>CPU</span><strong>{engine?.cpus !== null && engine?.cpus !== undefined ? `${engine.cpus} 核` : '—'}</strong></span>
                  <span className="ctr-engine-fact"><span>内存</span><strong>{formatBytes(engine?.memoryBytes)}</strong></span>
                  {engine?.storageDriver && <span className="ctr-engine-fact"><span>存储驱动</span><strong>{engine.storageDriver}</strong></span>}
                </div>
              </div>
            </div>
            <dl className="ctr-engine-stats">
              <div><dt>运行中</dt><dd>{formatCount(engine?.containersRunning ?? runningCount)}</dd></div>
              <div><dt>已停止</dt><dd>{formatCount(engine?.containersStopped ?? stoppedCount)}</dd></div>
              <div><dt>镜像</dt><dd>{formatCount(engine?.images ?? images.length)}</dd></div>
            </dl>
          </section>

          <section className="metric-strip ctr-metrics" aria-label="容器引擎概览">
            <div className="metric-tile">
              <span className="metric-icon tone-green"><Activity size={17} /></span>
              <div>
                <span>运行中容器</span>
                <strong>{formatCount(runningCount)}<small>个</small></strong>
                <em>{simulated ? '模拟运行状态' : '当前正在运行'}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-slate"><PowerOff size={17} /></span>
              <div>
                <span>已停止容器</span>
                <strong>{formatCount(stoppedCount)}<small>个</small></strong>
                <em>未运行 / 已退出 / 暂停</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-violet"><Boxes size={17} /></span>
              <div>
                <span>本地镜像</span>
                <strong>{formatCount(images.length)}<small>个</small></strong>
                <em>{danglingCount > 0 ? `${danglingCount} 个悬空镜像可清理` : '暂无悬空镜像'}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-blue"><Network size={17} /></span>
              <div>
                <span>网络</span>
                <strong>{formatCount(networks.length)}<small>个</small></strong>
                <em>自定义 {customNetworkCount} · 内置 {networks.length - customNetworkCount}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-amber"><HardDrive size={17} /></span>
              <div>
                <span>存储卷</span>
                <strong>{formatCount(volumes.length)}<small>个</small></strong>
                <em>使用中 {usedVolumeCount} 个</em>
              </div>
            </div>
          </section>

          {usage && (
            <section className="card ctr-usage-card" aria-labelledby="ctr-usage-title">
              <div className="ctr-usage-head">
                <div className="ctr-usage-title-row">
                  <span className="ctr-usage-icon"><HardDrive size={17} /></span>
                  <div>
                    <h2 id="ctr-usage-title">存储占用</h2>
                    <p>已知占用合计仅统计引擎已上报的镜像、可写层与卷大小，不代表宿主磁盘总容量。</p>
                  </div>
                </div>
                <Badge tone={simulated ? 'info' : engineReady ? 'success' : 'neutral'} dot>{simulated ? '模拟占用' : engineReady ? '引擎上报' : '引擎不可用'}</Badge>
              </div>
              {engineReady ? (
                <>
                  <div className="ctr-usage-top">
                    <div className="ctr-usage-total">
                      <span className="ctr-usage-total-label">已知占用合计</span>
                      <strong>{formatBytes(usageTotal)}</strong>
                      <span className="ctr-usage-total-note">
                        {simulated ? '模拟引擎生成的合成占用，不代表真实磁盘使用量。' : '镜像 + 已报告的可写层 + 已报告的卷大小，不等于磁盘容量。'}
                        {usagePartial ? ' 部分项目未被引擎报告，实际占用可能更高。' : ''}
                      </span>
                    </div>
                    <div className="ctr-usage-breakdown">
                      <div
                        className={cx('ctr-usage-bar', usageTotal <= 0 && 'is-empty')}
                        role="img"
                        aria-label={`占用构成：镜像 ${formatBytes(usage.imagesBytes)}，容器可写层 ${usage.containersWritableKnown ? formatBytes(usage.containersWritableBytes) : '引擎未报告'}，存储卷 ${usage.volumesSizeKnown ? formatBytes(usage.volumesBytes) : '引擎未报告'}`}
                      >
                        {usageTotal > 0 ? (
                          <>
                            {usage.imagesBytes > 0 && <span className="ctr-usage-seg is-images" style={{ width: usageBarWidth(usage.imagesBytes, usageTotal) }} />}
                            {usage.containersWritableBytes > 0 && <span className="ctr-usage-seg is-writable" style={{ width: usageBarWidth(usage.containersWritableBytes, usageTotal) }} />}
                            {usage.volumesBytes > 0 && <span className="ctr-usage-seg is-volumes" style={{ width: usageBarWidth(usage.volumesBytes, usageTotal) }} />}
                          </>
                        ) : (
                          <span className="ctr-usage-bar-empty">暂无可统计的占用数据</span>
                        )}
                      </div>
                      <div className="ctr-usage-legend">
                        <span>
                          <i className="is-images" aria-hidden="true" />镜像 {formatBytes(usage.imagesBytes)}
                          <em>{formatShare(usage.imagesBytes, usageTotal)}</em>
                        </span>
                        <span>
                          <i className="is-writable" aria-hidden="true" />可写层{' '}
                          {usage.containersWritableKnown ? (
                            <>{formatBytes(usage.containersWritableBytes)}<em>{formatShare(usage.containersWritableBytes, usageTotal)}</em></>
                          ) : (
                            <em>引擎未报告</em>
                          )}
                        </span>
                        <span>
                          <i className="is-volumes" aria-hidden="true" />存储卷{' '}
                          {usage.volumesSizeKnown ? (
                            <>{formatBytes(usage.volumesBytes)}<em>{formatShare(usage.volumesBytes, usageTotal)}</em></>
                          ) : (
                            <em>引擎未报告</em>
                          )}
                        </span>
                      </div>
                      {usagePartial && (
                        <div className="ctr-usage-warn">
                          <TriangleAlert size={12} aria-hidden="true" /> 部分项目未被引擎报告：进度条与占比仅反映已上报数值，合计可能偏低。
                        </div>
                      )}
                    </div>
                  </div>
                  <div className="ctr-usage-details">
                    <div className="ctr-usage-item is-images">
                      <span className="ctr-usage-item-icon"><Boxes size={15} /></span>
                      <div className="ctr-usage-item-copy">
                        <span className="ctr-usage-item-label">镜像占用</span>
                        <strong>{formatBytes(usage.imagesBytes)}</strong>
                        <em>可回收 {formatBytes(usage.reclaimableImagesBytes)}（未使用镜像）</em>
                      </div>
                    </div>
                    <div className="ctr-usage-item is-writable">
                      <span className="ctr-usage-item-icon"><Container size={15} /></span>
                      <div className="ctr-usage-item-copy">
                        <span className="ctr-usage-item-label">容器可写层</span>
                        {usage.containersWritableKnown
                          ? <strong>{formatBytes(usage.containersWritableBytes)}</strong>
                          : <strong className="is-unknown">引擎未报告</strong>}
                        <em>{usage.containersWritableKnown ? '容器可写层合计，不含镜像与卷' : '大小未知，合计仅包含已报告部分'}</em>
                      </div>
                    </div>
                    <div className="ctr-usage-item is-volumes">
                      <span className="ctr-usage-item-icon"><HardDrive size={15} /></span>
                      <div className="ctr-usage-item-copy">
                        <span className="ctr-usage-item-label">存储卷</span>
                        {usage.volumesSizeKnown
                          ? <strong>{formatBytes(usage.volumesBytes)}</strong>
                          : <strong className="is-unknown">引擎未报告</strong>}
                        <em>{usage.volumesSizeKnown ? `可回收 ${formatBytes(usage.reclaimableVolumesBytes)}（未使用卷）` : '引擎未报告卷大小，不以 0 B 代替'}</em>
                      </div>
                    </div>
                    <div className="ctr-usage-item is-reclaim">
                      <span className="ctr-usage-item-icon"><RotateCcw size={15} /></span>
                      <div className="ctr-usage-item-copy">
                        <span className="ctr-usage-item-label">可回收空间（估算）</span>
                        <strong>{formatBytes(reclaimableTotal)}</strong>
                        <em>未使用镜像 {formatBytes(usage.reclaimableImagesBytes)} + 未使用卷 {formatBytes(usage.reclaimableVolumesBytes)}{!usage.volumesSizeKnown ? '（卷大小可能不完整）' : ''}</em>
                      </div>
                    </div>
                  </div>
                </>
              ) : (
                <div className="ctr-usage-unavailable">
                  <TriangleAlert size={15} aria-hidden="true" /> 容器引擎当前不可用，暂时无法读取存储占用。
                </div>
              )}
            </section>
          )}

          <div className="ctr-tabs-row">
            <Segmented<TabKey>
              ariaLabel="容器引擎资源视图"
              value={tab}
              onChange={setTab}
              options={[
                { value: 'containers', label: '容器', count: containers.length },
                { value: 'images', label: '镜像', count: images.length },
                { value: 'networks', label: '网络', count: networks.length },
                { value: 'volumes', label: '存储卷', count: volumes.length },
                ...(canViewCompose
                  ? [{ value: 'compose' as const, label: 'Compose 栈', count: stackCount !== null ? stackCount : undefined }]
                  : []),
              ]}
            />
            {manageEngine && (
              <div className="ctr-tabs-actions">
                {tab === 'images' && (
                  <>
                    {admin && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => openPull('')}
                        disabled={!engineReady}
                        title={!engineReady ? '容器引擎不可用，暂时无法拉取镜像' : '从镜像仓库拉取公开镜像到本机引擎'}
                      >
                        <Download size={15} /> 拉取镜像
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => openConfirm({ kind: 'prune' })}
                      disabled={!engineReady}
                      title={!engineReady ? '容器引擎不可用，暂时无法清理镜像' : '清理无标签且未被任何容器使用的悬空镜像'}
                    >
                      <Trash2 size={14} /> 清理悬空镜像
                    </button>
                  </>
                )}
                {tab === 'networks' && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={openNetworkModal}
                    disabled={!engineReady}
                    title={!engineReady ? '容器引擎不可用，暂时无法创建网络' : '创建自定义桥接网络'}
                  >
                    <Plus size={15} /> 新建网络
                  </button>
                )}
                {tab === 'volumes' && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={openVolumeModal}
                    disabled={!engineReady}
                    title={!engineReady ? '容器引擎不可用，暂时无法创建存储卷' : '创建命名存储卷'}
                  >
                    <Plus size={15} /> 新建卷
                  </button>
                )}
              </div>
            )}
          </div>

          <div className="ctr-tab-body" role="tabpanel" aria-label={tab === 'compose' ? 'Compose 栈' : `${TAB_LABELS[tab]}列表`}>
            {tab === 'containers' && (
              containers.length === 0 ? (
                <div className="card ctr-empty-card">
                  <EmptyState
                    icon={Container}
                    title="还没有容器"
                    description={
                      !engineReady
                        ? '容器引擎当前不可用，暂时无法读取容器列表。恢复引擎连接后点击“刷新”重试。'
                        : simulated
                          ? '模拟引擎中还没有容器。可在 Docker 商店安装声明式应用，模拟引擎会自动创建对应容器。'
                          : '容器引擎已连接，但当前没有任何容器。可在 Docker 商店安装声明式应用，或使用 Podman 创建容器后刷新本页。'
                    }
                    action={<Link to="/apps" className="btn btn-primary btn-sm"><Boxes size={14} /> 前往 Docker 商店</Link>}
                  />
                </div>
              ) : (
                <div className="ctr-list" aria-label="容器列表">
                  {containers.map((container) => {
                    const meta = statusMeta(container.state);
                    const health = containerHealthInfo(container.state, container.health);
                    const busy = actionBusy[container.id];
                    const caps = containerCapabilities(container);
                    const disabledReason = !engineReady ? '容器引擎不可用，暂时无法操作' : null;
                    const hasAnyControl = caps.logs || caps.operate || caps.remove;
                    const canStart = container.state === 'exited' || container.state === 'stopped' || container.state === 'created';
                    const canStop = container.state === 'running' || container.state === 'restarting';
                    const canRestart = container.state !== 'removing';
                    const actionTitle = (allowed: boolean, stateHint: string, idleTitle: string) => (
                      busy ? '正在执行容器操作，请稍候…' : disabledReason ?? (allowed ? idleTitle : stateHint)
                    );
                    const actionDisabled = (allowed: boolean) => Boolean(busy) || Boolean(disabledReason) || !allowed;
                    return (
                      <article className="ctr-item" key={container.id} data-container={container.name}>
                        <div className="ctr-item-top">
                          <div className="ctr-item-ident">
                            <span className={cx('ctr-item-icon', `tone-${meta.tone}`)}><Container size={18} /></span>
                            <div className="ctr-item-copy">
                              <div className="ctr-item-name-row">
                                <h3>{container.name}</h3>
                                <div className="ctr-item-badges">
                                  <Badge tone={meta.tone} dot>{meta.label}</Badge>
                                  <span className="ctr-health-tip" title={health.title}><Badge tone={health.tone}>{health.label}</Badge></span>
                                </div>
                              </div>
                              <div className="ctr-item-meta">
                                <code className="mono" title={container.id}>{shortId(container.id)}</code>
                                {container.appId && (
                                  <Link to="/apps" className="ctr-managed-link" title={`由 Docker 商店托管，实例 @${container.appId}；点击前往 Docker 商店`}>
                                    <Boxes size={11} /> Docker 商店 @{container.appId}
                                  </Link>
                                )}
                                {container.statusText && <span className="ctr-item-status-text" title={container.statusText}>{container.statusText}</span>}
                              </div>
                            </div>
                          </div>
                          {hasAnyControl && (
                            <div className="ctr-item-actions">
                              {caps.logs && (
                                <button
                                  type="button"
                                  className="icon-btn"
                                  aria-label={`查看容器 ${container.name} 的日志`}
                                  title={!engineReady ? '容器引擎不可用，暂时无法读取日志' : '查看最近 200 行日志（标准输出 / 标准错误）'}
                                  disabled={!engineReady}
                                  onClick={() => openLogs(container)}
                                >
                                  <FileText size={15} />
                                </button>
                              )}
                              {caps.operate && (
                                <>
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    aria-label={`启动容器 ${container.name}`}
                                    title={actionTitle(canStart, container.state === 'paused' ? '容器已暂停，请使用重启恢复' : container.state === 'removing' ? '容器正在移除，无法启动' : '当前状态无需启动，可尝试重启', '启动容器')}
                                    disabled={actionDisabled(canStart)}
                                    onClick={() => void runContainerAction(container, 'start')}
                                  >
                                    {busy === 'start' ? <Spinner size={14} /> : <Play size={15} />}
                                  </button>
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    aria-label={`停止容器 ${container.name}`}
                                    title={actionTitle(canStop, '容器未在运行，无需停止', '停止容器')}
                                    disabled={actionDisabled(canStop)}
                                    onClick={() => void runContainerAction(container, 'stop')}
                                  >
                                    {busy === 'stop' ? <Spinner size={14} /> : <Square size={14} />}
                                  </button>
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    aria-label={`重启容器 ${container.name}`}
                                    title={actionTitle(canRestart, '容器正在移除，无法重启', '重启容器')}
                                    disabled={actionDisabled(canRestart)}
                                    onClick={() => void runContainerAction(container, 'restart')}
                                  >
                                    {busy === 'restart' ? <Spinner size={14} /> : <RotateCw size={15} />}
                                  </button>
                                </>
                              )}
                              {caps.remove && (
                                <button
                                  type="button"
                                  className="icon-btn danger-hover"
                                  aria-label={`删除容器 ${container.name}`}
                                  title={!engineReady ? '容器引擎不可用，暂时无法删除' : busy ? '正在执行容器操作，请稍候…' : '删除容器'}
                                  disabled={!engineReady || Boolean(busy)}
                                  onClick={() => openConfirm({ kind: 'container', container })}
                                >
                                  <Trash2 size={15} />
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                        <dl className="ctr-item-facts">
                          <div className="ctr-fact">
                            <dt>镜像</dt>
                            <dd><span className="ctr-image-name mono" title={container.image}>{shortImage(container.image)}</span></dd>
                          </div>
                          <div className="ctr-fact">
                            <dt>端口映射</dt>
                            <dd>
                              {container.ports.length > 0 ? (
                                <div className="ctr-chips">
                                  {container.ports.map((port) => {
                                    const hostIp = port.hostIp && port.hostIp !== '0.0.0.0' && port.hostIp !== '::' ? `${port.hostIp}:` : '';
                                    return (
                                      <code
                                        className="ctr-chip mono"
                                        key={`${port.name}-${port.hostPort}-${port.containerPort}-${port.protocol}`}
                                        title={`${port.name}：主机 ${port.hostIp || '0.0.0.0'}:${port.hostPort} → 容器 ${port.containerPort}/${port.protocol}`}
                                      >
                                        {hostIp}{port.hostPort} → {port.containerPort}/{port.protocol}
                                      </code>
                                    );
                                  })}
                                </div>
                              ) : (
                                <span className="ctr-muted">无端口映射</span>
                              )}
                            </dd>
                          </div>
                          <div className="ctr-fact">
                            <dt>资源使用</dt>
                            <dd className="ctr-res-values">
                              <span><em>CPU</em><strong>{formatCpuPercent(container.cpuPercent)}</strong></span>
                              <span>
                                <em>内存</em>
                                <strong title={container.memoryLimitBytes ? `容器内存上限 ${formatBytes(container.memoryLimitBytes)}` : undefined}>{formatBytes(container.memoryBytes)}</strong>
                              </span>
                              {simulated && <span className="ctr-sim-tag" title="模拟引擎生成的合成资源数据">模拟数据</span>}
                            </dd>
                          </div>
                          <div className="ctr-fact">
                            <dt>创建时间</dt>
                            <dd>
                              <time className="ctr-time" dateTime={isoTime(container.createdAt)} title={formatDateTime(container.createdAt, true)}>
                                {formatDateTime(container.createdAt)}
                              </time>
                            </dd>
                          </div>
                        </dl>
                      </article>
                    );
                  })}
                </div>
              )
            )}

            {tab === 'images' && (
              images.length === 0 ? (
                <div className="card ctr-empty-card">
                  <EmptyState
                    icon={Boxes}
                    title="暂无本地镜像"
                    description={engineReady ? '当前引擎中没有任何本地镜像。可在 Docker 商店安装应用，或在本页拉取镜像；下载完成的镜像会显示在这里。' : '容器引擎当前不可用，暂时无法读取镜像列表。'}
                    action={<Link to="/apps" className="btn btn-secondary btn-sm"><Boxes size={14} /> 前往 Docker 商店</Link>}
                  />
                </div>
              ) : (
                <section className="card ctr-table-card" aria-label="镜像列表">
                  <div className="table-wrap ctr-table-wrap">
                    <table className="data-table ctr-table ctr-table-images">
                      <thead>
                        <tr>
                          <th>镜像标签</th>
                          <th>镜像 ID</th>
                          <th>大小</th>
                          <th>创建时间</th>
                          <th>使用情况</th>
                          {manageEngine && <th className="ctr-col-actions">操作</th>}
                        </tr>
                      </thead>
                      <tbody>
                        {images.map((image) => {
                          const label = image.repoTags[0] ?? '悬空镜像';
                          const inUse = image.containers > 0;
                          const deleteTitle = !engineReady
                            ? '容器引擎不可用，暂时无法删除镜像'
                            : inUse
                              ? `镜像仍被 ${image.containers} 个容器使用，无法删除`
                              : image.dangling
                                ? '删除未使用的悬空镜像'
                                : '删除未被使用的本地镜像';
                          return (
                            <tr key={image.id}>
                              <td>
                                <div className="ctr-img-cell">
                                  {image.repoTags.length > 0 ? (
                                    <>
                                      <span className="ctr-tag-primary mono" title={image.repoTags[0]}>{image.repoTags[0]}</span>
                                      {image.repoTags.slice(1).map((tag, index) => <span className="ctr-tag-more mono" key={`${tag}-${index}`} title={tag}>{tag}</span>)}
                                    </>
                                  ) : (
                                    <span className="ctr-dangling"><TriangleAlert size={13} aria-hidden="true" /> 无标签（悬空镜像）</span>
                                  )}
                                </div>
                              </td>
                              <td><span className="ctr-id mono" title={image.id}>{shortId(image.id)}</span></td>
                              <td><span className="ctr-nowrap">{formatBytes(image.sizeBytes)}</span></td>
                              <td>
                                <time className="ctr-time" dateTime={isoTime(image.createdAt)} title={formatDateTime(image.createdAt, true)}>
                                  {formatDateTime(image.createdAt)}
                                </time>
                              </td>
                              <td>
                                <Badge tone={inUse ? 'info' : 'neutral'} dot>{inUse ? `使用中 · ${formatCount(image.containers)}` : '未使用'}</Badge>
                              </td>
                              {manageEngine && (
                                <td className="ctr-col-actions">
                                  <button
                                    type="button"
                                    className="icon-btn danger-hover"
                                    aria-label={`删除镜像 ${label}`}
                                    title={deleteTitle}
                                    disabled={inUse || !engineReady}
                                    onClick={() => openConfirm({ kind: 'image', image })}
                                  >
                                    <Trash2 size={15} />
                                  </button>
                                </td>
                              )}
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  <div className="table-footnote">
                    <span>共 {images.length} 个本地镜像{danglingCount > 0 ? `，其中 ${danglingCount} 个为悬空镜像` : ''}。仅未被容器使用的镜像可以删除。</span>
                    <span className="ctr-footnote-mono">ID 截断为前 12 位</span>
                  </div>
                </section>
              )
            )}

            {tab === 'networks' && (
              networks.length === 0 ? (
                <div className="card ctr-empty-card">
                  <EmptyState
                    icon={Network}
                    title="暂无网络"
                    description={engineReady ? '当前引擎没有返回任何网络。创建自定义网络后会显示在这里。' : '容器引擎当前不可用，暂时无法读取网络列表。'}
                    action={manageEngine && engineReady ? <button type="button" className="btn btn-primary btn-sm" onClick={openNetworkModal}><Plus size={15} /> 新建网络</button> : undefined}
                  />
                </div>
              ) : (
                <div className="ctr-net-grid">
                  {networks.map((network) => (
                    <article className="card ctr-net-card" key={network.id} data-network={network.name}>
                      <header className="ctr-net-head">
                        <span className="ctr-net-icon"><Network size={18} /></span>
                        <div className="ctr-net-title">
                          <h3>{network.name}</h3>
                          <span className="ctr-net-id mono" title={network.id}>{shortId(network.id)}</span>
                        </div>
                        <div className="ctr-net-badges">
                          <Badge tone={network.internal ? 'warning' : 'neutral'}>{network.internal ? '内部网络' : '可出站'}</Badge>
                          <Badge tone={network.builtin ? 'neutral' : 'success'}>{network.builtin ? '内置' : '自定义'}</Badge>
                        </div>
                      </header>
                      <dl className="ctr-net-facts">
                        <div><dt>驱动</dt><dd className="mono">{network.driver}</dd></div>
                        <div><dt>作用域</dt><dd className="mono">{network.scope}</dd></div>
                        <div><dt>子网</dt><dd className="mono">{network.subnet ?? '—'}</dd></div>
                        <div><dt>网关</dt><dd className="mono">{network.gateway ?? '—'}</dd></div>
                      </dl>
                      <div className="ctr-net-attached">
                        <span className="ctr-net-label">连接的容器{network.containers.length > 0 ? `（${network.containers.length}）` : ''}</span>
                        {network.containers.length > 0 ? (
                          <div className="ctr-chips">
                            {network.containers.map((name) => <code key={name} className="ctr-chip mono" title={`容器 ${name}`}>{name}</code>)}
                          </div>
                        ) : (
                          <span className="ctr-muted">暂无容器连接</span>
                        )}
                      </div>
                      <footer className="ctr-net-foot">
                        <span className="ctr-net-created">
                          <Clock3 size={12} aria-hidden="true" />
                          {network.builtin ? '引擎内置网络' : network.createdAt ? (
                            <>创建于 <time dateTime={isoTime(network.createdAt)} title={formatDateTime(network.createdAt, true)}>{formatDateTime(network.createdAt)}</time></>
                          ) : '创建时间未知'}
                        </span>
                        {manageEngine && !network.builtin && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs ctr-danger-text"
                            onClick={() => openConfirm({ kind: 'network', network })}
                            disabled={!engineReady}
                            title={!engineReady ? '容器引擎不可用，暂时无法删除网络' : network.containers.length > 0 ? `仍有 ${network.containers.length} 个容器连接，删除可能被引擎拒绝` : `删除网络 ${network.name}`}
                          >
                            <Trash2 size={13} /> 删除
                          </button>
                        )}
                      </footer>
                    </article>
                  ))}
                </div>
              )
            )}

            {tab === 'volumes' && (
              volumes.length === 0 ? (
                <div className="card ctr-empty-card">
                  <EmptyState
                    icon={HardDrive}
                    title="还没有存储卷"
                    description={engineReady ? '当前引擎中没有任何存储卷。创建命名卷后可在容器或应用模板中使用。' : '容器引擎当前不可用，暂时无法读取存储卷列表。'}
                    action={manageEngine && engineReady ? <button type="button" className="btn btn-primary btn-sm" onClick={openVolumeModal}><Plus size={15} /> 新建卷</button> : undefined}
                  />
                </div>
              ) : (
                <section className="card ctr-table-card" aria-label="存储卷列表">
                  <div className="table-wrap ctr-table-wrap">
                    <table className="data-table ctr-table ctr-table-volumes">
                      <thead>
                        <tr>
                          <th>存储卷</th>
                          <th>挂载点</th>
                          <th>大小</th>
                          <th>使用状态</th>
                          <th>创建时间</th>
                          {manageEngine && <th className="ctr-col-actions">操作</th>}
                        </tr>
                      </thead>
                      <tbody>
                        {volumes.map((volume) => {
                          const deleteTitle = !engineReady
                            ? '容器引擎不可用，暂时无法删除存储卷'
                            : volume.inUse
                              ? '存储卷正在被容器使用，不能删除'
                              : '删除存储卷（其中的数据将永久丢失）';
                          return (
                            <tr key={volume.name}>
                              <td>
                                <div className="ctr-vol-cell">
                                  <strong className="ctr-vol-name mono" title={volume.name}>{volume.name}</strong>
                                  <span className="ctr-vol-driver">驱动 {volume.driver}</span>
                                </div>
                              </td>
                              <td>
                                <code
                                  className="ctr-mountpoint mono"
                                  title={volume.mountpoint ?? '引擎未提供挂载点，或当前账号无权查看（服务端已脱敏）'}
                                >
                                  {volume.mountpoint ?? '未提供或已脱敏'}
                                </code>
                              </td>
                              <td><span className="ctr-nowrap" title={volume.sizeBytes === null ? '引擎未提供卷大小' : undefined}>{formatBytes(volume.sizeBytes)}</span></td>
                              <td><Badge tone={volume.inUse ? 'info' : 'neutral'} dot>{volume.inUse ? '使用中' : '未使用'}</Badge></td>
                              <td>
                                <time className="ctr-time" dateTime={isoTime(volume.createdAt)} title={formatDateTime(volume.createdAt, true)}>
                                  {formatDateTime(volume.createdAt)}
                                </time>
                              </td>
                              {manageEngine && (
                                <td className="ctr-col-actions">
                                  <button
                                    type="button"
                                    className="icon-btn danger-hover"
                                    aria-label={`删除存储卷 ${volume.name}`}
                                    title={deleteTitle}
                                    disabled={volume.inUse || !engineReady}
                                    onClick={() => openConfirm({ kind: 'volume', volume })}
                                  >
                                    <Trash2 size={15} />
                                  </button>
                                </td>
                              )}
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  <div className="table-footnote">
                    <span>共 {volumes.length} 个存储卷，{usedVolumeCount} 个正在使用。未使用的存储卷可删除；使用中的卷需先停止并移除相关容器。</span>
                  </div>
                </section>
              )
            )}

            {canViewCompose && (
              <div className="compose-host" hidden={tab !== 'compose'}>
                <ComposePanel onCountChange={setStackCount} />
              </div>
            )}

            {tab === 'compose' && !canViewCompose && (
              <div className="card compose-denied">
                <Notice tone="info" title="当前账号没有 Compose 栈访问权限">
                  查看 Compose 栈需要“托管容器操作与日志”“读取 Compose 原始 YAML”或“部署 Compose 栈”权限之一；请联系管理员在“用户与权限”中授权。你仍可浏览有权限查看的容器、镜像、网络与存储卷。
                </Notice>
              </div>
            )}
          </div>

          <Modal
            open={Boolean(logsTarget)}
            onClose={closeLogs}
            title={<span className="ctr-modal-title">{logsTarget ? `容器日志 · ${logsData?.name ?? logsTarget.name}` : '容器日志'}</span>}
            subtitle="最近 200 行标准输出 / 标准错误 · 只读纯文本"
            icon={<Terminal size={20} />}
            size="lg"
            footer={
              <>
                <span className="ctr-modal-footnote">日志仅作为纯文本展示，不执行其中任何内容。</span>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => { if (logsTarget) void fetchLogs(logsTarget, false); }}
                  disabled={logsLoading}
                >
                  <RefreshCw size={15} className={logsLoading ? 'spin' : undefined} />
                  {logsLoading && logsData ? '刷新中…' : '刷新日志'}
                </button>
                <button type="button" className="btn btn-primary" onClick={closeLogs}>关闭</button>
              </>
            }
          >
            {logsTarget && (
              <div className="ctr-logs">
                <div className="ctr-logs-toolbar">
                  <div className="ctr-logs-meta">
                    <span className="ctr-logs-target mono" title={logsTarget.id}>{logsTarget.name}</span>
                    {logsData && <Badge tone={logsData.simulated ? 'info' : 'neutral'}>{logsData.simulated ? '模拟日志' : '引擎日志'}</Badge>}
                    {logsData && (
                      <span>
                        {logsData.truncated ? `显示最后 ${logsData.lines.length} 行` : `共 ${logsData.lines.length} 行`} · tail={logsData.tail}
                      </span>
                    )}
                  </div>
                </div>
                {logsData?.simulated && (
                  <Notice tone="info" compact title="演示模式 · 模拟日志">
                    以下内容由模拟引擎生成，不代表真实容器输出；不会拉取或执行任何日志中的指令。
                  </Notice>
                )}
                {logsData?.truncated && (
                  <Notice tone="info" compact>
                    日志超过 {logsData.tail} 行上限，仅显示最后 {logsData.lines.length} 行，更早的输出已省略。
                  </Notice>
                )}
                {logsError && logsData && (
                  <Notice tone="warning" compact>刷新日志失败：{logsError}。以下为上次读取的内容。</Notice>
                )}
                {logsLoading && !logsData && (
                  <div className="ctr-logs-loading" role="status"><Spinner size={17} /> 正在读取最近日志…</div>
                )}
                {logsError && !logsData && (
                  <Notice
                    tone="danger"
                    compact
                    title="日志读取失败"
                    action={<button type="button" className="btn btn-secondary btn-sm" onClick={() => void fetchLogs(logsTarget, true)}>重试</button>}
                  >
                    {logsError}
                  </Notice>
                )}
                {logsData ? (
                  <pre className={cx('ctr-logs-pre mono', logsLoading && 'is-refreshing')} aria-label="容器日志内容" tabIndex={0}>
                    {logsData.lines.length > 0 ? logsData.lines.join('\n') : '（暂无日志输出）'}
                  </pre>
                ) : (!logsError && !logsLoading) ? (
                  <pre className="ctr-logs-pre mono" aria-label="容器日志内容" tabIndex={0}>（暂无日志输出）</pre>
                ) : null}
              </div>
            )}
          </Modal>

          {confirmTarget && (() => {
            const copy = confirmCopy(confirmTarget);
            return (
              <ConfirmDialog
                open
                title={copy.title}
                description={copy.description}
                confirmLabel={copy.confirmLabel}
                tone={copy.tone}
                busy={confirmBusy}
                onClose={() => { if (!confirmBusy) setConfirmTarget(null); }}
                onConfirm={() => void handleConfirm()}
              >
                {confirmTarget.kind === 'container' && (
                  <div className="ctr-confirm-extra">
                    {confirmTarget.container.appId && (
                      <Notice tone="info" compact>
                        该容器由 Docker 商店托管（实例 @{confirmTarget.container.appId}）。建议前往 <Link to="/apps" className="ctr-inline-link" onClick={() => setConfirmTarget(null)}>Docker 商店</Link> 卸载应用，以同步清理应用记录与专属命名卷；此处的容器删除 API 同样可用。
                      </Notice>
                    )}
                    <label className="ctr-check">
                      <input
                        type="checkbox"
                        checked={removeVolumes}
                        disabled={confirmBusy}
                        onChange={(event) => setRemoveVolumes(event.target.checked)}
                      />
                      <span>
                        <strong>同时删除关联存储卷</strong>
                        <small>将请求引擎清理该容器关联的匿名卷；命名卷是否保留取决于引擎实现，建议先确认数据已备份。</small>
                      </span>
                    </label>
                  </div>
                )}
                {confirmTarget.kind === 'prune' && (
                  <p className="ctr-confirm-hint">
                    当前检测到 <strong>{danglingCount}</strong> 个悬空镜像{danglingCount === 0 ? '，执行清理不会移除任何镜像。' : '，仅这些未使用的悬空镜像会被清理。'}
                  </p>
                )}
              </ConfirmDialog>
            );
          })()}

          <Modal
            open={networkOpen}
            onClose={closeNetworkModal}
            title="新建网络"
            subtitle="创建自定义桥接网络，供容器之间进行隔离通信。"
            icon={<Network size={20} />}
            size="md"
            closeDisabled={netSaving}
            footer={
              <>
                <button type="button" className="btn btn-secondary" onClick={closeNetworkModal} disabled={netSaving}>取消</button>
                <button type="submit" form="ctr-network-form" className="btn btn-primary" disabled={netSaving}>
                  {netSaving ? <Spinner size={15} /> : <Plus size={15} />}
                  {netSaving ? '正在创建…' : '创建网络'}
                </button>
              </>
            }
          >
            <form id="ctr-network-form" className="form-stack ctr-modal-form" onSubmit={(event) => void handleCreateNetwork(event)} noValidate>
              <label className="field">
                <span className="field-label">网络名称 <em>*</em></span>
                <input
                  className="input mono"
                  value={netName}
                  onChange={(event) => { setNetName(event.target.value); if (netError) setNetError(null); }}
                  placeholder="例如 app-backend"
                  maxLength={63}
                  disabled={netSaving}
                  autoComplete="off"
                  spellCheck={false}
                  data-autofocus
                />
                <span className="field-hint">字母或数字开头，可含字母、数字、下划线、点和短横线，最长 63 个字符；名称不能与现有网络重复。</span>
              </label>
              <div className="form-grid">
                <label className="field">
                  <span className="field-label">子网（可选）</span>
                  <input
                    className="input mono"
                    value={netSubnet}
                    onChange={(event) => { setNetSubnet(event.target.value); if (netError) setNetError(null); }}
                    placeholder="172.30.0.0/24"
                    maxLength={40}
                    disabled={netSaving}
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <span className="field-hint">IPv4 CIDR，前缀长度 /8–/30，主机位须为 0（例如 172.30.0.0/24）。</span>
                </label>
                <label className="field">
                  <span className="field-label">网关（可选）</span>
                  <input
                    className="input mono"
                    value={netGateway}
                    onChange={(event) => { setNetGateway(event.target.value); if (netError) setNetError(null); }}
                    placeholder="172.30.0.1"
                    maxLength={40}
                    disabled={netSaving}
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <span className="field-hint">网关需位于所填子网内；留空则由引擎自动分配。</span>
                </label>
              </div>
              <div className="switch-row">
                <div>
                  <strong>内部网络</strong>
                  <p>仅允许容器间通信，不配置外部路由；适合数据库等不应直接出站的内部服务。</p>
                </div>
                <Switch checked={netInternal} onChange={setNetInternal} disabled={netSaving} label="内部网络" />
              </div>
              {netError && <Notice tone="danger" compact>{netError}</Notice>}
              <Notice tone="info" compact>
                填写网关时必须同时填写子网，且网关地址需在子网范围内；留空子网与网关时由引擎自动分配。内置网络由引擎维护，不能删除或通过此表单修改。
              </Notice>
            </form>
          </Modal>

          <Modal
            open={volumeOpen}
            onClose={closeVolumeModal}
            title="新建存储卷"
            subtitle="创建由容器引擎管理的命名卷，用于持久化容器数据。"
            icon={<HardDrive size={20} />}
            size="md"
            closeDisabled={volumeSaving}
            footer={
              <>
                <button type="button" className="btn btn-secondary" onClick={closeVolumeModal} disabled={volumeSaving}>取消</button>
                <button type="submit" form="ctr-volume-form" className="btn btn-primary" disabled={volumeSaving}>
                  {volumeSaving ? <Spinner size={15} /> : <Plus size={15} />}
                  {volumeSaving ? '正在创建…' : '创建存储卷'}
                </button>
              </>
            }
          >
            <form id="ctr-volume-form" className="form-stack ctr-modal-form" onSubmit={(event) => void handleCreateVolume(event)} noValidate>
              <label className="field">
                <span className="field-label">存储卷名称 <em>*</em></span>
                <input
                  className="input mono"
                  value={volumeName}
                  onChange={(event) => { setVolumeName(event.target.value); if (volumeError) setVolumeError(null); }}
                  placeholder="例如 app-data"
                  maxLength={63}
                  disabled={volumeSaving}
                  autoComplete="off"
                  spellCheck={false}
                  data-autofocus
                />
                <span className="field-hint">字母或数字开头，可含字母、数字、下划线、点和短横线，最长 63 个字符；名称需在引擎内唯一，创建后不可重命名。</span>
              </label>
              {volumeError && <Notice tone="danger" compact>{volumeError}</Notice>}
              <Notice tone="info" compact>
                新建的命名卷初始为空，不会自动挂载到任何容器。应用模板的专属命名卷在安装应用时自动创建，无需手动新建。
              </Notice>
            </form>
          </Modal>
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
