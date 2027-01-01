import { useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  Boxes,
  ChevronDown,
  Clock3,
  Container,
  Download,
  FileText,
  HardDrive,
  Network,
  Play,
  Plus,
  RefreshCw,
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
import { ContainerInsights } from '../components/ContainerInsights';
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
        return { label: '健康', tone: 'success', title: '健康检查通过' };
      case 'unhealthy':
        return { label: '健康检查异常', tone: 'danger', title: '健康检查未通过' };
      case 'starting':
        return { label: '健康检查中', tone: 'info', title: '等待首次健康检查结果' };
      case 'none':
        return { label: '在线运行', tone: 'neutral', title: '未配置健康检查' };
      default:
        return { label: '在线运行', tone: 'neutral', title: '引擎未报告健康检查状态' };
    }
  }
  if (state === 'restarting') return { label: '离线', tone: 'neutral', title: '正在重启，暂不可用' };
  if (state === 'paused') return { label: '离线', tone: 'neutral', title: '已暂停，暂不可用' };
  return { label: '离线', tone: 'neutral', title: '未在运行' };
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
            将删除容器 <strong className="mono">{target.container.name}</strong>（<span className="mono">{shortId(target.container.id)}</span>）。可写层数据不可恢复，运行中的容器需先停止。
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
            将删除本地镜像 <strong className="mono">{label}</strong>（<span className="mono">{shortId(target.image.id)}</span>）；未被容器使用才能删除。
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
            仍有 <strong>{target.network.containers.length}</strong> 个容器连接，删除可能被引擎拒绝。请先断开相关容器。
          </>
        ) : (
          <>将删除自定义网络 <strong className="mono">{target.network.name}</strong>；内置网络或仍有容器连接时不可删除。</>
        ),
        confirmLabel: '删除网络',
        tone: 'danger',
      };
    case 'volume':
      return {
        title: `删除存储卷“${target.volume.name}”？`,
        description: (
          <>
            存储卷 <strong className="mono">{target.volume.name}</strong> 中的数据将永久丢失；使用中的无法删除。
          </>
        ),
        confirmLabel: '删除存储卷',
        tone: 'danger',
      };
    case 'prune':
    default:
      return {
        title: '清理悬空镜像？',
        description: '清理未使用的悬空镜像并回收空间；使用中或带标签的不受影响。',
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
  const [composeActionSlot, setComposeActionSlot] = useState<HTMLSpanElement | null>(null);
  const [storageOpen, setStorageOpen] = useState(false);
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
  const [logsLive, setLogsLive] = useState(false);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [updateTarget, setUpdateTarget] = useState<DockerContainer | null>(null);
  const logsPreRef = useRef<HTMLPreElement | null>(null);
  const logsSourceRef = useRef<EventSource | null>(null);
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
  const usedVolumeCount = volumes.filter((item) => item.inUse).length;
  const engineTitle = simulated
    ? 'Podman 兼容引擎'
    : engine?.engine === 'docker'
      ? 'Docker 兼容引擎'
      : engine?.engine === 'podman'
        ? 'Podman 容器引擎'
        : 'Podman 兼容容器引擎';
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
  if (canManagedOperate) grantedCapabilities.push('托管容器与 Compose 操作');
  if (canUnmanagedRead) grantedCapabilities.push('查看非托管容器');
  if (canUnmanagedLogs) grantedCapabilities.push('非托管容器日志');
  if (canUnmanagedOperate) grantedCapabilities.push('启停非托管容器');
  if (canUnmanagedAdmin) grantedCapabilities.push('管理非托管容器、镜像、网络与存储卷');
  if (canReadComposeYaml) grantedCapabilities.push('查看 Compose YAML');
  if (canDeployCompose) grantedCapabilities.push('部署与下线 Compose 栈');
  const accessSummary = admin
    ? null
    : grantedCapabilities.length > 0
      ? `当前账号（${user ? roleLabel(user.role) : '访客'}）已授权：${grantedCapabilities.join('、')}。`
      : '当前账号只读，敏感字段已脱敏。';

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
          remove ? `已删除容器“${target.container.name}”，已请求清理关联存储卷。` : `已删除容器“${target.container.name}”，未删除存储卷。`,
          '删除容器成功',
        );
      } else if (target.kind === 'image') {
        failureTitle = '删除镜像失败';
        const label = target.image.repoTags[0] ?? shortId(target.image.id);
        await api<{ ok: boolean; id: string; tags: string[] }>(`/images/${encodeURIComponent(target.image.id)}`, { method: 'DELETE' });
        toast.success(`镜像“${label}”已删除。`, '删除镜像成功');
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
          toast.info('没有可清理的悬空镜像。', '清理完成');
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
      setNetError('名称须以字母或数字开头，仅含字母、数字、下划线、点和短横线，最长 63 字符。');
      return;
    }
    if (gateway && !subnet) {
      setNetError('填写网关时须同时填写子网。');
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
      setVolumeError('名称须以字母或数字开头，仅含字母、数字、下划线、点和短横线，最长 63 字符。');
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

  const stopLogsStream = () => {
    if (logsSourceRef.current) {
      logsSourceRef.current.close();
      logsSourceRef.current = null;
    }
    setLogsLive(false);
  };

  const startLogsStream = (container: DockerContainer) => {
    stopLogsStream();
    setLogsLive(true);
    setLogsError(null);
    const es = new EventSource(`/api/containers/${encodeURIComponent(container.id)}/logs/stream?tail=100`, { withCredentials: true });
    logsSourceRef.current = es;
    setLogsData((prev) => prev ?? { containerId: container.id, name: container.name, lines: [], tail: 100, truncated: false, simulated: false });
    es.onmessage = (ev) => {
      try {
        const line = JSON.parse(ev.data) as string;
        setLogsData((prev) => {
          const base = prev ?? { containerId: container.id, name: container.name, lines: [], tail: 100, truncated: false, simulated: false };
          const nextLines = [...base.lines, line];
          if (nextLines.length > 600) nextLines.splice(0, nextLines.length - 600);
          return { ...base, lines: nextLines };
        });
        window.requestAnimationFrame(() => {
          if (logsPreRef.current) logsPreRef.current.scrollTop = logsPreRef.current.scrollHeight;
        });
      } catch {
        // Ignore malformed SSE event.
      }
    };
    es.onerror = () => {
      stopLogsStream();
    };
  };

  const handleUpdateContainer = async () => {
    if (!updateTarget) return;
    const target = updateTarget;
    setUpdatingId(target.id);
    try {
      await api(`/containers/${encodeURIComponent(target.id)}/update`, { method: 'POST', body: {} });
      toast.success(`已拉取最新镜像并重建容器 ${target.name}（存储卷与配置已保留）。`, '镜像更新完成');
      setUpdateTarget(null);
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '镜像更新失败');
    } finally {
      setUpdatingId(null);
    }
  };

  const openLogs = (container: DockerContainer) => {
    if (!containerCapabilities(container).logs || !engineReady) return;
    stopLogsStream();
    setLogsTarget(container);
    void fetchLogs(container, true);
  };

  const closeLogs = () => {
    stopLogsStream();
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
      toast.success(job.simulated ? `镜像“${job.reference}”已加入本地镜像库${sizeText}。` : `镜像“${job.reference}”已拉取到本机${sizeText}。`, '镜像已就绪');
    } else {
      toast.error(job.error ?? '镜像拉取失败。', '拉取镜像失败');
    }
  };

  return (
    <div className="page ctr-page">
      <PageHeader
        title="Podman 管理"
        description="容器、镜像、网络与 Compose 编排"
        actions={
          <>
            <Link to="/apps" className="btn btn-secondary"><Boxes size={15} /> Docker 商店</Link>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing || (loading && !data)}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} /> 刷新
            </button>
          </>
        }
      />

      {loading && !data && <LoadingState label="正在加载容器数据…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {!simulated && !engineReady && (
            <Notice tone="warning" compact title="容器引擎当前不可用">
              <div>
                {engine?.error ?? '无法连接容器引擎。'} 当前仅可查看，写操作已暂停。
                <span className="ctr-engine-hint"> 请确认引擎已启动（例如 <code>systemctl --user enable --now podman.socket</code>）后刷新。</span>
              </div>
            </Notice>
          )}

          {error && (
            <Notice tone="warning" compact title="刷新容器引擎数据失败">
              {error} 当前为上次读取的数据。
            </Notice>
          )}

          {accessSummary && <p className="ctr-access-note">{accessSummary}</p>}

          <section
            className={cx('ctr-engine-strip', simulated && 'is-simulated', !engineReady && 'is-unavailable')}
            aria-label="容器引擎信息"
          >
            <div className="ctr-engine-summary">
              <span className={cx('ctr-engine-led', simulated ? 'is-sim' : engineReady ? 'is-ok' : 'is-off')} aria-hidden="true" />
              <span className="ctr-engine-name" title={`端点 ${displayEndpoint(engine?.endpoint)}`}>{engineTitle}</span>
              {engine?.version && (
                <span className="ctr-engine-ver mono">
                  {engine.version.replace(/-simulated$/i, '')}{engine.apiVersion ? ` (API ${engine.apiVersion})` : ''}
                </span>
              )}
              {!engineReady && <span className="ctr-engine-state">不可用</span>}
            </div>
            {engineReady && (
              <div className="ctr-engine-stats-inline">
                <span className="ctr-engine-sep" aria-hidden="true">·</span>
                <span>运行 <strong>{formatCount(engine?.containersRunning ?? runningCount)}</strong> / 停止 <strong>{formatCount(engine?.containersStopped ?? stoppedCount)}</strong></span>
                {usage && (
                  <>
                    <span className="ctr-engine-sep" aria-hidden="true">·</span>
                    <span>已知占用 <strong>{formatBytes(usageTotal)}</strong></span>
                  </>
                )}
              </div>
            )}
            {usage && engineReady && (
              <button
                type="button"
                className="ctr-storage-toggle"
                aria-expanded={storageOpen}
                aria-controls="ctr-storage-details"
                onClick={() => setStorageOpen((open) => !open)}
              >
                {storageOpen ? '收起存储详情' : '展开存储详情'}
                <ChevronDown size={14} aria-hidden="true" className={storageOpen ? 'is-open' : undefined} />
              </button>
            )}
          </section>

          {usage && engineReady && (
            <section
              id="ctr-storage-details"
              className="card ctr-usage-card ctr-storage-details"
              aria-labelledby="ctr-usage-title"
              hidden={!storageOpen}
            >
              <div className="ctr-usage-head">
                <div className="ctr-usage-title-row">
                  <h2 id="ctr-usage-title">存储占用</h2>
                  <Badge tone={simulated ? 'info' : 'success'} dot>{simulated ? '引擎估算' : '引擎上报'}</Badge>
                </div>
                <span className="ctr-usage-note">
                  已上报项合计{usagePartial ? '（不完整）' : ''}
                </span>
              </div>
              <div className="ctr-usage-top">
                <div className="ctr-usage-total">
                  <span className="ctr-usage-total-label">已知占用合计</span>
                  <strong>{formatBytes(usageTotal)}</strong>
                  <span className="ctr-usage-total-note">镜像 + 容器可写层 + 存储卷</span>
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
                      <span className="ctr-usage-bar-empty">暂无占用数据</span>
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
                      <TriangleAlert size={12} aria-hidden="true" /> 部分项目未上报，合计可能偏低。
                    </div>
                  )}
                </div>
              </div>
              <div className="ctr-usage-details">
                <div className="ctr-usage-item is-images">
                  <span className="ctr-usage-item-label">镜像占用</span>
                  <strong>{formatBytes(usage.imagesBytes)}</strong>
                  <em>可回收 {formatBytes(usage.reclaimableImagesBytes)}（未使用镜像）</em>
                </div>
                <div className="ctr-usage-item is-writable">
                  <span className="ctr-usage-item-label">容器可写层</span>
                  {usage.containersWritableKnown
                    ? <strong>{formatBytes(usage.containersWritableBytes)}</strong>
                    : <strong className="is-unknown">引擎未报告</strong>}
                  <em>{usage.containersWritableKnown ? '不含镜像与存储卷' : '大小未知'}</em>
                </div>
                <div className="ctr-usage-item is-volumes">
                  <span className="ctr-usage-item-label">存储卷</span>
                  {usage.volumesSizeKnown
                    ? <strong>{formatBytes(usage.volumesBytes)}</strong>
                    : <strong className="is-unknown">引擎未报告</strong>}
                  <em>{usage.volumesSizeKnown ? `可回收 ${formatBytes(usage.reclaimableVolumesBytes)}（未使用卷）` : '引擎未报告卷大小'}</em>
                </div>
                <div className="ctr-usage-item is-reclaim">
                  <span className="ctr-usage-item-label">可回收空间（估算）</span>
                  <strong>{formatBytes(reclaimableTotal)}</strong>
                  <em>未使用镜像 {formatBytes(usage.reclaimableImagesBytes)} + 未使用卷 {formatBytes(usage.reclaimableVolumesBytes)}{!usage.volumesSizeKnown ? '（可能不全）' : ''}</em>
                </div>
              </div>
            </section>
          )}

          {engineReady && <ContainerInsights />}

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
            <div className="ctr-tabs-actions">
              {manageEngine && tab === 'images' && (
                <>
                  {admin && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => openPull('')}
                      disabled={!engineReady}
                      title={!engineReady ? '引擎不可用，无法拉取镜像' : '拉取公开镜像到本机'}
                    >
                      <Download size={15} /> 拉取镜像
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => openConfirm({ kind: 'prune' })}
                    disabled={!engineReady}
                    title={!engineReady ? '引擎不可用，无法清理镜像' : '清理未使用的悬空镜像'}
                  >
                    <Trash2 size={14} /> 清理悬空镜像
                  </button>
                </>
              )}
              {manageEngine && tab === 'networks' && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={openNetworkModal}
                  disabled={!engineReady}
                  title={!engineReady ? '引擎不可用，无法创建网络' : '创建自定义网络'}
                >
                  <Plus size={15} /> 新建网络
                </button>
              )}
              {manageEngine && tab === 'volumes' && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={openVolumeModal}
                  disabled={!engineReady}
                  title={!engineReady ? '引擎不可用，无法创建存储卷' : '创建存储卷'}
                >
                  <Plus size={15} /> 新建卷
                </button>
              )}
              {tab === 'compose' && canViewCompose && canDeployCompose && (
                <span ref={setComposeActionSlot} className="ctr-compose-action-slot" />
              )}
            </div>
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
                        ? '引擎不可用，恢复连接后重试。'
                        : simulated
                          ? '还没有容器，可在 Docker 商店安装应用。'
                          : '还没有容器，可从 Docker 商店安装或用 Podman 创建。'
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
                    const disabledReason = !engineReady ? '引擎不可用，无法操作' : null;
                    const hasAnyControl = caps.logs || caps.operate || caps.remove;
                    const canStart = container.state === 'exited' || container.state === 'stopped' || container.state === 'created';
                    const canStop = container.state === 'running' || container.state === 'restarting';
                    const canRestart = container.state !== 'removing';
                    const actionTitle = (allowed: boolean, stateHint: string, idleTitle: string) => (
                      busy ? '正在操作…' : disabledReason ?? (allowed ? idleTitle : stateHint)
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
                                  <Link to="/apps" className="ctr-managed-link" title={`由 Docker 商店托管，实例 @${container.appId}`}>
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
                                  title={!engineReady ? '引擎不可用，无法读取日志' : '查看最近 200 行日志'}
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
                                    title={actionTitle(canStart, container.state === 'paused' ? '已暂停，请用重启恢复' : container.state === 'removing' ? '正在移除，无法启动' : '无需启动，可尝试重启', '启动容器')}
                                    disabled={actionDisabled(canStart)}
                                    onClick={() => void runContainerAction(container, 'start')}
                                  >
                                    {busy === 'start' ? <Spinner size={14} /> : <Play size={15} />}
                                  </button>
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    aria-label={`停止容器 ${container.name}`}
                                    title={actionTitle(canStop, '未在运行，无需停止', '停止容器')}
                                    disabled={actionDisabled(canStop)}
                                    onClick={() => void runContainerAction(container, 'stop')}
                                  >
                                    {busy === 'stop' ? <Spinner size={14} /> : <Square size={14} />}
                                  </button>
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    aria-label={`重启容器 ${container.name}`}
                                    title={actionTitle(canRestart, '正在移除，无法重启', '重启容器')}
                                    disabled={actionDisabled(canRestart)}
                                    onClick={() => void runContainerAction(container, 'restart')}
                                  >
                                    {busy === 'restart' ? <Spinner size={14} /> : <RotateCw size={15} />}
                                  </button>
                                </>
                              )}
                              {caps.remove && (
                                <>
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    aria-label={`更新镜像并重建 ${container.name}`}
                                    title={!engineReady ? '引擎不可用' : updatingId === container.id ? '正在更新镜像…' : '拉取最新镜像并保留卷重建'}
                                    disabled={!engineReady || Boolean(busy) || updatingId !== null}
                                    onClick={() => setUpdateTarget(container)}
                                  >
                                    {updatingId === container.id ? <Spinner size={14} /> : <Download size={15} />}
                                  </button>
                                  <button
                                    type="button"
                                    className="icon-btn danger-hover"
                                    aria-label={`删除容器 ${container.name}`}
                                    title={!engineReady ? '引擎不可用，无法删除' : busy ? '正在操作…' : '删除容器'}
                                    disabled={!engineReady || Boolean(busy)}
                                    onClick={() => openConfirm({ kind: 'container', container })}
                                  >
                                    <Trash2 size={15} />
                                  </button>
                                </>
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
                                <strong title={container.memoryLimitBytes ? `内存上限 ${formatBytes(container.memoryLimitBytes)}` : undefined}>{formatBytes(container.memoryBytes)}</strong>
                              </span>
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
                    description={engineReady ? '还没有本地镜像，可安装应用或拉取。' : '引擎不可用，无法读取镜像。'}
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
                            ? '引擎不可用，无法删除镜像'
                            : inUse
                              ? `仍被 ${image.containers} 个容器使用，无法删除`
                              : image.dangling
                                ? '删除悬空镜像'
                                : '删除本地镜像';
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
                    <span>共 {images.length} 个镜像{danglingCount > 0 ? `，其中 ${danglingCount} 个悬空` : ''}；使用中的不可删除。</span>
                    <span className="ctr-footnote-mono">ID 仅显示前 12 位</span>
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
                    description={engineReady ? '还没有网络。' : '引擎不可用，无法读取网络。'}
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
                            title={!engineReady ? '引擎不可用，无法删除网络' : network.containers.length > 0 ? `仍有 ${network.containers.length} 个容器连接，可能被拒绝` : `删除网络 ${network.name}`}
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
                    description={engineReady ? '还没有存储卷。' : '引擎不可用，无法读取存储卷。'}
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
                            ? '引擎不可用，无法删除存储卷'
                            : volume.inUse
                              ? '正在被容器使用，不能删除'
                              : '删除存储卷，数据将永久丢失';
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
                                  title={volume.mountpoint ?? '未提供挂载点，或无权查看'}
                                >
                                  {volume.mountpoint ?? '未提供或已脱敏'}
                                </code>
                              </td>
                              <td><span className="ctr-nowrap" title={volume.sizeBytes === null ? '引擎未提供大小' : undefined}>{formatBytes(volume.sizeBytes)}</span></td>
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
                    <span>共 {volumes.length} 个存储卷，{usedVolumeCount} 个使用中；使用中的需先移除相关容器。</span>
                  </div>
                </section>
              )
            )}

            {canViewCompose && (
              <div className="compose-host" hidden={tab !== 'compose'}>
                <ComposePanel onCountChange={setStackCount} actionSlot={composeActionSlot} />
              </div>
            )}

            {tab === 'compose' && !canViewCompose && (
              <div className="card compose-denied">
                <Notice tone="info" title="无权访问 Compose 栈">
                  需要 Compose 栈的查看或部署权限，请联系管理员授权。
                </Notice>
              </div>
            )}
          </div>

          <Modal
            open={Boolean(logsTarget)}
            onClose={closeLogs}
            title={<span className="ctr-modal-title">{logsTarget ? `容器日志 · ${logsData?.name ?? logsTarget.name}` : '容器日志'}</span>}
            subtitle="最近 200 行 · 只读"
            icon={<Terminal size={20} />}
            size="lg"
            footer={
              <>
                <span className="ctr-modal-footnote">{logsLive ? 'SSE 实时日志追踪中…' : '日志仅作纯文本显示，不会执行。'}</span>
                <button
                  type="button"
                  className={cx('btn', logsLive ? 'btn-primary' : 'btn-secondary')}
                  onClick={() => {
                    if (!logsTarget) return;
                    if (logsLive) stopLogsStream();
                    else startLogsStream(logsTarget);
                  }}
                >
                  {logsLive ? <Square size={14} /> : <Play size={14} />}
                  {logsLive ? '暂停实时追踪' : '实时追踪 (SSE)'}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => { stopLogsStream(); if (logsTarget) void fetchLogs(logsTarget, false); }}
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
                    {logsData && <Badge tone="neutral">引擎日志</Badge>}
                    {logsData && (
                      <span>
                        {logsData.truncated ? `显示最后 ${logsData.lines.length} 行` : `共 ${logsData.lines.length} 行`} · tail={logsData.tail}
                      </span>
                    )}
                  </div>
                </div>
                {logsData?.truncated && (
                  <Notice tone="info" compact>
                    超过 {logsData.tail} 行上限，仅显示最后 {logsData.lines.length} 行。
                  </Notice>
                )}
                {logsError && logsData && (
                  <Notice tone="warning" compact>刷新失败：{logsError}。以下为上次内容。</Notice>
                )}
                {logsLoading && !logsData && (
                  <div className="ctr-logs-loading" role="status"><Spinner size={17} /> 正在加载日志…</div>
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
                  <pre ref={logsPreRef} className={cx('ctr-logs-pre mono', logsLoading && 'is-refreshing')} aria-label="容器日志内容" tabIndex={0}>
                    {logsData.lines.length > 0 ? logsData.lines.join('\n') : '（暂无日志输出）'}
                  </pre>
                ) : (!logsError && !logsLoading) ? (
                  <pre ref={logsPreRef} className="ctr-logs-pre mono" aria-label="容器日志内容" tabIndex={0}>（暂无日志输出）</pre>
                ) : null}
              </div>
            )}
          </Modal>

          <ConfirmDialog
            open={Boolean(updateTarget)}
            title="拉取最新镜像并重建容器？"
            description={
              updateTarget ? (
                <>将先拉取 <strong className="mono">{updateTarget.image}</strong> 的最新镜像，再保留原端口、环境变量与命名卷原地重建容器 <strong>{updateTarget.name}</strong>。重建期间服务会有短暂中断。</>
              ) : undefined
            }
            confirmLabel="拉取并重建"
            busy={Boolean(updatingId)}
            onClose={() => { if (!updatingId) setUpdateTarget(null); }}
            onConfirm={() => void handleUpdateContainer()}
          />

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
                        该容器由 Docker 商店托管（实例 @{confirmTarget.container.appId}）。建议在 <Link to="/apps" className="ctr-inline-link" onClick={() => setConfirmTarget(null)}>Docker 商店</Link> 卸载，以一并清理应用记录和专属卷。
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
                        <small>将清理关联匿名卷；命名卷是否删除取决于引擎。请先备份数据。</small>
                      </span>
                    </label>
                  </div>
                )}
                {confirmTarget.kind === 'prune' && (
                  <p className="ctr-confirm-hint">
                    检测到 <strong>{danglingCount}</strong> 个悬空镜像{danglingCount === 0 ? '，无需清理。' : '，仅清理这些。'}
                  </p>
                )}
              </ConfirmDialog>
            );
          })()}

          <Modal
            open={networkOpen}
            onClose={closeNetworkModal}
            title="新建网络"
            subtitle="创建自定义桥接网络。"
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
                <span className="field-hint">字母或数字开头，可含字母、数字、下划线、点和短横线，最长 63 字符。</span>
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
                  <span className="field-hint">IPv4 CIDR，前缀 /8–/30，主机位为 0（如 172.30.0.0/24）。</span>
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
                  <span className="field-hint">须在子网内，留空自动分配。</span>
                </label>
              </div>
              <div className="switch-row">
                <div>
                  <strong>内部网络</strong>
                  <p>仅允许容器间通信，不能访问外部网络。</p>
                </div>
                <Switch checked={netInternal} onChange={setNetInternal} disabled={netSaving} label="内部网络" />
              </div>
              {netError && <Notice tone="danger" compact>{netError}</Notice>}
            </form>
          </Modal>

          <ConfirmDialog
            open={Boolean(updateTarget)}
            title="拉取最新镜像并重建容器？"
            description={
              updateTarget ? (
                <>将先拉取 <strong className="mono">{updateTarget.image}</strong> 的最新镜像，再保留原端口、环境变量与命名卷原地重建容器 <strong>{updateTarget.name}</strong>。重建期间服务会有短暂中断。</>
              ) : undefined
            }
            confirmLabel="拉取并重建"
            busy={Boolean(updatingId)}
            onClose={() => { if (!updatingId) setUpdateTarget(null); }}
            onConfirm={() => void handleUpdateContainer()}
          />

          <Modal
            open={volumeOpen}
            onClose={closeVolumeModal}
            title="新建存储卷"
            subtitle="创建命名存储卷，用于持久化数据。"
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
                <span className="field-hint">字母或数字开头，可含字母、数字、下划线、点和短横线，最长 63 字符；创建后不可重命名。</span>
              </label>
              {volumeError && <Notice tone="danger" compact>{volumeError}</Notice>}
            </form>
          </Modal>

          <ConfirmDialog
            open={Boolean(updateTarget)}
            title="拉取最新镜像并重建容器？"
            description={
              updateTarget ? (
                <>将先拉取 <strong className="mono">{updateTarget.image}</strong> 的最新镜像，再保留原端口、环境变量与命名卷原地重建容器 <strong>{updateTarget.name}</strong>。重建期间服务会有短暂中断。</>
              ) : undefined
            }
            confirmLabel="拉取并重建"
            busy={Boolean(updatingId)}
            onClose={() => { if (!updatingId) setUpdateTarget(null); }}
            onConfirm={() => void handleUpdateContainer()}
          />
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
