import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  Boxes,
  Download,
  FileText,
  HardDrive,
  KeyRound,
  Network,
  Pencil,
  Play,
  Plus,
  PowerOff,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Square,
  Terminal,
  Trash2,
  TriangleAlert,
} from 'lucide-react';
import { Badge, ConfirmDialog, EmptyState, ErrorState, LoadingState, Modal, Notice, Spinner } from './ui';
import { api, errorMessage } from '../api';
import { useApi } from '../hooks/useApi';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { cx, formatBytes, formatCount, formatDateTime } from '../lib/format';
import { hasPermission } from '../../shared/permissions';
import type {
  ComposeServiceStatus,
  ComposeStack,
  ComposeStackData,
  ComposeStackStatus,
  ComposeValidationResult,
  ContainerHealth,
  ContainerLogs,
  ContainerState,
} from '../../shared/types';

export interface ComposePanelProps {
  onCountChange?: (count: number | null) => void;
}

interface ComposeExample {
  id: string;
  title: string;
  description: string;
  tags: string[];
  composeYaml: string;
}

interface ComposeExamplesResponse {
  examples: ComposeExample[];
}

type StackAction = 'start' | 'stop' | 'restart';
type ServiceState = ContainerState | 'missing';

const STACK_ACTION_LABEL: Record<StackAction, string> = { start: '启动', stop: '停止', restart: '重启' };
const STACK_ACTION_DONE: Record<StackAction, string> = { start: '已启动', stop: '已停止', restart: '已重启' };

const STACK_STATUS_META: Record<ComposeStackStatus, { label: string; tone: string }> = {
  running: { label: '运行中', tone: 'success' },
  degraded: { label: '部分异常', tone: 'warning' },
  stopped: { label: '已停止', tone: 'neutral' },
  failed: { label: '部署失败', tone: 'danger' },
  deploying: { label: '部署中', tone: 'info' },
  unknown: { label: '未知', tone: 'neutral' },
};

const SERVICE_STATE_META: Record<ServiceState, { label: string; tone: string }> = {
  running: { label: '运行中', tone: 'success' },
  restarting: { label: '重启中', tone: 'info' },
  paused: { label: '已暂停', tone: 'warning' },
  exited: { label: '已停止', tone: 'neutral' },
  stopped: { label: '已停止', tone: 'neutral' },
  dead: { label: '异常终止', tone: 'danger' },
  created: { label: '已创建', tone: 'info' },
  removing: { label: '移除中', tone: 'warning' },
  unknown: { label: '未知', tone: 'neutral' },
  missing: { label: '容器缺失', tone: 'danger' },
};

function stackStatusMeta(status: ComposeStackStatus): { label: string; tone: string } {
  return STACK_STATUS_META[status] ?? { label: '未知', tone: 'neutral' };
}

function serviceStateMeta(state: ServiceState): { label: string; tone: string } {
  return SERVICE_STATE_META[state] ?? { label: '未知', tone: 'neutral' };
}

function serviceHealthMeta(state: ServiceState, health: ContainerHealth): { label: string; tone: string; title: string } {
  if (state === 'running') {
    switch (health) {
      case 'healthy':
        return { label: '健康', tone: 'success', title: '引擎健康检查通过' };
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
  if (state === 'missing') return { label: '无容器', tone: 'neutral', title: '服务容器不存在，无法判断在线与健康状态' };
  if (state === 'restarting') return { label: '离线', tone: 'neutral', title: '容器正在重启，服务暂不可用' };
  if (state === 'paused') return { label: '离线', tone: 'neutral', title: '容器已暂停，服务暂不可用' };
  return { label: '离线', tone: 'neutral', title: '服务容器当前未在运行' };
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

function stackNameError(name: string): string | null {
  if (!name) return '请填写栈名称。';
  if (name.length < 2 || name.length > 20 || name.endsWith('-') || !/^[a-z][a-z0-9-]{1,19}$/.test(name)) {
    return '栈名称须以小写字母开头，仅含小写字母、数字和短横线，长度 2–20，不能以短横线结尾。';
  }
  return null;
}

export function ComposePanel({ onCountChange }: ComposePanelProps) {
  const toast = useToast();
  const { user } = useAuth();
  const canOperate = hasPermission(user, 'containers.managed.operate');
  const canReadYaml = hasPermission(user, 'compose.yaml.read');
  const canDeploy = hasPermission(user, 'compose.deploy');
  const canEditExisting = canDeploy && canReadYaml;
  const { data, error, loading, refreshing, refetch } = useApi<ComposeStackData>('/stacks', { refreshMs: 15000 });
  const examplesApi = useApi<ComposeExamplesResponse>('/stacks/examples', { enabled: canDeploy });
  const stacks = data?.stacks ?? [];
  const examples = examplesApi.data?.examples ?? [];
  const simulated = Boolean(data && (data.mode === 'demo' || data.engine.simulated || data.engine.engine === 'simulated'));
  const engineReady = Boolean(data?.engine.available);
  const engineLabel = data?.engine.engine === 'docker' ? 'Docker 兼容引擎' : 'Podman 引擎';

  const onCountRef = useRef(onCountChange);
  onCountRef.current = onCountChange;
  useEffect(() => {
    onCountRef.current?.(data ? data.stacks.length : null);
  }, [data]);
  useEffect(() => () => { onCountRef.current?.(null); }, []);

  const runningStacks = stacks.filter((stack) => stack.status === 'running').length;
  const abnormalStacks = stacks.filter((stack) => stack.status === 'degraded' || stack.status === 'failed').length;
  const stoppedStacks = stacks.filter((stack) => stack.status === 'stopped').length;

  const [stackBusy, setStackBusy] = useState<Record<string, StackAction>>({});
  const stackBusyRef = useRef<Set<string>>(new Set());

  const runStackAction = async (stack: ComposeStack, action: StackAction) => {
    if (!canOperate || !engineReady || stackBusyRef.current.has(stack.name)) return;
    stackBusyRef.current.add(stack.name);
    setStackBusy((prev) => ({ ...prev, [stack.name]: action }));
    try {
      await api<ComposeStack>(`/stacks/${encodeURIComponent(stack.name)}/${action}`, { method: 'POST' });
      toast.success(`${STACK_ACTION_DONE[action]} Compose 栈“${stack.name}”。`, `${STACK_ACTION_LABEL[action]}成功`);
    } catch (err) {
      toast.error(errorMessage(err), `${STACK_ACTION_LABEL[action]}失败`);
    } finally {
      stackBusyRef.current.delete(stack.name);
      setStackBusy((prev) => {
        const next = { ...prev };
        delete next[stack.name];
        return next;
      });
      refetch();
    }
  };

  // ── Down / remove stack ──────────────────────────────────────────────────
  const [downTarget, setDownTarget] = useState<ComposeStack | null>(null);
  const [removeStackVolumes, setRemoveStackVolumes] = useState(false);
  const [downBusy, setDownBusy] = useState(false);
  const downBusyRef = useRef(false);

  const openDown = (stack: ComposeStack) => {
    if (!canDeploy || !engineReady || stackBusyRef.current.has(stack.name)) return;
    setRemoveStackVolumes(false);
    setDownTarget(stack);
  };

  const handleDown = async () => {
    const target = downTarget;
    if (!target || !canDeploy || downBusyRef.current) return;
    downBusyRef.current = true;
    setDownBusy(true);
    const remove = removeStackVolumes && target.volumes.length > 0;
    try {
      const result = await api<{ removed: true; name: string; volumesRemoved: string[] }>(`/stacks/${encodeURIComponent(target.name)}/down`, {
        method: 'POST',
        body: { removeVolumes: remove },
      });
      const removedCount = result.volumesRemoved?.length ?? 0;
      if (remove && removedCount === 0) {
        toast.success(`已下线 Compose 栈“${target.name}”；未删除任何命名卷（可能不存在或仍被占用）。`, '下线成功');
      } else if (remove) {
        toast.success(`已下线 Compose 栈“${target.name}”，并删除 ${removedCount} 个命名卷。`, '下线成功');
      } else {
        toast.success(`已下线 Compose 栈“${target.name}”，命名卷已保留。`, '下线成功');
      }
      setDownTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '下线失败');
    } finally {
      downBusyRef.current = false;
      setDownBusy(false);
      refetch();
    }
  };

  // ── Deploy / edit editor ─────────────────────────────────────────────────
  const [editorOpen, setEditorOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<ComposeStack | null>(null);
  const [stackName, setStackName] = useState('');
  const [description, setDescription] = useState('');
  const [composeYaml, setComposeYaml] = useState('');
  const [selectedExample, setSelectedExample] = useState<string | null>(null);
  const [validation, setValidation] = useState<ComposeValidationResult | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [validating, setValidating] = useState(false);
  const [saving, setSaving] = useState(false);
  const editorBusyRef = useRef(false);
  const editorBusy = validating || saving;

  const openDeploy = () => {
    if (!canDeploy || !engineReady) return;
    setEditTarget(null);
    setStackName('');
    setDescription('');
    setComposeYaml('');
    setSelectedExample(null);
    setValidation(null);
    setFormError(null);
    setEditorOpen(true);
    if (examplesApi.error) examplesApi.refetch();
  };

  const openEdit = (stack: ComposeStack) => {
    if (!canEditExisting || !engineReady || stackBusyRef.current.has(stack.name)) return;
    if (stack.composeYaml === null) return;
    setEditTarget(stack);
    setStackName(stack.name);
    setDescription(stack.description);
    setComposeYaml(stack.composeYaml);
    setSelectedExample(null);
    setValidation(null);
    setFormError(null);
    setEditorOpen(true);
    if (examplesApi.error) examplesApi.refetch();
  };

  const openViewYaml = (stack: ComposeStack) => {
    if (!canReadYaml || stack.composeYaml === null || stackBusyRef.current.has(stack.name)) return;
    setEditTarget(stack);
    setStackName(stack.name);
    setDescription(stack.description);
    setComposeYaml(stack.composeYaml);
    setSelectedExample(null);
    setValidation(null);
    setFormError(null);
    setEditorOpen(true);
  };

  const readOnlyEditor = editorOpen && Boolean(editTarget) && !canDeploy;

  const closeEditor = () => {
    if (!editorBusyRef.current) setEditorOpen(false);
  };

  const loadExample = (example: ComposeExample) => {
    if (editorBusyRef.current) return;
    setComposeYaml(example.composeYaml);
    if (!editTarget) setStackName(example.id);
    setDescription(example.description.slice(0, 160));
    setSelectedExample(example.id);
    setValidation(null);
    setFormError(null);
  };

  const readEditorInputs = (): { name: string; yaml: string; error: string | null } => {
    const name = editTarget ? editTarget.name : stackName.trim();
    const nameError = stackNameError(name);
    if (nameError) return { name, yaml: composeYaml, error: nameError };
    if (!composeYaml.trim()) return { name, yaml: composeYaml, error: '请填写 Compose YAML。' };
    if (description.trim().length > 160) return { name, yaml: composeYaml, error: '栈描述不能超过 160 个字符。' };
    return { name, yaml: composeYaml, error: null };
  };

  const handleValidate = async () => {
    if (!canDeploy || readOnlyEditor || editorBusyRef.current) return;
    const input = readEditorInputs();
    if (input.error) {
      setValidation(null);
      setFormError(input.error);
      return;
    }
    editorBusyRef.current = true;
    setValidating(true);
    setFormError(null);
    try {
      const result = await api<ComposeValidationResult>('/stacks/validate', { method: 'POST', body: { name: input.name, composeYaml: input.yaml } });
      setValidation(result);
    } catch (err) {
      setValidation(null);
      setFormError(errorMessage(err));
    } finally {
      editorBusyRef.current = false;
      setValidating(false);
    }
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!canDeploy || readOnlyEditor || editorBusyRef.current) return;
    const input = readEditorInputs();
    if (input.error) {
      setValidation(null);
      setFormError(input.error);
      return;
    }
    const target = editTarget;
    if (target && !canReadYaml) return;
    editorBusyRef.current = true;
    setFormError(null);
    try {
      const alreadyValid = Boolean(validation && validation.valid && validation.name === input.name);
      if (!alreadyValid) {
        setValidating(true);
        const checked = await api<ComposeValidationResult>('/stacks/validate', { method: 'POST', body: { name: input.name, composeYaml: input.yaml } });
        setValidation(checked);
        setValidating(false);
        if (!checked.valid) return;
      }
      setSaving(true);
      const trimmedDescription = description.trim();
      const saved = target
        ? await api<ComposeStack>(`/stacks/${encodeURIComponent(target.name)}/redeploy`, {
          method: 'POST',
          body: { description: trimmedDescription, composeYaml: input.yaml },
        })
        : await api<ComposeStack>('/stacks', {
          method: 'POST',
          body: { name: input.name, description: trimmedDescription, composeYaml: input.yaml },
        });
      if (target) {
        toast.success(`已重新部署 Compose 栈“${saved.name}”，命名卷已保留。`, '重新部署成功');
      } else {
        toast.success(`已部署 Compose 栈“${saved.name}”，${saved.runningCount}/${saved.totalCount} 个服务运行中。`, '部署成功');
      }
      setEditorOpen(false);
      setEditTarget(null);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      editorBusyRef.current = false;
      setValidating(false);
      setSaving(false);
      refetch();
    }
  };

  // ── Optional service logs ────────────────────────────────────────────────
  const [logTarget, setLogTarget] = useState<ComposeServiceStatus | null>(null);
  const [logData, setLogData] = useState<ContainerLogs | null>(null);
  const [logLoading, setLogLoading] = useState(false);
  const [logError, setLogError] = useState<string | null>(null);
  const logSeq = useRef(0);

  const fetchServiceLogs = async (service: ComposeServiceStatus, reset: boolean) => {
    if (!canOperate || !service.containerId) return;
    const seq = logSeq.current + 1;
    logSeq.current = seq;
    setLogLoading(true);
    setLogError(null);
    if (reset) setLogData(null);
    try {
      const result = await api<ContainerLogs>(`/containers/${encodeURIComponent(service.containerId)}/logs?tail=200`);
      if (logSeq.current !== seq) return;
      setLogData(result);
    } catch (err) {
      if (logSeq.current !== seq) return;
      setLogError(errorMessage(err));
    } finally {
      if (logSeq.current === seq) setLogLoading(false);
    }
  };

  const openServiceLogs = (service: ComposeServiceStatus) => {
    if (!canOperate || !service.containerId) return;
    setLogTarget(service);
    void fetchServiceLogs(service, true);
  };

  const closeServiceLogs = () => {
    logSeq.current += 1;
    setLogTarget(null);
    setLogData(null);
    setLogError(null);
    setLogLoading(false);
  };

  const formId = 'compose-editor-form';

  return (
    <div className="compose-panel">
      <Notice tone="info" compact title="原生 Compose 安全子集 · 不调用宿主命令、不经 Shell">
        Vantage 在受控容器后端上直接解析并编排 Compose 定义，不调用宿主 docker / podman compose 命令，也不经过 shell。仅支持 services（image / ports / environment / volumes / restart / command / entrypoint / healthcheck / depends_on / networks / labels）、命名卷与 bridge 网络；禁止 privileged、host 网络、宿主目录绑定与设备映射。栈定义与环境变量会存入 Vantage SQLite，请视为敏感运维配置；environment 值可使用 {'${SECRET:名称}'} 引用密钥库，实际值仅在部署或重新部署时于内存中注入，不会写入 YAML。{simulated ? ' 当前为演示模式：部署、启停与下线只修改模拟状态，不操作真实容器。' : ''}
      </Notice>

      {!canReadYaml && (
        <Notice tone="info" compact title="原始 Compose YAML 已隐藏">
          当前账号未获“读取 Compose 原始 YAML”权限，服务端不会向浏览器下发原始定义（其中可能包含环境变量密钥）。下方仅展示服务、状态、端口、网络与命名卷摘要。
        </Notice>
      )}

      {loading && !data && <LoadingState label="正在读取 Compose 栈…" rows={3} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {error && (
            <Notice tone="warning" compact title="刷新 Compose 栈失败">
              {error} 当前显示的是上次读取的数据，可稍后点击“刷新”重试。
            </Notice>
          )}

          <section className="metric-strip compose-metrics" aria-label="Compose 栈概览">
            <div className="metric-tile">
              <span className="metric-icon tone-blue"><Boxes size={17} /></span>
              <div>
                <span>栈总数</span>
                <strong>{formatCount(stacks.length)}<small>个</small></strong>
                <em>Compose 栈声明</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-green"><Play size={17} /></span>
              <div>
                <span>运行中</span>
                <strong>{formatCount(runningStacks)}<small>个</small></strong>
                <em>全部服务在线</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-amber"><TriangleAlert size={17} /></span>
              <div>
                <span>部分异常</span>
                <strong>{formatCount(abnormalStacks)}<small>个</small></strong>
                <em>降级或失败的栈</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-slate"><PowerOff size={17} /></span>
              <div>
                <span>已停止</span>
                <strong>{formatCount(stoppedStacks)}<small>个</small></strong>
                <em>全部服务已停止</em>
              </div>
            </div>
          </section>

          <div className="compose-toolbar">
            <div className="compose-toolbar-copy">
              <h2><Boxes size={17} /> Compose 栈</h2>
              <p>多容器服务的声明式编排与生命周期管理 · {simulated ? '模拟引擎' : engineLabel}</p>
            </div>
            <div className="compose-toolbar-actions">
              <button type="button" className="btn btn-secondary btn-sm" onClick={refetch} disabled={refreshing || loading}>
                <RefreshCw size={14} className={refreshing ? 'spin' : undefined} /> 刷新
              </button>
              {canDeploy && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={openDeploy}
                  disabled={!engineReady || loading}
                  title={!engineReady ? '容器引擎不可用，暂时无法部署 Compose 栈' : '新建并部署 Compose 栈'}
                >
                  <Plus size={15} /> 部署 Compose 栈
                </button>
              )}
            </div>
          </div>

          {stacks.length === 0 ? (
            <div className="card compose-empty">
              <EmptyState
                icon={Boxes}
                title="还没有 Compose 栈"
                description={canDeploy
                  ? '从示例模板开始，部署一个由多个容器组成的服务栈。所有 Compose 定义由 Vantage 安全子集解析，不调用宿主 docker compose 命令。'
                  : canOperate
                    ? '当前还没有 Compose 栈。已获“托管容器操作与日志”权限的账号可启停、重启已有栈；新建、编辑与下线需要“部署 Compose 栈”权限。'
                    : '当前还没有 Compose 栈。当前账号没有部署或操作 Compose 栈的权限。'}
                action={canDeploy ? (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={openDeploy}
                    disabled={!engineReady}
                    title={!engineReady ? '容器引擎不可用，暂时无法部署 Compose 栈' : '新建并部署 Compose 栈'}
                  >
                    <Plus size={15} /> 部署第一个 Compose 栈
                  </button>
                ) : undefined}
              />
            </div>
          ) : (
            <div className="compose-list">
              {stacks.map((stack) => {
                const statusInfo = stackStatusMeta(stack.status);
                const busy = stackBusy[stack.name];
                const busyKey = Boolean(busy);
                const locked = busyKey || !engineReady;
                const hasNonRunning = stack.services.some((service) => service.state !== 'running');
                const hasRunning = stack.services.some((service) => service.state === 'running');
                const hasContainers = stack.services.some((service) => service.containerId !== null);
                const actionTitle = (idleTitle: string) => busyKey ? '正在执行栈操作，请稍候…' : !engineReady ? '容器引擎不可用，暂时无法操作 Compose 栈' : idleTitle;
                const stackSimulated = stack.simulated || simulated;
                return (
                  <article className="card compose-card" key={stack.name} data-stack={stack.name}>
                    <header className="compose-card-head">
                      <span className="compose-stack-icon"><Boxes size={19} /></span>
                      <div className="compose-card-title">
                        <div className="compose-name-row">
                          <h3>{stack.name}</h3>
                          <Badge tone={statusInfo.tone} dot>{statusInfo.label}</Badge>
                          {stackSimulated && <span className="ctr-sim-tag compose-sim-tag" title="演示引擎生成的栈状态与资源数据">演示模拟</span>}
                        </div>
                        <p className={cx('compose-desc', !stack.description && 'is-empty')}>{stack.description || '未填写栈说明'}</p>
                        <div className="compose-meta-line">
                          <span className="compose-online"><strong>{stack.runningCount}</strong> / {stack.totalCount} 服务在线</span>
                          <span>创建于 {formatDateTime(stack.createdAt)}</span>
                          <span>更新于 {formatDateTime(stack.updatedAt)}</span>
                        </div>
                      </div>
                    </header>

                    {stack.lastError && (
                      <Notice tone="danger" compact title="最近一次操作未完全成功">
                        {stack.lastError}
                      </Notice>
                    )}

                    {stack.services.length === 0 ? (
                      <div className="compose-no-services">无法从当前定义解析出服务，请编辑并重新部署该栈。</div>
                    ) : (
                      <div className="compose-services" aria-label={`${stack.name} 的服务`}>
                        {stack.services.map((service) => {
                          const stateInfo = serviceStateMeta(service.state);
                          const healthInfo = serviceHealthMeta(service.state, service.health);
                          const portList = service.ports;
                          return (
                            <div className="compose-service" key={service.name} data-service={service.name}>
                              <div className="compose-service-head">
                                <div className="compose-svc-title">
                                  <strong className="compose-svc-name">{service.name}</strong>
                                  <Badge tone={stateInfo.tone} dot>{stateInfo.label}</Badge>
                                  <span className="ctr-health-tip" title={healthInfo.title}><Badge tone={healthInfo.tone}>{healthInfo.label}</Badge></span>
                                </div>
                                <div className="compose-svc-end">
                                  {service.statusText && <span className="compose-svc-status-text" title={service.statusText}>{service.statusText}</span>}
                                  {canOperate && service.containerId && (
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      aria-label={`查看服务 ${service.name} 的日志`}
                                      title={`查看服务 ${service.name} 的日志`}
                                      onClick={() => openServiceLogs(service)}
                                    >
                                      <FileText size={14} />
                                    </button>
                                  )}
                                </div>
                              </div>
                              <div className="compose-svc-sub">
                                <span className="compose-svc-container mono" title={service.containerName}>{service.containerName}</span>
                              </div>
                              <dl className="compose-svc-facts">
                                <div className="compose-svc-fact">
                                  <dt>镜像</dt>
                                  <dd><span className="ctr-image-name mono" title={service.image}>{shortImage(service.image)}</span></dd>
                                </div>
                                <div className="compose-svc-fact">
                                  <dt>端口映射</dt>
                                  <dd>
                                    {portList.length > 0 ? (
                                      <div className="ctr-chips">
                                        {portList.map((port) => (
                                          <code
                                            className="ctr-chip mono"
                                            key={`${port.name}-${port.hostPort}-${port.containerPort}-${port.protocol}`}
                                            title={`主机 ${port.hostIp || '0.0.0.0'}:${port.hostPort} → 容器 ${port.containerPort}/${port.protocol}`}
                                          >
                                            {port.hostPort} → {port.containerPort}/{port.protocol}
                                          </code>
                                        ))}
                                      </div>
                                    ) : (
                                      <span className="ctr-muted">无端口映射</span>
                                    )}
                                  </dd>
                                </div>
                                <div className="compose-svc-fact">
                                  <dt>资源使用</dt>
                                  <dd className="ctr-res-values">
                                    <span><em>CPU</em><strong>{formatCpuPercent(service.cpuPercent)}</strong></span>
                                    <span><em>内存</em><strong>{formatBytes(service.memoryBytes)}</strong></span>
                                    {stackSimulated && <span className="ctr-sim-tag" title="模拟引擎生成的合成资源数据">模拟数据</span>}
                                  </dd>
                                </div>
                                <div className="compose-svc-fact">
                                  <dt>启动依赖</dt>
                                  <dd>
                                    {service.dependsOn.length > 0 ? (
                                      <span className="compose-svc-deps" title={`启动前需先启动：${service.dependsOn.join('、')}`}>
                                        {service.dependsOn.map((dependency) => <code key={dependency} className="compose-dep-chip mono">{dependency}</code>)}
                                      </span>
                                    ) : (
                                      <span className="ctr-muted">无</span>
                                    )}
                                  </dd>
                                </div>
                              </dl>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    <div className="compose-resources">
                      <div className="compose-resource-row">
                        <span className="compose-resource-label"><Network size={12} aria-hidden="true" /> 网络</span>
                        {stack.networks.length > 0 ? (
                          <div className="ctr-chips">{stack.networks.map((network) => <code key={network} className="ctr-chip mono" title={network}>{network}</code>)}</div>
                        ) : (
                          <span className="ctr-muted">无网络</span>
                        )}
                      </div>
                      <div className="compose-resource-row">
                        <span className="compose-resource-label"><HardDrive size={12} aria-hidden="true" /> 命名卷</span>
                        {stack.volumes.length > 0 ? (
                          <div className="ctr-chips">{stack.volumes.map((volume) => <code key={volume} className="ctr-chip mono" title={`${volume} · 下线时默认保留`}>{volume}</code>)}</div>
                        ) : (
                          <span className="ctr-muted">无命名卷</span>
                        )}
                      </div>
                    </div>

                    <footer className="compose-card-foot">
                      <span className="compose-foot-note">
                        {stackSimulated ? '演示模拟 · 状态与资源为合成数据' : '状态来自引擎列举结果与健康检查'}
                        {stack.volumes.length > 0 ? ' · 下线默认保留命名卷' : ''}
                      </span>
                      <div className="compose-card-actions">
                        {canOperate && hasNonRunning && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs compose-action-btn compose-action-start"
                            onClick={() => void runStackAction(stack, 'start')}
                            disabled={locked}
                            title={actionTitle('启动栈内未运行的服务')}
                          >
                            {busy === 'start' ? <Spinner size={13} /> : <Play size={13} />} 启动
                          </button>
                        )}
                        {canOperate && hasRunning && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs compose-action-btn"
                            onClick={() => void runStackAction(stack, 'stop')}
                            disabled={locked}
                            title={actionTitle('停止栈内所有运行中的服务')}
                          >
                            {busy === 'stop' ? <Spinner size={13} /> : <Square size={13} />} 停止
                          </button>
                        )}
                        {canOperate && hasContainers && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs compose-action-btn"
                            onClick={() => void runStackAction(stack, 'restart')}
                            disabled={locked}
                            title={actionTitle('重启栈内已有容器')}
                          >
                            {busy === 'restart' ? <Spinner size={13} /> : <RotateCw size={13} />} 重启
                          </button>
                        )}
                        {canEditExisting && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs compose-action-btn"
                            onClick={() => openEdit(stack)}
                            disabled={locked || stack.composeYaml === null}
                            title={
                              busyKey
                                ? '正在执行栈操作，请稍候…'
                                : !engineReady
                                  ? '容器引擎不可用，暂时无法编辑或重新部署 Compose 栈'
                                  : stack.composeYaml === null
                                    ? '服务端未返回原始 YAML，暂时无法编辑或重新部署'
                                    : '编辑 YAML 并重新部署；将重建容器并短暂中断，命名卷保留'
                            }
                          >
                            <Pencil size={13} /> 编辑 / 重新部署
                          </button>
                        )}
                        {canReadYaml && !canDeploy && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs compose-action-btn compose-action-view"
                            onClick={() => openViewYaml(stack)}
                            disabled={busyKey || stack.composeYaml === null}
                            title={
                              stack.composeYaml === null
                                ? '服务端未返回原始 YAML，或当前账号无权读取'
                                : '只读查看 Compose 原始 YAML；编辑与重新部署需要“部署 Compose 栈”权限'
                            }
                          >
                            <FileText size={13} /> 查看 YAML
                          </button>
                        )}
                        {canDeploy && !canReadYaml && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs compose-action-btn"
                            disabled
                            title="需要“读取 Compose 原始 YAML”权限才能查看或编辑已有栈定义；你仍可部署新的 Compose 栈"
                          >
                            <Pencil size={13} /> 编辑 / 重新部署
                          </button>
                        )}
                        {canDeploy && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs compose-action-btn compose-action-danger"
                            onClick={() => openDown(stack)}
                            disabled={locked}
                            title={actionTitle('下线栈：移除容器、网络与 Compose 定义，默认保留命名卷')}
                          >
                            <Trash2 size={13} /> 下线
                          </button>
                        )}
                      </div>
                    </footer>
                  </article>
                );
              })}
            </div>
          )}
        </>
      )}

      <Modal
        open={editorOpen}
        onClose={closeEditor}
        title={editTarget ? (readOnlyEditor ? `查看 Compose 原始 YAML · ${editTarget.name}` : `编辑 Compose 栈 · ${editTarget.name}`) : '部署 Compose 栈'}
        subtitle={
          readOnlyEditor
            ? '只读视图：原始 YAML 可能包含环境变量密钥；编辑与重新部署需要“部署 Compose 栈”权限。'
            : editTarget
              ? '修改 YAML 与说明后重新部署；栈名称创建后不可修改。'
              : '定义服务后先校验再部署；仅支持 Vantage 的 Compose 安全子集。'
        }
        icon={<Boxes size={20} />}
        size="lg"
        closeDisabled={editorBusy}
        footer={
          readOnlyEditor ? (
            <button type="button" className="btn btn-primary" onClick={closeEditor}>关闭</button>
          ) : (
            <>
              <button type="button" className="btn btn-secondary" onClick={closeEditor} disabled={editorBusy}>取消</button>
              <button type="button" className="btn btn-secondary" onClick={() => void handleValidate()} disabled={editorBusy}>
                {validating && !saving ? <Spinner size={15} /> : <ShieldCheck size={15} />}
                校验 YAML
              </button>
              <button type="submit" form={formId} className="btn btn-primary" disabled={editorBusy}>
                {editorBusy ? <Spinner size={15} /> : editTarget ? <RotateCw size={15} /> : <Plus size={15} />}
                {saving ? (editTarget ? '正在重新部署…' : '正在部署…') : validating ? '正在校验…' : editTarget ? '保存并重新部署' : '部署并启动'}
              </button>
            </>
          )
        }
      >
        <div className={cx('compose-editor', readOnlyEditor && 'is-readonly')}>
          {!readOnlyEditor && (
          <div className="compose-examples">
            <div className="compose-examples-head">
              <span><Download size={13} aria-hidden="true" /> 加载示例模板</span>
              <small>{editTarget ? '点击载入示例并替换编辑器内容（栈名保持不变）' : '点击载入示例并替换 YAML、栈名与说明'}</small>
            </div>
            {examplesApi.loading && examples.length === 0 ? (
              <div className="compose-examples-state"><Spinner size={15} /> 正在加载示例…</div>
            ) : examplesApi.error && examples.length === 0 ? (
              <Notice tone="warning" compact action={<button type="button" className="btn btn-secondary btn-sm" onClick={examplesApi.refetch}>重试</button>}>
                示例模板加载失败：{examplesApi.error}
              </Notice>
            ) : examples.length === 0 ? (
              <div className="compose-examples-state">暂无示例模板，可直接在下方编写 YAML。</div>
            ) : (
              <div className="compose-example-grid">
                {examples.map((example) => (
                  <button
                    type="button"
                    key={example.id}
                    className={cx('compose-example', selectedExample === example.id && 'is-active')}
                    onClick={() => loadExample(example)}
                    disabled={editorBusy}
                    aria-pressed={selectedExample === example.id}
                  >
                    <span className="compose-example-title">{example.title}</span>
                    <span className="compose-example-desc">{example.description}</span>
                    <span className="compose-example-tags">{example.tags.map((tag) => <em key={tag}>#{tag}</em>)}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
          )}

          {editTarget && !readOnlyEditor && (
            <Notice tone="warning" compact title="重新部署会重建容器并短暂中断服务">
              保存后将按新定义重建该栈的全部容器，期间服务会短暂中断；栈内命名卷会保留，但未出现在新 YAML 中的旧服务容器也会被移除。确认内容无误后可直接保存并重新部署。
            </Notice>
          )}

          {readOnlyEditor && (
            <Notice tone="warning" compact title="只读查看 · 原始 YAML 含敏感配置">
              当前账号仅可查看原始 Compose 定义，无法校验、修改或重新部署。原始 YAML 与环境变量可能包含密钥，请勿复制或传播到不受控位置。
            </Notice>
          )}

          <form id={formId} className="form-stack compose-editor-form" onSubmit={(event) => void handleSubmit(event)} noValidate>
            <div className="form-grid">
              <label className="field">
                <span className="field-label">栈名称 <em>*</em></span>
                <input
                  className="input mono"
                  value={stackName}
                  onChange={(event) => { setStackName(event.target.value); setValidation(null); setFormError(null); }}
                  placeholder="例如 n8n-postgres"
                  maxLength={20}
                  disabled={Boolean(editTarget) || editorBusy || readOnlyEditor}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  data-autofocus={editTarget ? undefined : true}
                />
                <span className="field-hint">小写字母开头，仅含小写字母、数字和短横线，长度 2–20，不能以短横线结尾；创建后不可修改。</span>
              </label>
              <label className="field">
                <span className="field-label">栈说明（可选）</span>
                <input
                  className="input"
                  value={description}
                  onChange={(event) => { setDescription(event.target.value); setFormError(null); }}
                  placeholder="说明这个栈的用途，最多 160 个字符"
                  maxLength={160}
                  disabled={editorBusy || readOnlyEditor}
                  autoComplete="off"
                />
                <span className="field-hint">可留空；用于在栈列表中快速识别用途，不参与 Compose 编排。</span>
              </label>
            </div>

            <div className="compose-editor-block">
              <div className="form-section-label">
                <FileText size={14} /> Compose YAML <span>仅支持安全子集；校验通过后才能部署</span>
              </div>
              <textarea
                className="input textarea mono compose-editor-textarea"
                value={composeYaml}
                onChange={(event) => {
                  if (readOnlyEditor) return;
                  setComposeYaml(event.target.value);
                  setSelectedExample(null);
                  setValidation(null);
                  setFormError(null);
                }}
                placeholder={'services:\n  web:\n    image: nginx:1.27\n    ports:\n      - "8080:80"\n    volumes:\n      - web_data:/usr/share/nginx/html\n\nvolumes:\n  web_data: {}\n'}
                rows={20}
                wrap="off"
                spellCheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                disabled={editorBusy}
                readOnly={readOnlyEditor}
                aria-readonly={readOnlyEditor || undefined}
                aria-label="Compose YAML"
                data-autofocus
              />
            </div>

            {readOnlyEditor ? (
              <Notice tone="info" compact title="只读模式">
                当前以只读方式展示服务端返回的原始 YAML；校验、编辑、重新部署与下线按钮均不可用。
              </Notice>
            ) : (
              <Notice tone="info" compact title="受支持的安全子集与敏感配置提示">
                services 支持 image、ports、environment、volumes、restart、command、entrypoint、healthcheck、depends_on、networks、labels；仅支持命名卷与 bridge 网络。禁止 privileged、host 网络、宿主目录绑定、设备映射与 build。环境变量会存入 Vantage SQLite，请把栈定义视为敏感运维配置；示例中的数据库密码等为占位值，部署前请务必修改。
              </Notice>
            )}

            <div className="compose-secrets-help">
              <div className="compose-secrets-help-head">
                <KeyRound size={14} aria-hidden="true" />
                <strong>Compose 密钥引用</strong>
                <code className="mono">{'${SECRET:name}'}</code>
              </div>
              <p>
                仅在服务的 <code>environment</code> 值中支持 <code>{'${SECRET:db_password}'}</code> 形式的引用，例如 <code>{'POSTGRES_PASSWORD: ${SECRET:db_password}'}</code>。名称需以小写字母开头，仅含小写字母、数字、下划线，长度 2–64。部署或重新部署时由服务端在内存中解析引用并注入环境变量，栈 YAML 中只保存引用、不保存明文；轮换密钥后需重新部署对应栈才会生效。前端不会读取或解析密钥值。
              </p>
              <div className="compose-secrets-help-foot">
                {user?.role === 'admin' ? (
                  <Link to="/admin/secrets" className="compose-secrets-link">
                    <KeyRound size={13} aria-hidden="true" /> 前往密钥库创建、轮换或查看引用
                  </Link>
                ) : (
                  <span>如需创建或轮换密钥，请联系管理员在“密钥库”中操作。</span>
                )}
              </div>
            </div>

            {validation && validation.valid && (
              <div className="compose-validation is-valid" role="status" aria-live="polite">
                <div className="compose-validation-head">
                  <ShieldCheck size={16} aria-hidden="true" />
                  <strong>校验通过</strong>
                  <Badge tone="success" dot>{validation.services.length} 个服务</Badge>
                  {validation.name && <code className="mono compose-validation-name">@{validation.name}</code>}
                </div>
                <div className="compose-validation-services">
                  {validation.services.map((service) => (
                    <div className="compose-validation-service" key={service.name}>
                      <div className="compose-validation-svc-head">
                        <code className="mono compose-validation-svc-name">{service.name}</code>
                        {service.hasHealthcheck && <Badge tone="success">健康检查</Badge>}
                        {service.ports > 0 && <Badge tone="neutral">{service.ports} 个端口</Badge>}
                      </div>
                      <code className="mono compose-validation-image" title={service.image}>{service.image}</code>
                      {service.dependsOn.length > 0 && <span className="compose-validation-dep">依赖：{service.dependsOn.join('、')}</span>}
                    </div>
                  ))}
                </div>
                <div className="compose-validation-resources">
                  <div>
                    <span>网络</span>
                    <div className="ctr-chips">
                      {validation.networks.length > 0 ? validation.networks.map((network) => <code key={network} className="ctr-chip mono">{network}</code>) : <em>无</em>}
                    </div>
                  </div>
                  <div>
                    <span>命名卷</span>
                    <div className="ctr-chips">
                      {validation.volumes.length > 0 ? validation.volumes.map((volume) => <code key={volume} className="ctr-chip mono">{volume}</code>) : <em>无</em>}
                    </div>
                  </div>
                </div>
                {(validation.secretRefs ?? []).length > 0 && (
                  <div className="compose-secret-refs">
                    <div className="compose-secret-refs-head">
                      <KeyRound size={13} aria-hidden="true" />
                      <span>引用的密钥库密钥</span>
                      <em>{validation.secretRefs.length} 个</em>
                    </div>
                    <div className="ctr-chips">
                      {validation.secretRefs.map((ref) => (
                        <code key={ref} className="ctr-chip mono compose-secret-chip">{'${SECRET:' + ref + '}'}</code>
                      ))}
                    </div>
                    <p>部署或重新部署时由服务端注入实际值；YAML 中只保存引用，此处不会显示密钥明文。</p>
                  </div>
                )}
                {validation.warnings.length > 0 && (
                  <Notice tone="warning" compact>
                    <ul className="compose-warning-list">
                      {validation.warnings.map((warning, index) => <li key={`${warning}-${index}`}>{warning}</li>)}
                    </ul>
                  </Notice>
                )}
              </div>
            )}

            {validation && !validation.valid && (
              <Notice tone="danger" compact title="Compose 校验未通过">
                {validation.error ?? 'Compose 定义未通过安全子集校验，请修正后再部署。'}
              </Notice>
            )}

            {formError && <Notice tone="danger" compact>{formError}</Notice>}
          </form>
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(downTarget)}
        title={downTarget ? `下线 Compose 栈“${downTarget.name}”？` : '下线 Compose 栈？'}
        description={downTarget ? (
          <>
            将停止并移除该栈的全部 <strong>{downTarget.totalCount}</strong> 个服务容器与栈内网络，并从 Vantage 移除 Compose 定义。
            {removeStackVolumes && downTarget.volumes.length > 0 ? ' 栈内命名卷也会一并删除，其中的数据无法恢复。' : ' 默认保留栈内命名卷，便于之后重新部署同名栈时复用。'}
          </>
        ) : undefined}
        confirmLabel={removeStackVolumes && downTarget && downTarget.volumes.length > 0 ? '下线并删除卷' : '下线并保留卷'}
        tone="danger"
        busy={downBusy}
        onClose={() => { if (!downBusy) setDownTarget(null); }}
        onConfirm={() => void handleDown()}
      >
        {downTarget && (
          <div className="compose-down-options">
            <label className={cx('ctr-check', removeStackVolumes && downTarget.volumes.length > 0 && 'is-danger')}>
              <input
                type="checkbox"
                checked={removeStackVolumes && downTarget.volumes.length > 0}
                disabled={downBusy || downTarget.volumes.length === 0}
                onChange={(event) => setRemoveStackVolumes(event.target.checked)}
              />
              <span>
                <strong>同时删除栈内命名卷（不可恢复）</strong>
                <small>{downTarget.volumes.length > 0 ? '不勾选时只移除容器、网络与 Compose 定义，命名卷继续保留。' : '该栈没有声明命名卷，下线不会删除持久化数据。'}</small>
              </span>
            </label>
            <div className="compose-down-volumes">
              <span>{downTarget.volumes.length > 0 ? '栈内命名卷' : '命名卷'}</span>
              {downTarget.volumes.length > 0 ? downTarget.volumes.map((volume) => (
                <code key={volume} className={cx('mono', removeStackVolumes && 'is-removing')} title={volume}>{volume}</code>
              )) : <em>该栈没有声明命名卷</em>}
            </div>
          </div>
        )}
      </ConfirmDialog>

      <Modal
        open={Boolean(logTarget)}
        onClose={closeServiceLogs}
        title={<span className="ctr-modal-title">{logTarget ? `服务日志 · ${logData?.name ?? logTarget.containerName}` : '服务日志'}</span>}
        subtitle="最近 200 行标准输出 / 标准错误 · 只读纯文本"
        icon={<Terminal size={20} />}
        size="lg"
        footer={
          <>
            <span className="ctr-modal-footnote">日志仅作为纯文本展示，不执行其中任何内容。</span>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => { if (logTarget) void fetchServiceLogs(logTarget, false); }}
              disabled={logLoading}
            >
              <RefreshCw size={15} className={logLoading ? 'spin' : undefined} />
              {logLoading && logData ? '刷新中…' : '刷新日志'}
            </button>
            <button type="button" className="btn btn-primary" onClick={closeServiceLogs}>关闭</button>
          </>
        }
      >
        {logTarget && (
          <div className="ctr-logs">
            <div className="ctr-logs-toolbar">
              <div className="ctr-logs-meta">
                <span className="ctr-logs-target mono" title={logTarget.containerId ?? undefined}>{logTarget.containerName}</span>
                {logData && <Badge tone={logData.simulated ? 'info' : 'neutral'}>{logData.simulated ? '模拟日志' : '引擎日志'}</Badge>}
                {logData && (
                  <span>
                    {logData.truncated ? `显示最后 ${logData.lines.length} 行` : `共 ${logData.lines.length} 行`} · tail={logData.tail}
                  </span>
                )}
              </div>
            </div>
            {logData?.simulated && (
              <Notice tone="info" compact title="演示模式 · 模拟日志">
                以下内容由模拟引擎生成，不代表真实容器输出；不会拉取或执行任何日志中的指令。
              </Notice>
            )}
            {logData?.truncated && (
              <Notice tone="info" compact>日志超过 {logData.tail} 行上限，仅显示最后 {logData.lines.length} 行，更早的输出已省略。</Notice>
            )}
            {logError && logData && <Notice tone="warning" compact>刷新日志失败：{logError}。以下为上次读取的内容。</Notice>}
            {logLoading && !logData && <div className="ctr-logs-loading" role="status"><Spinner size={17} /> 正在读取最近日志…</div>}
            {logError && !logData && (
              <Notice
                tone="danger"
                compact
                title="日志读取失败"
                action={<button type="button" className="btn btn-secondary btn-sm" onClick={() => void fetchServiceLogs(logTarget, true)}>重试</button>}
              >
                {logError}
              </Notice>
            )}
            {logData ? (
              <pre className={cx('ctr-logs-pre mono', logLoading && 'is-refreshing')} aria-label="服务日志内容" tabIndex={0}>
                {logData.lines.length > 0 ? logData.lines.join('\n') : '（暂无日志输出）'}
              </pre>
            ) : (!logError && !logLoading) ? (
              <pre className="ctr-logs-pre mono" aria-label="服务日志内容" tabIndex={0}>（暂无日志输出）</pre>
            ) : null}
          </div>
        )}
      </Modal>
    </div>
  );
}
