import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Box,
  ChevronLeft,
  ChevronRight,
  Database,
  Download,
  Network,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Star,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api, errorMessage } from '../api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { cx, formatBytes, formatCount } from '../lib/format';
import type {
  InstalledApp,
  RegistryImage,
  RegistryInstallInput,
  RegistryRepository,
  RegistrySearchResult,
} from '../../shared/types';
import { Badge, Modal, Notice, SearchInput, Spinner } from './ui';

const SUGGESTIONS = ['nginx', 'redis', 'postgres', 'mariadb', 'alpine', 'nginx-proxy-manager', 'uptime-kuma', 'home-assistant'];
const MAX_PORTS = 16;
const MAX_ENV = 32;
const MAX_VOLUMES = 8;

type BindPreset = '127.0.0.1' | '0.0.0.0' | 'custom';
interface PortRow { id: number; hostPort: string; containerPort: string; protocol: 'tcp' | 'udp' }
interface EnvRow { id: number; key: string; value: string }
interface VolumeRow { id: number; name: string; containerPath: string }

function validBindIp(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return false;
  const first = Number(parts[0]);
  return first < 224 && (first !== 0 || parts.every((part) => part === '0'));
}

function bindPresetFor(value: string): BindPreset {
  return value === '127.0.0.1' || value === '0.0.0.0' ? value : 'custom';
}

function suggestedInstance(repository: string, taken: string[]): string {
  const used = new Set(taken);
  let raw = repository.split('/').pop()?.toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^[^a-z]+/, '').replace(/-+$/g, '') ?? '';
  if (raw.length < 2) raw = 'image';
  raw = raw.slice(0, 20).replace(/-+$/g, '');
  if (!used.has(raw)) return raw;
  for (let index = 2; index < 100; index++) {
    const suffix = `-${index}`;
    const candidate = raw.slice(0, 24 - suffix.length).replace(/-+$/g, '') + suffix;
    if (!used.has(candidate)) return candidate;
  }
  return raw.slice(0, 20) + '-x';
}

function shortDate(raw?: string): string {
  if (!raw) return '';
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? raw.slice(0, 10) : parsed.toLocaleDateString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' });
}

function repositoryDetailUrl(repository: string, limit = 40): string {
  const [namespace, name] = repository.split('/');
  return `/registry/repositories/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}?limit=${limit}`;
}

export function RegistryBrowser({
  engineReady,
  installedIds,
  defaultBindIp,
  onInstalled,
}: {
  engineReady: boolean;
  installedIds: string[];
  defaultBindIp: string;
  onInstalled: () => void;
}) {
  const { user } = useAuth();
  const admin = user?.role === 'admin';
  const toast = useToast();
  const [draft, setDraft] = useState('nginx');
  const [query, setQuery] = useState('nginx');
  const [page, setPage] = useState(1);
  const [reloadTick, setReloadTick] = useState(0);
  const [result, setResult] = useState<RegistrySearchResult | null>(null);
  const [searching, setSearching] = useState(true);
  const [searchError, setSearchError] = useState<string | null>(null);

  const [selected, setSelected] = useState<RegistryImage | null>(null);
  const [detail, setDetail] = useState<RegistryRepository | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [detailTick, setDetailTick] = useState(0);
  const [tag, setTag] = useState('');
  const [instanceName, setInstanceName] = useState('');
  const [bindPreset, setBindPreset] = useState<BindPreset>('127.0.0.1');
  const [bindCustom, setBindCustom] = useState('');
  const [ports, setPorts] = useState<PortRow[]>([]);
  const [env, setEnv] = useState<EnvRow[]>([]);
  const [volumes, setVolumes] = useState<VolumeRow[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const [installing, setInstalling] = useState(false);
  const rowId = useRef(0);
  const nextRowId = () => ++rowId.current;

  useEffect(() => {
    const controller = new AbortController();
    setSearching(true);
    setSearchError(null);
    const timer = window.setTimeout(async () => {
      try {
        const data = await api<RegistrySearchResult>(`/registry/search?q=${encodeURIComponent(query)}&page=${page}&limit=12`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setResult((previous) => page > 1 && previous ? { ...data, items: [...previous.items, ...data.items] } : data);
        setSearching(false);
      } catch (error) {
        if (controller.signal.aborted) return;
        setSearchError(errorMessage(error));
        setSearching(false);
      }
    }, page === 1 ? 180 : 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [query, page, reloadTick]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    api<RegistryRepository>(repositoryDetailUrl(selected.repository), { signal: controller.signal })
      .then((data) => {
        if (controller.signal.aborted) return;
        setDetail(data);
        const preferred = data.tags.find((item) => item.name === 'latest') ?? data.tags[0];
        setTag(preferred?.name ?? '');
        setDetailLoading(false);
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        setDetailError(errorMessage(error));
        setDetailLoading(false);
      });
    return () => controller.abort();
  }, [selected, detailTick]);

  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    const next = draft.trim();
    if (!next || next.length > 100) {
      setSearchError('请输入 1–100 个字符的镜像关键词，例如 nginx、redis 或作者/仓库名。');
      return;
    }
    setPage(1);
    setResult(null);
    if (next === query) setReloadTick((value) => value + 1);
    else setQuery(next);
  };

  const chooseSuggestion = (value: string) => {
    setDraft(value);
    setPage(1);
    setResult(null);
    if (value === query) setReloadTick((tick) => tick + 1);
    else setQuery(value);
  };

  const openImage = (image: RegistryImage) => {
    if (!admin || !engineReady) return;
    const defaultBind = defaultBindIp.trim() || '127.0.0.1';
    const preset = bindPresetFor(defaultBind);
    setSelected(image);
    setDetail(null);
    setDetailError(null);
    setTag('');
    setInstanceName(suggestedInstance(image.repository, installedIds));
    setBindPreset(preset);
    setBindCustom(preset === 'custom' ? defaultBind : '');
    setPorts([]);
    setEnv([]);
    setVolumes([]);
    setFormError(null);
  };

  const closeImage = () => {
    if (installing) return;
    setSelected(null);
    setDetail(null);
    setDetailError(null);
    setFormError(null);
  };

  const updatePort = (id: number, patch: Partial<PortRow>) => {
    setPorts((rows) => rows.map((row) => row.id === id ? { ...row, ...patch } : row));
    if (formError) setFormError(null);
  };
  const updateEnv = (id: number, patch: Partial<EnvRow>) => {
    setEnv((rows) => rows.map((row) => row.id === id ? { ...row, ...patch } : row));
    if (formError) setFormError(null);
  };
  const updateVolume = (id: number, patch: Partial<VolumeRow>) => {
    setVolumes((rows) => rows.map((row) => row.id === id ? { ...row, ...patch } : row));
    if (formError) setFormError(null);
  };

  const handleInstall = async (event: FormEvent) => {
    event.preventDefault();
    if (!selected || !detail || installing) return;
    if (!admin) return setFormError('仅管理员可以从镜像仓库安装容器。');
    if (!engineReady) return setFormError('容器引擎当前不可用，无法安装镜像。');
    if (!tag || !detail.tags.some((item) => item.name === tag)) return setFormError('请选择镜像仓库返回的有效标签。');
    const name = instanceName.trim();
    if (!/^[a-z][a-z0-9-]{0,23}$/.test(name) || name.endsWith('-')) return setFormError('实例标识须以小写字母开头，仅含小写字母、数字、短横线，最长 24 位且不能以短横线结尾。');
    if (installedIds.includes(name)) return setFormError(`实例标识“${name}”已被使用，请更换名称。`);
    const bindIp = bindPreset === 'custom' ? bindCustom.trim() : bindPreset;
    if (!validBindIp(bindIp)) return setFormError('监听地址须为合法单播 IPv4，例如 127.0.0.1、10.233.0.1 或 0.0.0.0。');

    const builtPorts: RegistryInstallInput['ports'] = [];
    const seenBindings = new Set<string>();
    const seenTargets = new Set<string>();
    for (const row of ports) {
      if (!/^\d{1,5}$/.test(row.hostPort.trim()) || !/^\d{1,5}$/.test(row.containerPort.trim())) return setFormError('每条端口映射都须填写 1–65535 的主机端口和容器端口，或移除空行。');
      const hostPort = Number(row.hostPort), containerPort = Number(row.containerPort);
      if (hostPort < 1 || hostPort > 65535 || containerPort < 1 || containerPort > 65535) return setFormError('端口必须在 1–65535 之间。');
      const binding = `${hostPort}/${row.protocol}`;
      const target = `${containerPort}/${row.protocol}`;
      if (seenBindings.has(binding)) return setFormError(`主机端口 ${binding} 重复映射。`);
      if (seenTargets.has(target)) return setFormError(`容器端口 ${target} 重复映射。`);
      seenBindings.add(binding);
      seenTargets.add(target);
      builtPorts.push({ hostPort, containerPort, protocol: row.protocol });
    }
    const builtEnv: RegistryInstallInput['env'] = [];
    const seenKeys = new Set<string>();
    for (const row of env) {
      const key = row.key.trim();
      if (!key && !row.value) continue;
      if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(key)) return setFormError('环境变量名须以字母或下划线开头，只含字母、数字、下划线，最长 128 个字符。');
      if (seenKeys.has(key)) return setFormError(`环境变量 ${key} 重复。`);
      if (row.value.length > 2048) return setFormError(`环境变量 ${key} 的值不能超过 2048 个字符。`);
      seenKeys.add(key);
      builtEnv.push({ key, value: row.value });
    }
    const builtVolumes: RegistryInstallInput['volumes'] = [];
    const seenVolumes = new Set<string>();
    for (const row of volumes) {
      const volumeName = row.name.trim(), containerPath = row.containerPath.trim();
      if (!volumeName && !containerPath) continue;
      if (!/^[a-z][a-z0-9-]{0,15}$/.test(volumeName) || volumeName.endsWith('-')) return setFormError('命名卷短名须以小写字母开头，只含小写字母、数字、短横线，最长 16 个字符。');
      if (!containerPath.startsWith('/') || containerPath === '/' || containerPath.includes('..') || /[\s:\r\n\t\x00]/.test(containerPath)) return setFormError('容器内卷路径须为规范化绝对路径（如 /data），不能为根目录或包含空白、冒号、..。');
      if (seenVolumes.has(volumeName)) return setFormError(`命名卷短名 ${volumeName} 重复。`);
      seenVolumes.add(volumeName);
      builtVolumes.push({ name: volumeName, containerPath });
    }

    setInstalling(true);
    setFormError(null);
    try {
      const created = await api<InstalledApp>('/registry/install', {
        method: 'POST',
        body: {
          repository: detail.repository,
          tag,
          instanceName: name,
          bindIp,
          ports: builtPorts,
          env: builtEnv,
          volumes: builtVolumes,
        } satisfies RegistryInstallInput,
      });
      toast.success(`“${created.name}:${created.version}”已拉取并启动，实例 @${created.id}。`, '镜像安装成功');
      setSelected(null);
      setDetail(null);
      onInstalled();
    } catch (error) {
      const message = errorMessage(error);
      setFormError(message);
      toast.error(message, '镜像安装失败');
    } finally {
      setInstalling(false);
    }
  };

  const canInstall = admin && engineReady;
  const currentTag = detail?.tags.find((item) => item.name === tag);
  const previewVolumeName = `vantage-${instanceName.trim() || '…'}-<短名>`;
  const bindIp = bindPreset === 'custom' ? bindCustom.trim() : bindPreset;

  return (
    <section className="store-registry" aria-labelledby="registry-title">
      <header className="store-section-head">
        <div className="registry-heading">
          <h2 className="store-section-title" id="registry-title">镜像仓库搜索</h2>
          <span className="registry-source">Docker Hub 公共镜像目录 · 服务端代理</span>
        </div>
        <div className="store-catalog-tags">
          <span className="store-stat-chip">公开镜像</span>
          <span className="store-stat-chip">安装时由本机 Podman 拉取</span>
        </div>
      </header>

      <form className="registry-search-form" onSubmit={submitSearch} role="search">
        <SearchInput
          value={draft}
          onChange={setDraft}
          placeholder="搜索 Docker Hub 镜像，例如 nginx、redis、postgres…"
          ariaLabel="搜索 Docker Hub 公共镜像"
          className="registry-search-input"
        />
        <button type="submit" className="btn btn-primary registry-search-btn" disabled={searching && !result}>
          {searching && !result ? <Spinner size={14} /> : <Search size={15} />} 搜索镜像
        </button>
      </form>
      <div className="registry-suggestions" aria-label="推荐搜索">
        <span>常用：</span>
        {SUGGESTIONS.map((item) => (
          <button type="button" key={item} className={cx('registry-suggestion', query === item && 'is-active')} onClick={() => chooseSuggestion(item)} disabled={searching}>{item}</button>
        ))}
      </div>

      {searchError && (
        <Notice tone="warning" compact title="镜像仓库搜索失败">
          <span>{searchError}</span>
          <button type="button" className="btn btn-secondary btn-sm registry-inline-retry" onClick={() => setReloadTick((tick) => tick + 1)}><RefreshCw size={13} /> 重试</button>
        </Notice>
      )}

      {!searchError && result && (
        <div className="store-result-bar" role="status">
          <span>Docker Hub 中约 <strong>{formatCount(result.total)}</strong> 个匹配仓库 · 当前显示 <strong>{result.items.length}</strong> 个 · 关键词“{result.query}”</span>
          <span className="registry-result-note">仅浏览公开仓库元数据，不在浏览器直接连接外网</span>
        </div>
      )}

      {!result && searching && <div className="registry-loading"><Spinner size={16} /> 正在通过服务端查询 Docker Hub…</div>}

      {result && result.items.length > 0 && (
        <div className="registry-grid">
          {result.items.map((image) => (
            <article className="registry-card" key={image.repository} data-repository={image.repository}>
              <header className="registry-card-head">
                <span className={cx('registry-icon', image.official && 'is-official')}>{image.official ? <ShieldCheck size={19} /> : <Box size={19} />}</span>
                <div className="registry-title">
                  <h3 title={image.repository}>{image.name}</h3>
                  <div className="registry-badges">
                    {image.official && <Badge tone="success">官方镜像</Badge>}
                    {image.automated && <Badge tone="info">自动构建</Badge>}
                    {!image.official && !image.automated && <Badge tone="neutral">社区镜像</Badge>}
                  </div>
                </div>
              </header>
              <p className="registry-desc" title={image.description}>{image.description || '发布者未提供简短描述。'}</p>
              <footer className="registry-card-foot">
                <div className="registry-stats">
                  <span title={`${image.pulls.toLocaleString()} 次拉取`}><Download size={12} /> {formatCount(image.pulls)}</span>
                  <span title={`${image.stars.toLocaleString()} 个星标`}><Star size={12} /> {formatCount(image.stars)}</span>
                  <code title={image.repository}>{image.repository}</code>
                </div>
                <button type="button" className="btn btn-secondary btn-sm registry-select-btn" onClick={() => openImage(image)} disabled={!canInstall} title={!admin ? '仅管理员可以安装镜像' : !engineReady ? '容器引擎不可用' : `选择 ${image.repository} 的标签并安装`}>
                  <Download size={13} /> {!admin ? '仅管理员' : !engineReady ? '引擎不可用' : '选择标签并安装'}
                </button>
              </footer>
            </article>
          ))}
        </div>
      )}

      {result && !searching && result.items.length === 0 && !searchError && (
        <div className="registry-empty"><Search size={18} /><div><strong>没有找到“{result.query}”</strong><span>请检查拼写，或尝试仓库全名（例如 linuxserver/plex）与常用官方镜像名。</span></div></div>
      )}

      {result && (
        <div className="registry-pagination">
          <span>{searching ? <><Spinner size={13} /> 正在加载…</> : result.hasMore ? `已加载 ${result.items.length} / 约 ${formatCount(result.total)} 个结果` : `已显示全部 ${result.items.length} 个结果`}</span>
          {result.hasMore && !searching && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPage((current) => current + 1)}><ChevronRight size={14} /> 加载更多</button>
          )}
        </div>
      )}

      {!canInstall && (
        <p className="registry-permission-note"><AlertTriangle size={13} /> {!admin ? '当前账号可以搜索；从仓库安装容器仅限管理员。' : '容器引擎暂不可用，可先浏览镜像，恢复后再安装。'}</p>
      )}

      <Modal
        open={Boolean(selected)}
        onClose={closeImage}
        title={selected ? `安装 ${selected.name}` : '从仓库安装镜像'}
        subtitle="选择标签，配置实例标识、端口、环境变量与命名卷；提交后自动拉取并启动"
        icon={<Download size={20} />}
        size="lg"
        closeDisabled={installing}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={closeImage} disabled={installing}>取消</button>
            <button type="submit" form="registry-install-form" className="btn btn-primary" disabled={installing || detailLoading || !detail || detail.tags.length === 0 || !canInstall}>
              {installing ? <Spinner size={15} /> : <Download size={15} />}
              {installing ? '正在拉取并启动…' : '拉取并安装'}
            </button>
          </>
        }
      >
        {selected && (
          <form id="registry-install-form" className="form-stack store-form registry-install-form" onSubmit={(event) => void handleInstall(event)} noValidate>
            <div className="registry-modal-summary">
              <span className={cx('registry-icon', selected.official && 'is-official')}>{selected.official ? <ShieldCheck size={20} /> : <Box size={20} />}</span>
              <div>
                <div className="registry-modal-name"><strong>{selected.repository}</strong>{selected.official && <Badge tone="success">官方镜像</Badge>}</div>
                <p>{selected.description || '发布者未提供简短描述。'}</p>
                <span className="registry-modal-stats"><Download size={12} /> {formatCount(selected.pulls)} 次拉取 <Star size={12} /> {formatCount(selected.stars)} 星标</span>
              </div>
            </div>

            {detailError && (
              <Notice tone="warning" compact title="无法读取镜像标签">
                <span>{detailError}</span>
                <button type="button" className="btn btn-secondary btn-sm registry-inline-retry" onClick={() => setDetailTick((tick) => tick + 1)}><RefreshCw size={13} /> 重试</button>
              </Notice>
            )}
            {detailLoading && <div className="registry-loading"><Spinner size={16} /> 正在读取仓库标签与架构信息…</div>}
            {!detailLoading && detail && detail.tags.length === 0 && <Notice tone="warning" compact title="该仓库暂未返回可用标签">请返回选择其他镜像，或确认仓库为公开镜像。</Notice>}

            <div className="registry-install-grid">
              <label className="field">
                <span className="field-label"><span>镜像标签 <em>*</em></span><code className="store-key">tag</code></span>
                <select className="select mono" value={tag} onChange={(event) => { setTag(event.target.value); if (formError) setFormError(null); }} disabled={installing || detailLoading || !detail || detail.tags.length === 0}>
                  {(detail?.tags ?? []).map((item) => <option key={item.name} value={item.name}>{item.name}{item.sizeBytes > 0 ? ` · ${formatBytes(item.sizeBytes)}` : ''}</option>)}
                </select>
                <span className="field-hint">将从 <code>docker.io/{selected.repository}:{tag || '…'}</code> 拉取；默认优先选择 latest。列表按最近更新排序。</span>
              </label>
              <label className="field">
                <span className="field-label"><span>实例标识 <em>*</em></span><code className="store-key">instanceName</code></span>
                <input className="input mono" value={instanceName} onChange={(event) => { setInstanceName(event.target.value); if (formError) setFormError(null); }} placeholder="例如 redis-cache" maxLength={24} disabled={installing} autoComplete="off" autoCapitalize="none" spellCheck={false} />
                <span className="field-hint">容器名 <code>vantage-{instanceName.trim() || '…'}</code>；仅小写字母、数字、短横线，须以字母开头且不能以短横线结尾。</span>
              </label>
            </div>

            {currentTag && (
              <dl className="registry-tag-meta">
                <div><dt>镜像大小</dt><dd>{currentTag.sizeBytes > 0 ? formatBytes(currentTag.sizeBytes) : '仓库未报告'}</dd></div>
                <div><dt>最近更新</dt><dd>{shortDate(currentTag.lastUpdated) || '未知'}</dd></div>
                <div><dt>支持架构</dt><dd>{currentTag.architectures.length > 0 ? currentTag.architectures.join('、') : '未报告'}</dd></div>
                {currentTag.digest && <div className="registry-digest"><dt>Digest</dt><dd title={currentTag.digest}>{currentTag.digest}</dd></div>}
              </dl>
            )}

            <div className="store-form-block">
              <div className="form-section-label"><Network size={14} aria-hidden="true" /> 监听地址 <span>端口映射统一绑定此地址</span></div>
              <div className="store-bind-grid">
                <label className="field">
                  <span className="field-label"><span>监听地址预设 <em>*</em></span><code className="store-key">bindIp</code></span>
                  <select className="select" value={bindPreset} onChange={(event) => { const next = event.target.value as BindPreset; setBindPreset(next); if (next !== 'custom') setBindCustom(''); if (formError) setFormError(null); }} disabled={installing}>
                    <option value="127.0.0.1">127.0.0.1（仅本机/反向代理，推荐）</option>
                    <option value="0.0.0.0">0.0.0.0（全部网口，注意防火墙）</option>
                    <option value="custom">自定义 IPv4 地址…</option>
                  </select>
                </label>
                {bindPreset === 'custom' && (
                  <label className="field">
                    <span className="field-label"><span>自定义 IPv4 地址 <em>*</em></span><code className="store-key">IPv4</code></span>
                    <input className="input mono" value={bindCustom} onChange={(event) => { setBindCustom(event.target.value); if (formError) setFormError(null); }} placeholder="例如 10.233.0.1" maxLength={15} disabled={installing} autoComplete="off" spellCheck={false} />
                  </label>
                )}
              </div>
              {bindPreset === '0.0.0.0' ? (
                <div className="registry-bind-warning" role="alert"><AlertTriangle size={15} /><span><strong>0.0.0.0 会将已映射端口暴露到全部网口。</strong> 在路由器上可能经 DNAT 绕过 input 策略，请先配置防火墙；无需外部访问时保持 127.0.0.1。</span></div>
              ) : <p className="registry-bind-note"><ShieldCheck size={13} /><span>仅当添加端口映射时生效；绑定 <code>{bindIp || '（待填写）'}</code>，不暴露未列出的容器内部端口。</span></p>}
            </div>

            <div className="store-form-block">
              <div className="registry-block-head">
                <div className="form-section-label"><Network size={14} aria-hidden="true" /> 端口映射 <span>可选，最多 {MAX_PORTS} 条；推送镜像前请确认应用实际容器端口</span></div>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPorts((rows) => [...rows, { id: nextRowId(), hostPort: '', containerPort: '', protocol: 'tcp' }])} disabled={installing || ports.length >= MAX_PORTS}><Plus size={13} /> 添加端口</button>
              </div>
              {ports.length === 0 ? <p className="registry-block-empty">未映射到宿主机；适合只需在容器网络内访问的服务，或稍后通过其他方式访问。</p> : (
                <div className="registry-row-list">
                  {ports.map((row) => (
                    <div className="registry-port-row" key={row.id}>
                      <label><span>宿主机端口</span><input className="input mono" inputMode="numeric" placeholder="例如 8080" value={row.hostPort} onChange={(event) => updatePort(row.id, { hostPort: event.target.value })} disabled={installing} aria-label="宿主机端口" /></label>
                      <span className="registry-row-arrow" aria-hidden="true">→</span>
                      <label><span>容器端口</span><input className="input mono" inputMode="numeric" placeholder="例如 80" value={row.containerPort} onChange={(event) => updatePort(row.id, { containerPort: event.target.value })} disabled={installing} aria-label="容器端口" /></label>
                      <label><span>协议</span><select className="select" value={row.protocol} onChange={(event) => updatePort(row.id, { protocol: event.target.value as 'tcp' | 'udp' })} disabled={installing} aria-label="端口协议"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
                      <button type="button" className="btn btn-ghost btn-xs registry-row-remove" onClick={() => setPorts((rows) => rows.filter((item) => item.id !== row.id))} disabled={installing} aria-label="移除此端口映射"><Trash2 size={14} /></button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="store-form-block">
              <div className="registry-block-head">
                <div className="form-section-label"><Terminal size={14} aria-hidden="true" /> 环境变量 <span>可选，最多 {MAX_ENV} 条；值不会保存为容器标签或审计明文，但会进入容器配置</span></div>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => setEnv((rows) => [...rows, { id: nextRowId(), key: '', value: '' }])} disabled={installing || env.length >= MAX_ENV}><Plus size={13} /> 添加变量</button>
              </div>
              {env.length === 0 ? <p className="registry-block-empty">使用镜像默认配置。具体变量名、数据库密码等请以该镜像官方文档为准。</p> : (
                <div className="registry-row-list">
                  {env.map((row) => (
                    <div className="registry-env-row" key={row.id}>
                      <input className="input mono" placeholder="变量名，例如 TZ" value={row.key} onChange={(event) => updateEnv(row.id, { key: event.target.value })} disabled={installing} autoComplete="off" spellCheck={false} aria-label="环境变量名" />
                      <input className="input mono" type="password" placeholder="变量值（原样传入）" value={row.value} onChange={(event) => updateEnv(row.id, { value: event.target.value })} disabled={installing} autoComplete="new-password" spellCheck={false} aria-label="环境变量值" />
                      <button type="button" className="btn btn-ghost btn-xs registry-row-remove" onClick={() => setEnv((rows) => rows.filter((item) => item.id !== row.id))} disabled={installing} aria-label="移除此环境变量"><Trash2 size={14} /></button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="store-form-block">
              <div className="registry-block-head">
                <div className="form-section-label"><Database size={14} aria-hidden="true" /> 命名卷 <span>可选，最多 {MAX_VOLUMES} 个；随实例创建、卸载时可选择保留</span></div>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => setVolumes((rows) => [...rows, { id: nextRowId(), name: '', containerPath: '' }])} disabled={installing || volumes.length >= MAX_VOLUMES}><Plus size={13} /> 添加命名卷</button>
              </div>
              {volumes.length === 0 ? <p className="registry-block-empty">不创建额外命名卷；容器可写层会随删除容器丢失，需要持久化的目录请显式挂载命名卷。</p> : (
                <div className="registry-row-list">
                  {volumes.map((row) => (
                    <div className="registry-volume-row" key={row.id}>
                      <label><span>卷短名</span><input className="input mono" placeholder="例如 data" value={row.name} onChange={(event) => updateVolume(row.id, { name: event.target.value })} disabled={installing} maxLength={16} autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>
                      <label><span>容器内绝对路径</span><input className="input mono" placeholder="例如 /data" value={row.containerPath} onChange={(event) => updateVolume(row.id, { containerPath: event.target.value })} disabled={installing} maxLength={255} autoComplete="off" spellCheck={false} /></label>
                      <button type="button" className="btn btn-ghost btn-xs registry-row-remove" onClick={() => setVolumes((rows) => rows.filter((item) => item.id !== row.id))} disabled={installing} aria-label="移除此命名卷"><Trash2 size={14} /></button>
                    </div>
                  ))}
                  <p className="registry-volume-preview">实际卷名 <code>{previewVolumeName}</code>，仅挂载明确列出的命名卷，不接受任意外部宿主机路径。</p>
                </div>
              )}
            </div>

            {bindPreset === '0.0.0.0' && ports.length > 0 && <Notice tone="warning" compact>你正在将端口映射到全部网口。在 VyOS 上请确认转发与 input 防火墙规则，避免无意开放数据库、Redis 等不应暴露的服务。</Notice>}
            <Notice tone="info" compact>
              提交后服务端调用本机 Podman 拉取 <code>docker.io/{selected.repository}:{tag || '…'}</code> 并启动，可能耗时数十秒；镜像必须是公开可拉取的，且默认只加入 Vantage 隔离容器网络。<strong>环境变量值会传给容器，请只填写该镜像确实需要的配置。</strong>
            </Notice>
            {formError && <div className="registry-form-error" role="alert"><AlertTriangle size={15} /><span>{formError}</span></div>}
            <button type="button" className="registry-change-image" onClick={closeImage} disabled={installing}><ChevronLeft size={13} /> 返回选择其他镜像</button>
          </form>
        )}
      </Modal>
    </section>
  );
}
