import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Plus, RefreshCw, Route as RouteIcon, Trash2 } from 'lucide-react';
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
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { cx, formatDateTime } from '../lib/format';
import type { KernelRoute, RouteData, StaticRoute } from '../../shared/types';
import '../styles/secondary.css';

const ORIGIN_META: Record<string, { label: string; tone: string }> = {
  connected: { label: '直连', tone: 'neutral' },
  static: { label: '静态', tone: 'info' },
  dynamic: { label: '动态', tone: 'violet' },
  kernel: { label: '内核本地', tone: 'neutral' },
  other: { label: '其他', tone: 'neutral' },
};

const ORIGIN_ORDER = ['connected', 'static', 'dynamic', 'kernel', 'other'];

/** Local/broadcast/unreachable and local-table entries: real kernel facts, hidden by default to avoid noise. */
function isAuxiliaryRoute(route: KernelRoute): boolean {
  const type = route.type || 'unicast';
  return route.origin === 'kernel' || type !== 'unicast' || route.table === 'local' || route.table === 'default';
}

function originMetaOf(route: KernelRoute) {
  return ORIGIN_META[route.origin] ?? ORIGIN_META.other;
}

function kernelRouteKey(route: KernelRoute, index: number): string {
  return `${route.family}|${route.table}|${route.destination}|${route.dev}|${route.via}|${route.metric ?? ''}|${index}`;
}

export function RoutingPage() {
  useDocumentTitle('路由管理');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const { data, error, loading, refreshing, refetch } = useApi<RouteData>('/routes');
  const [searchParams] = useSearchParams();
  const highlight = searchParams.get('highlight');
  const [modalOpen, setModalOpen] = useState(false);
  const [destination, setDestination] = useState('');
  const [nextHop, setNextHop] = useState('');
  const [description, setDescription] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<StaticRoute | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [toggling, setToggling] = useState<string | null>(null);
  const [kernelFamily, setKernelFamily] = useState<'all' | 'ipv4' | 'ipv6'>('all');
  const [showAuxiliary, setShowAuxiliary] = useState(false);
  const editable = canWrite(user?.role);
  const routes = data?.routes ?? [];
  const demoMode = data?.mode === 'demo';
  const kernelRoutes = Array.isArray(data?.kernelRoutes) ? data.kernelRoutes : [];
  const kernelAvailable = data?.routeTableAvailable === true;
  const kernelModelKnown = typeof data?.routeTableAvailable === 'boolean';
  const kernelErrors = Array.isArray(data?.kernelRouteErrors) ? data.kernelRouteErrors : [];

  useEffect(() => {
    if (!highlight) return;
    const timer = window.setTimeout(() => {
      const element = document.querySelector(`[data-route="${CSS.escape(highlight)}"]`);
      element?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 200);
    return () => window.clearTimeout(timer);
  }, [highlight, data]);

  const stats = useMemo(() => {
    const enabled = routes.filter((route) => route.enabled);
    const gateway = enabled.find((route) => route.destination === '0.0.0.0/0');
    return { total: routes.length, enabled: enabled.length, gateway };
  }, [routes]);

  const kernelStats = useMemo(() => {
    const origins: Record<string, number> = {};
    let defaults = 0;
    for (const route of kernelRoutes) {
      origins[route.origin] = (origins[route.origin] ?? 0) + 1;
      if (route.default) defaults += 1;
    }
    const auxiliary = kernelRoutes.filter(isAuxiliaryRoute).length;
    return { origins, defaults, auxiliary, primary: kernelRoutes.length - auxiliary };
  }, [kernelRoutes]);

  const visibleKernelRoutes = useMemo(() => {
    const byAux = kernelRoutes.filter((route) => showAuxiliary || !isAuxiliaryRoute(route));
    const byFamily = byAux.filter((route) => kernelFamily === 'all' || route.family === kernelFamily);
    return [...byFamily].sort((a, b) => {
      const familyA = a.family === 'ipv6' ? 1 : 0;
      const familyB = b.family === 'ipv6' ? 1 : 0;
      if (familyA !== familyB) return familyA - familyB;
      if (a.default !== b.default) return a.default ? -1 : 1;
      const originA = ORIGIN_ORDER.indexOf(a.origin);
      const originB = ORIGIN_ORDER.indexOf(b.origin);
      if (originA !== originB) return (originA === -1 ? ORIGIN_ORDER.length : originA) - (originB === -1 ? ORIGIN_ORDER.length : originB);
      return a.destination.localeCompare(b.destination);
    });
  }, [kernelRoutes, showAuxiliary, kernelFamily]);

  const kernelFamilyCounts = useMemo(() => {
    const byAux = kernelRoutes.filter((route) => showAuxiliary || !isAuxiliaryRoute(route));
    return {
      all: byAux.length,
      ipv4: byAux.filter((route) => route.family === 'ipv4').length,
      ipv6: byAux.filter((route) => route.family === 'ipv6').length,
    };
  }, [kernelRoutes, showAuxiliary]);

  const openModal = () => {
    setDestination('');
    setNextHop('');
    setDescription('');
    setFormError(null);
    setModalOpen(true);
  };

  const handleAdd = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    if (!destination.trim() || !nextHop.trim()) {
      setFormError('请填写目标网段和下一跳地址。');
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      const change = await changes.stage({
        type: 'route.add',
        payload: { destination: destination.trim(), nextHop: nextHop.trim(), description: description.trim() || undefined },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
      setModalOpen(false);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (route: StaticRoute, enabled: boolean) => {
    if (!editable) return;
    setToggling(route.destination);
    try {
      const change = await changes.stage({ type: 'route.toggle', payload: { destination: route.destination, enabled } });
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存更改');
    } finally {
      setToggling(null);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const change = await changes.stage({ type: 'route.delete', payload: { destination: deleteTarget.destination } });
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
      setDeleteTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存删除');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="page routing-page">
      <PageHeader
        title="路由管理"
        description="查看内核实际路由，管理静态路由配置。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={openModal}
              disabled={!editable || loading}
              title={!editable ? '只读访客无法添加路由' : undefined}
            >
              <Plus size={16} />
              添加静态路由
            </button>
          </>
        }
      />

      {data?.notices?.map((notice) => <Notice key={notice} tone="info">{notice}</Notice>)}
      {loading && !data && <LoadingState label="正在读取路由配置…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="sec-strip" aria-label="路由汇总">
            <span className="sec-stat">
              <span>静态路由（配置）</span>
              <strong>{stats.total}<small> 条</small></strong>
              <em>{stats.enabled} 条已启用</em>
            </span>
            <span className="sec-stat">
              <span>配置的默认网关</span>
              <strong className="mono">{stats.gateway ? stats.gateway.nextHop : '未配置'}</strong>
              <em>仅统计可写静态配置</em>
            </span>
            <span className="sec-stat">
              <span>内核实际路由</span>
              <strong>{demoMode ? '演示不采集' : kernelAvailable ? <>{kernelRoutes.length}<small> 条</small></> : '未采集'}</strong>
              {kernelAvailable && <em>其中默认路由 {kernelStats.defaults} 条</em>}
            </span>
          </section>

          <section className="card table-card kernel-routes-card">
            <div className="card-head">
              <div>
                <div className="card-title"><RouteIcon size={16} />内核实际路由表</div>
                <div className="card-sub">
                  {demoMode
                    ? '演示环境不提供内核路由表；下方静态路由为示例配置。'
                    : kernelAvailable
                      ? `来自内核转发表（hostfacts）· IPv4/IPv6 · 全部路由表 · 共 ${kernelRoutes.length} 条`
                      : '内核路由表未采集（运行态来源不可用）；不代表设备没有路由。'}
                </div>
              </div>
              {kernelAvailable && kernelRoutes.length > 0 && (
                <div className="kernel-toolbar">
                  <Segmented
                    ariaLabel="内核路由地址族"
                    value={kernelFamily}
                    onChange={setKernelFamily}
                    className="segmented-sm"
                    options={[
                      { value: 'all', label: '全部', count: kernelFamilyCounts.all },
                      { value: 'ipv4', label: 'IPv4', count: kernelFamilyCounts.ipv4 },
                      { value: 'ipv6', label: 'IPv6', count: kernelFamilyCounts.ipv6 },
                    ]}
                  />
                  {kernelStats.auxiliary > 0 && (
                    <div className="kernel-aux-toggle">
                      <Switch
                        checked={showAuxiliary}
                        onChange={setShowAuxiliary}
                        label="显示本地/辅助路由表项"
                        title="显示 local 表、broadcast/local/unreachable 等本地或特殊类型表项"
                      />
                      <span>显示本地/辅助表项（{kernelStats.auxiliary}）</span>
                    </div>
                  )}
                </div>
              )}
            </div>

            {kernelErrors.length > 0 && (
              <div className="card-pad kernel-route-errors">
                <Notice tone={kernelAvailable ? 'warning' : 'info'} compact>
                  内核路由读取提示：{kernelErrors.join('；')}
                </Notice>
              </div>
            )}

            {demoMode ? (
              <EmptyState
                compact
                icon={RouteIcon}
                title="演示环境不采集内核路由表"
                description="演示数据仅包含静态路由配置；内核实际路由（默认/直连/动态/静态、IPv4/IPv6）只在 live 模式从主机内核读取。"
              />
            ) : !kernelAvailable ? (
              <EmptyState
                icon={RouteIcon}
                title="内核路由表未采集"
                description={
                  kernelModelKnown
                    ? '未能读取内核路由表（hostfacts 未返回可用数据）。这不代表设备没有路由：直连、动态或内核表转发仍然可能存在。下方静态路由配置仍可管理。'
                    : '当前后端未提供内核路由表（旧版本或运行态来源未接入）。这不代表设备没有路由；下方静态路由配置仍可管理。'
                }
              />
            ) : kernelRoutes.length === 0 ? (
              <EmptyState
                icon={RouteIcon}
                title="内核路由表为空"
                description="已成功读取内核路由表，但其中没有任何条目。"
              />
            ) : (
              <>
                <div className="kernel-facts" aria-label="内核路由统计">
                  <span className="kernel-fact"><em>条目</em><strong>{kernelRoutes.length}</strong></span>
                  <span className="kernel-fact"><em>默认</em><strong>{kernelStats.defaults}</strong></span>
                  <span className="kernel-fact"><em>直连</em><strong>{kernelStats.origins.connected ?? 0}</strong></span>
                  <span className="kernel-fact"><em>静态</em><strong>{kernelStats.origins.static ?? 0}</strong></span>
                  <span className="kernel-fact"><em>动态</em><strong>{kernelStats.origins.dynamic ?? 0}</strong></span>
                  {(kernelStats.origins.kernel ?? 0) > 0 && <span className="kernel-fact"><em>内核本地</em><strong>{kernelStats.origins.kernel}</strong></span>}
                  {(kernelStats.origins.other ?? 0) > 0 && <span className="kernel-fact"><em>其他</em><strong>{kernelStats.origins.other}</strong></span>}
                  <span className="kernel-fact kernel-fact-shown"><em>当前显示</em><strong>{visibleKernelRoutes.length} / {kernelRoutes.length}</strong></span>
                </div>

                {visibleKernelRoutes.length === 0 ? (
                  <EmptyState
                    compact
                    icon={RouteIcon}
                    title="当前筛选下没有内核路由"
                    description={
                      kernelStats.auxiliary > 0 && !showAuxiliary
                        ? `该地址族在当前视图中没有主路由；可能有 ${kernelStats.auxiliary} 条本地/辅助表项被隐藏，可打开「显示本地/辅助表项」查看。`
                        : '该地址族在当前筛选条件下没有条目；可切换地址族或打开本地/辅助表项。'
                    }
                  />
                ) : (
                  <div className="table-wrap">
                    <table className="data-table kernel-routes-table">
                      <thead>
                        <tr>
                          <th style={{ width: 70 }}>地址族</th>
                          <th>目标</th>
                          <th>来源 / 协议</th>
                          <th>出接口</th>
                          <th>下一跳</th>
                          <th style={{ width: 72 }}>度量</th>
                          <th style={{ width: 84 }}>表</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleKernelRoutes.map((route, index) => {
                          const meta = originMetaOf(route);
                          const type = route.type || 'unicast';
                          const nexthops = Array.isArray(route.nexthops) ? route.nexthops : [];
                          return (
                            <tr key={kernelRouteKey(route, index)} data-kernel-route={`${route.family}:${route.destination}:${route.dev}`}>
                              <td>
                                <span className={`route-family-chip route-family-${route.family === 'ipv6' ? 'ipv6' : 'ipv4'}`}>
                                  {route.family === 'ipv6' ? 'IPv6' : 'IPv4'}
                                </span>
                              </td>
                              <td>
                                <div className="route-destination">
                                  <span className="mono cell-strong">{route.destination || '—'}</span>
                                  {route.default && <Badge tone="info">默认</Badge>}
                                  {type !== 'unicast' && <Badge tone="neutral">{type}</Badge>}
                                </div>
                              </td>
                              <td>
                                <div className="kernel-origin-cell">
                                  <Badge tone={meta.tone} dot>{meta.label}</Badge>
                                  <span className="mono kernel-proto">{route.protocol || '未提供'}</span>
                                </div>
                              </td>
                              <td>
                                <div className="kernel-dev-cell">
                                  <span className="mono">{route.dev || '—'}</span>
                                  {route.scope && <em>scope {route.scope}</em>}
                                </div>
                              </td>
                              <td>
                                {route.via ? (
                                  <span className="mono next-hop-chip">{route.via}</span>
                                ) : nexthops.length > 0 ? (
                                  <div className="kernel-nexthops">
                                    {nexthops.map((hop, hopIndex) => (
                                      <span key={`${hop.via}-${hop.dev}-${hopIndex}`} className="mono next-hop-chip">
                                        {hop.via || '—'}{hop.dev ? ` · ${hop.dev}` : ''}{hop.weight ? ` · 权重 ${hop.weight}` : ''}
                                      </span>
                                    ))}
                                  </div>
                                ) : (
                                  <span className="cell-muted">{route.origin === 'connected' ? '直连（无下一跳）' : '无下一跳'}</span>
                                )}
                              </td>
                              <td><span className="mono cell-muted">{route.metric === null || route.metric === undefined ? '—' : route.metric}</span></td>
                              <td><span className="mono cell-muted">{route.table || 'main'}</span></td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}

                <div className="table-footnote">
                  <span>
                    {showAuxiliary
                      ? `共 ${kernelRoutes.length} 条内核路由，当前显示 ${visibleKernelRoutes.length} 条。`
                      : `主路由（main/自定义表）${kernelStats.primary} 条；本地/辅助表项 ${kernelStats.auxiliary} 条${showAuxiliary ? '已显示' : '已隐藏'}。`}
                  </span>
                </div>
              </>
            )}
          </section>

          <section className="card table-card">
            <div className="card-head">
              <div>
                <div className="card-title"><RouteIcon size={16} />静态路由配置</div>
                <div className="card-sub">
                  {data.mode === 'live'
                    ? kernelModelKnown
                      ? '仅展示 VyOS 运行配置中的可写静态路由；实际生效情况以上方内核路由表为准。'
                      : '仅展示运行配置中的静态路由'
                    : '停用的路由保留但不参与转发'}
                </div>
              </div>
              <span className="table-count">{routes.length} 条记录</span>
            </div>
            {routes.length === 0 ? (
              <EmptyState
                icon={RouteIcon}
                title="尚未配置静态路由"
                description={
                  kernelAvailable && kernelRoutes.length > 0
                    ? '运行配置中没有静态路由条目。设备的实际路由见上方内核路由表（直连、动态或静态学习）。'
                    : '运行配置中没有静态路由条目。可添加目标网段与下一跳；设备仍可能通过直连或动态路由协议转发。'
                }
                action={editable ? <button type="button" className="btn btn-primary" onClick={openModal}><Plus size={15} />添加第一条路由</button> : undefined}
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table routes-table">
                  <thead>
                    <tr>
                      <th style={{ width: 78 }}>启用</th>
                      <th>目标网段</th>
                      <th>下一跳</th>
                      <th>说明</th>
                      <th>类型</th>
                      <th>创建时间</th>
                      <th style={{ width: 72, textAlign: 'right' }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {routes.map((route) => {
                      const isDefault = route.destination === '0.0.0.0/0';
                      return (
                        <tr
                          key={route.destination}
                          data-route={route.destination}
                          className={cx(!route.enabled && 'row-muted', highlight === route.destination && 'row-highlight')}
                        >
                          <td>
                            <div className="switch-cell">
                              <Switch
                                checked={route.enabled}
                                onChange={(next) => void handleToggle(route, next)}
                                disabled={!editable || toggling === route.destination}
                                loading={toggling === route.destination}
                                label={`${route.enabled ? '禁用' : '启用'}路由 ${route.destination}`}
                              />
                            </div>
                          </td>
                          <td>
                            <div className="route-destination">
                              <span className="mono cell-strong">{route.destination}</span>
                              {isDefault && <Badge tone="info">默认路由</Badge>}
                            </div>
                          </td>
                          <td><span className="mono next-hop-chip">{route.nextHop}</span></td>
                          <td><span className="cell-description">{route.description || '—'}</span></td>
                          <td><Badge tone={route.enabled ? 'success' : 'neutral'} dot>{route.enabled ? '已启用' : '已停用'}</Badge></td>
                          <td><span className="cell-muted">{route.createdAt ? formatDateTime(route.createdAt) : '来自运行配置'}</span></td>
                          <td>
                            <div className="row-actions">
                              <button
                                type="button"
                                className="icon-btn danger-hover"
                                title={editable ? '删除路由' : '只读访客无法删除'}
                                aria-label={`删除路由 ${route.destination}`}
                                onClick={() => setDeleteTarget(route)}
                                disabled={!editable}
                              >
                                <Trash2 size={15} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}

      <Modal
        open={modalOpen}
        onClose={() => { if (!saving) setModalOpen(false); }}
        title="添加静态路由"
        subtitle="暂存后需应用并确认生效。"
        icon={<RouteIcon size={20} />}
        closeDisabled={saving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={saving}>取消</button>
            <button type="submit" form="route-add-form" className="btn btn-primary" disabled={saving}>
              {saving ? <Spinner size={15} /> : <Plus size={15} />}
              暂存更改
            </button>
          </>
        }
      >
        <form id="route-add-form" className="form-stack" onSubmit={handleAdd}>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">目标网段 <em>*</em></span>
              <input
                className="input mono"
                value={destination}
                onChange={(event) => setDestination(event.target.value)}
                placeholder="10.30.0.0/24"
                data-autofocus
                spellCheck={false}
                autoComplete="off"
                disabled={saving}
              />
              <span className="field-hint">IPv4 CIDR，主机位将归一化为网络地址</span>
            </label>
            <label className="field">
              <span className="field-label">下一跳 <em>*</em></span>
              <input
                className="input mono"
                value={nextHop}
                onChange={(event) => setNextHop(event.target.value)}
                placeholder="10.10.10.254"
                spellCheck={false}
                autoComplete="off"
                disabled={saving}
              />
              <span className="field-hint">直连或可达的单播 IPv4 地址</span>
            </label>
          </div>
          <label className="field">
            <span className="field-label">说明</span>
            <input
              className="input"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder="例如：研发测试网段"
              maxLength={60}
              disabled={saving}
            />
            <span className="field-hint">可选，最多 60 个字符</span>
          </label>
          {formError && <Notice tone="danger">{formError}</Notice>}
          <Notice tone="info" compact>
            此处只写入可管理的静态路由配置；内核实际路由表中的直连、动态与本地表项为只读观测，不在此修改。
          </Notice>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除静态路由？"
        description={
          deleteTarget ? (
            <>将移除目标网段 <strong className="mono">{deleteTarget.destination}</strong>（下一跳 <span className="mono">{deleteTarget.nextHop}</span>）的静态路由，应用前不影响转发。</>
          ) : undefined
        }
        confirmLabel="暂存删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void handleDelete()}
      />
    </div>
  );
}
