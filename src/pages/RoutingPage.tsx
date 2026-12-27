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
import type { RouteData, StaticRoute } from '../../shared/types';
import '../styles/secondary.css';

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
  const editable = canWrite(user?.role);
  const routes = data?.routes ?? [];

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
        description="管理静态路由与默认网关。"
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

      {loading && !data && <LoadingState label="正在读取路由配置…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="sec-strip" aria-label="路由汇总">
            <span className="sec-stat">
              <span>静态路由</span>
              <strong>{stats.total}<small> 条</small></strong>
              <em>{stats.enabled} 条已启用</em>
            </span>
            <span className="sec-stat">
              <span>默认网关</span>
              <strong className="mono">{stats.gateway ? stats.gateway.nextHop : '未配置'}</strong>
            </span>
          </section>

          <section className="card table-card">
            <div className="card-head">
              <div>
                <div className="card-title"><RouteIcon size={16} />静态路由表</div>
                <div className="card-sub">{data.mode === 'live' ? '仅展示运行配置中的静态路由' : '停用的路由保留但不参与转发'}</div>
              </div>
              <span className="table-count">{routes.length} 条记录</span>
            </div>
            {routes.length === 0 ? (
              <EmptyState
                icon={RouteIcon}
                title="尚未配置静态路由"
                description="添加一条目标网段与下一跳，或确认 VyOS 是否通过动态路由协议学习路由。"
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
