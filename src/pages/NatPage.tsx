import { useMemo, useState, type FormEvent } from 'react';
import {
  ArrowLeftRight,
  ArrowRight,
  Globe2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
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
  Spinner,
  Switch,
} from '../components/ui';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { cx, formatBytes, formatCount, formatDateTime } from '../lib/format';
import type { InterfaceInfo, NatData, NatRule } from '../../shared/types';

export function NatPage() {
  useDocumentTitle('NAT 转发');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const { data, error, loading, refreshing, refetch } = useApi<NatData>('/nat');
  const { data: interfaces } = useApi<InterfaceInfo[]>('/interfaces');
  const [modalOpen, setModalOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<NatRule | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [toggling, setToggling] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [form, setForm] = useState({
    description: '',
    protocol: 'tcp' as 'tcp' | 'udp',
    inboundInterface: 'eth0',
    externalPort: '',
    internalAddress: '',
    internalPort: '',
    sourceCidr: '',
  });
  const editable = canWrite(user?.role);
  const rules = data?.rules ?? [];

  const stats = useMemo(() => {
    const enabled = rules.filter((rule) => rule.enabled);
    const knownHits = rules.filter((rule) => rule.hits !== null);
    return {
      total: rules.length,
      enabled: enabled.length,
      hits: knownHits.length > 0 ? knownHits.reduce((sum, rule) => sum + (rule.hits ?? 0), 0) : null,
      restricted: rules.filter((rule) => rule.sourceCidr).length,
    };
  }, [rules]);

  const interfaceNames = useMemo(() => {
    const names = (interfaces ?? []).map((iface) => iface.name);
    return names.length > 0 ? names : ['eth0'];
  }, [interfaces]);

  const openModal = () => {
    setForm({
      description: '',
      protocol: 'tcp',
      inboundInterface: interfaceNames.includes('eth0') ? 'eth0' : interfaceNames[0],
      externalPort: '',
      internalAddress: '',
      internalPort: '',
      sourceCidr: '',
    });
    setFormError(null);
    setModalOpen(true);
  };

  const updateForm = <K extends keyof typeof form>(key: K, value: (typeof form)[K]) => setForm((prev) => ({ ...prev, [key]: value }));

  const handleAdd = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    if (!form.description.trim() || !form.externalPort || !form.internalAddress.trim() || !form.internalPort) {
      setFormError('请填写规则名称、外部端口、内部地址与内部端口。');
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      const change = await changes.stage({
        type: 'nat.rule.add',
        payload: {
          description: form.description.trim(),
          protocol: form.protocol,
          inboundInterface: form.inboundInterface,
          externalPort: Number(form.externalPort),
          internalAddress: form.internalAddress.trim(),
          internalPort: Number(form.internalPort),
          sourceCidr: form.sourceCidr.trim() || undefined,
        },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
      setModalOpen(false);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (rule: NatRule, enabled: boolean) => {
    if (!editable) return;
    setToggling(rule.id);
    try {
      const change = await changes.stage({ type: 'nat.rule.toggle', payload: { id: rule.id, enabled } });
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
      const change = await changes.stage({ type: 'nat.rule.delete', payload: { id: deleteTarget.id } });
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
      setDeleteTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存删除');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="page nat-page">
      <PageHeader
        eyebrow={<><ArrowLeftRight size={13} /> NETWORK · NAT</>}
        title="NAT 与端口转发"
        description="管理目的 NAT（DNAT）端口映射与出站源地址转换。面向公网的端口映射会直接暴露内网服务，请尽量限制来源网段。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
            <button type="button" className="btn btn-primary" onClick={openModal} disabled={!editable || loading} title={!editable ? '只读访客无法添加端口转发' : undefined}>
              <Plus size={16} />
              添加端口转发
            </button>
          </>
        }
      />

      {data?.notices?.map((notice) => <Notice key={notice} tone="info">{notice}</Notice>)}
      {loading && !data && <LoadingState label="正在读取 NAT 配置…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="metric-strip" aria-label="NAT 汇总">
            <div className="metric-tile">
              <span className="metric-icon tone-green"><ArrowLeftRight size={17} /></span>
              <div>
                <span>端口转发规则</span>
                <strong>{stats.total}<small>条</small></strong>
                <em>{stats.enabled} 条正在生效</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-blue"><Globe2 size={17} /></span>
              <div>
                <span>入站命中总量</span>
                <strong>{stats.hits === null ? '—' : formatCount(stats.hits)}</strong>
                <em>{stats.hits === null ? '命中计数未采集' : '来自当前运行的 DNAT 规则'}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-violet"><ArrowRight size={17} /></span>
              <div>
                <span>出站 SNAT</span>
                <strong>{data.masquerade.enabled ? 'MASQUERADE' : '未启用'}</strong>
                <em>{data.masquerade.enabled ? (data.masquerade.interfaceName ? `出站接口 ${data.masquerade.interfaceName}` : '源地址伪装已配置') : '未发现源地址伪装规则'}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-amber"><ShieldCheck size={17} /></span>
              <div>
                <span>来源受限规则</span>
                <strong>{stats.restricted}<small>条</small></strong>
                <em>{stats.restricted > 0 ? '仅允许指定网段访问' : '建议为敏感服务配置来源白名单'}</em>
              </div>
            </div>
          </section>

          <section className="card table-card">
            <div className="card-head">
              <div>
                <div className="card-title"><ArrowLeftRight size={16} />目的 NAT 规则</div>
                <div className="card-sub">外部请求命中入站接口与端口后，转发至内部主机；启停与删除都进入统一变更队列</div>
              </div>
              <span className="table-count">{rules.length} 条记录</span>
            </div>
            {rules.length === 0 ? (
              <EmptyState
                icon={ArrowLeftRight}
                title="尚未配置端口转发"
                description="添加一条 DNAT 规则，把 WAN 侧端口安全地映射到内部主机或服务。"
                action={editable ? <button type="button" className="btn btn-primary" onClick={openModal}><Plus size={15} />添加端口转发</button> : undefined}
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table nat-table">
                  <thead>
                    <tr>
                      <th style={{ width: 72 }}>启用</th>
                      <th>规则</th>
                      <th>协议</th>
                      <th>入站匹配</th>
                      <th>映射目标</th>
                      <th>来源限制</th>
                      <th>命中 / 流量</th>
                      <th>创建时间</th>
                      <th style={{ width: 64, textAlign: 'right' }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((rule) => (
                      <tr key={rule.id} className={cx(!rule.enabled && 'row-muted')}>
                        <td>
                          <div className="switch-cell">
                            <Switch
                              checked={rule.enabled}
                              onChange={(next) => void handleToggle(rule, next)}
                              disabled={!editable || toggling === rule.id}
                              loading={toggling === rule.id}
                              label={`${rule.enabled ? '禁用' : '启用'}端口转发 ${rule.description}`}
                            />
                          </div>
                        </td>
                        <td>
                          <div className="nat-rule-cell">
                            <span className="rule-number">#{rule.id}</span>
                            <div>
                              <strong>{rule.description}</strong>
                              <span>{rule.enabled ? '运行中' : '已停用'}</span>
                            </div>
                          </div>
                        </td>
                        <td><Badge tone={rule.protocol === 'tcp' ? 'info' : 'violet'}>{rule.protocol.toUpperCase()}</Badge></td>
                        <td>
                          <div className="nat-endpoint">
                            <span className="endpoint-interface">{rule.inboundInterface || '任意接口'}</span>
                            <span className="endpoint-port mono">:{rule.externalPort}</span>
                          </div>
                        </td>
                        <td>
                          <div className="nat-flow-target">
                            <ArrowRight size={14} />
                            <span className="mono cell-strong">{rule.internalAddress}</span>
                            <span className="endpoint-port mono">:{rule.internalPort}</span>
                          </div>
                        </td>
                        <td>
                          {rule.sourceCidr ? (
                            <span className="mono source-restrict-chip">{rule.sourceCidr}</span>
                          ) : (
                            <span className="cell-muted">任意来源</span>
                          )}
                        </td>
                        <td>
                          <div className="hit-cell">
                            <strong>{rule.hits === null ? '—' : formatCount(rule.hits)}</strong>
                            <span>{rule.bytes === null ? '未采集' : formatBytes(rule.bytes)}</span>
                          </div>
                        </td>
                        <td><span className="cell-muted">{rule.createdAt ? formatDateTime(rule.createdAt) : '来自运行配置'}</span></td>
                        <td>
                          <div className="row-actions">
                            <button
                              type="button"
                              className="icon-btn danger-hover"
                              title={editable ? '删除端口转发' : '只读访客无法删除'}
                              aria-label={`删除端口转发 ${rule.description}`}
                              onClick={() => setDeleteTarget(rule)}
                              disabled={!editable}
                            >
                              <Trash2 size={15} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="table-footnote">
              <span>写入 <code>nat destination rule</code>。修改端口映射前，请确认内部服务已监听目标端口且防火墙允许入站。</span>
            </div>
          </section>
        </>
      )}

      <Modal
        open={modalOpen}
        onClose={() => { if (!saving) setModalOpen(false); }}
        title="添加端口转发"
        subtitle="一条 DNAT 规则会将指定入站接口的外部端口映射到内部主机。"
        icon={<ArrowLeftRight size={20} />}
        size="lg"
        closeDisabled={saving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={saving}>取消</button>
            <button type="submit" form="nat-add-form" className="btn btn-primary" disabled={saving}>
              {saving ? <Spinner size={15} /> : <Plus size={15} />}
              暂存更改
            </button>
          </>
        }
      >
        <form id="nat-add-form" className="form-stack" onSubmit={handleAdd}>
          <div className="nat-preview">
            <div>
              <span>外部请求</span>
              <strong className="mono">{form.inboundInterface || 'eth0'} : {form.externalPort || '端口'}/{form.protocol.toUpperCase()}</strong>
            </div>
            <ArrowRight size={18} />
            <div>
              <span>内部服务</span>
              <strong className="mono">{form.internalAddress || '内部地址'} : {form.internalPort || '端口'}</strong>
            </div>
          </div>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">规则名称 <em>*</em></span>
              <input className="input" value={form.description} onChange={(event) => updateForm('description', event.target.value)} placeholder="例如：财务 NAS 远程桌面" maxLength={60} data-autofocus disabled={saving} />
            </label>
            <label className="field">
              <span className="field-label">协议 <em>*</em></span>
              <select className="select" value={form.protocol} onChange={(event) => updateForm('protocol', event.target.value as 'tcp' | 'udp')} disabled={saving}>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
          </div>
          <div className="form-grid form-grid-3">
            <label className="field">
              <span className="field-label">入站接口 <em>*</em></span>
              <select className="select mono" value={form.inboundInterface} onChange={(event) => updateForm('inboundInterface', event.target.value)} disabled={saving}>
                {interfaceNames.map((name) => <option key={name} value={name}>{name}</option>)}
              </select>
            </label>
            <label className="field">
              <span className="field-label">外部端口 <em>*</em></span>
              <input className="input mono" type="number" min={1} max={65535} value={form.externalPort} onChange={(event) => updateForm('externalPort', event.target.value)} placeholder="8443" disabled={saving} />
            </label>
            <label className="field">
              <span className="field-label">内部端口 <em>*</em></span>
              <input className="input mono" type="number" min={1} max={65535} value={form.internalPort} onChange={(event) => updateForm('internalPort', event.target.value)} placeholder="443" disabled={saving} />
            </label>
          </div>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">内部地址 <em>*</em></span>
              <input className="input mono" value={form.internalAddress} onChange={(event) => updateForm('internalAddress', event.target.value)} placeholder="172.16.30.10" spellCheck={false} disabled={saving} />
              <span className="field-hint">建议使用已规划静态地址或 DHCP 静态分配的服务地址</span>
            </label>
            <label className="field">
              <span className="field-label">来源限制</span>
              <input className="input mono" value={form.sourceCidr} onChange={(event) => updateForm('sourceCidr', event.target.value)} placeholder="留空表示任意来源" spellCheck={false} disabled={saving} />
              <span className="field-hint">可填 IPv4 CIDR，例如 203.0.113.0/24</span>
            </label>
          </div>
          {formError && <Notice tone="danger">{formError}</Notice>}
          <Notice tone="warning" compact>
            端口转发会将内部服务暴露给匹配的外部来源。请确认目标服务具备强认证，并避免将管理端口直接映射到公网。
          </Notice>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除端口转发？"
        description={
          deleteTarget ? (
            <>将移除规则 <strong>#{deleteTarget.id} {deleteTarget.description}</strong>，停止 <span className="mono">{deleteTarget.inboundInterface}:{deleteTarget.externalPort}/{deleteTarget.protocol.toUpperCase()}</span> 到 <span className="mono">{deleteTarget.internalAddress}:{deleteTarget.internalPort}</span> 的映射。更改在应用前不会生效。</>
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
