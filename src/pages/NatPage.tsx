import { useMemo, useState, type FormEvent } from 'react';
import {
  ArrowLeftRight,
  ArrowRight,
  Lock,
  Network,
  Plus,
  RefreshCw,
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
import type { InterfaceInfo, NatData, NatRule, SourceNatGroupRef, SourceNatRule, SourceNatSummary } from '../../shared/types';
import '../styles/secondary.css';

/** Read-only match chips for a source NAT rule; empty conditions read "任意…", never guessed. */
function SourceNatMatchChips({
  addresses,
  ports,
  groups,
  emptyLabel,
}: {
  addresses?: string[];
  ports?: string[];
  groups?: SourceNatGroupRef[];
  emptyLabel: string;
}) {
  const chips: { label: string; value: string }[] = [];
  (Array.isArray(addresses) ? addresses : []).forEach((value) => chips.push({ label: '地址', value }));
  (Array.isArray(ports) ? ports : []).forEach((value) => chips.push({ label: '端口', value }));
  (Array.isArray(groups) ? groups : []).forEach((group) => chips.push({ label: '对象', value: `@${group.kind}:${group.name}` }));
  if (chips.length === 0) return <span className="cell-muted">{emptyLabel}</span>;
  return (
    <div className="match-list nat-match-list">
      {chips.map((chip, index) => (
        <span key={`${chip.label}-${chip.value}-${index}`} className="match-chip" title={`${chip.label}：${chip.value}`}>
          <span>{chip.label}</span>
          <code className="mono">{chip.value}</code>
        </span>
      ))}
    </div>
  );
}

/** Fallback summary derived from the rules when a backend sends sourceRules but omits sourceSummary. */
function deriveSourceSummary(rules: SourceNatRule[], summary: SourceNatSummary | undefined): SourceNatSummary {
  if (summary) return summary;
  const enabledRules = rules.filter((rule) => rule.enabled);
  const unique = (values: (string | null)[]) => Array.from(new Set(values.filter((value): value is string => Boolean(value))));
  return {
    total: rules.length,
    enabled: enabledRules.length,
    disabled: rules.length - enabledRules.length,
    masquerade: rules.filter((rule) => rule.translationAddress === 'masquerade').length,
    withUnsupported: rules.filter((rule) => Array.isArray(rule.unsupported) && rule.unsupported.length > 0).length,
    enabledOutboundInterfaces: unique(enabledRules.filter((rule) => rule.outboundInterfaceKind === 'name').map((rule) => rule.outboundInterface)),
    enabledOutboundGroups: unique(enabledRules.filter((rule) => rule.outboundInterfaceKind === 'group').map((rule) => rule.outboundInterface)),
    rules: [],
  };
}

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
    protocol: 'tcp' as 'tcp' | 'udp' | 'tcp_udp',
    inboundInterface: 'eth0',
    externalPort: '',
    internalAddress: '',
    internalPort: '',
    sourceCidr: '',
    autoFirewall: true,
    hairpinNat: false,
    lanInterface: '',
    lanCidr: '',
    wanAddress: '',
  });
  const editable = canWrite(user?.role);
  const rules = data?.rules ?? [];
  // Source NAT observation is live-only: demo (sourceReadOnly=false) and legacy Node backends (no
  // sourceRules/sourceReadOnly fields) keep the original destination-NAT-only page.
  const sourceModelKnown = typeof data?.sourceReadOnly === 'boolean' && Array.isArray(data?.sourceRules);
  const showSourceNat = Boolean(data && data.mode === 'live' && sourceModelKnown && data.sourceReadOnly === true);
  const sourceRules: SourceNatRule[] = data && Array.isArray(data.sourceRules) ? data.sourceRules : [];
  const sourceStats = deriveSourceSummary(sourceRules, data?.sourceSummary);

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
    const firstWan = interfaceNames.includes('eth0') ? 'eth0' : interfaceNames[0];
    const lanCandidate = (interfaces ?? []).find((iface) => iface.name !== firstWan && iface.addresses.some((a) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(a)));
    const lanAddr = lanCandidate?.addresses.find((a) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(a)) ?? '';
    const wanObj = (interfaces ?? []).find((iface) => iface.name === firstWan);
    const wanIp = wanObj?.addresses.find((a) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(a))?.split('/')[0] ?? '';
    setForm({
      description: '',
      protocol: 'tcp',
      inboundInterface: firstWan,
      externalPort: '',
      internalAddress: '',
      internalPort: '',
      sourceCidr: '',
      autoFirewall: true,
      hairpinNat: false,
      lanInterface: lanCandidate?.name ?? interfaceNames[0] ?? 'eth1',
      lanCidr: lanAddr,
      wanAddress: wanIp,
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
      const useWizard = form.autoFirewall || form.hairpinNat;
      const change = useWizard
        ? await changes.stage({
            type: 'nat.port_forward.wizard',
            payload: {
              description: form.description.trim(),
              protocol: form.protocol,
              inboundInterface: form.inboundInterface,
              externalPort: Number(form.externalPort),
              internalAddress: form.internalAddress.trim(),
              internalPort: Number(form.internalPort),
              sourceCidr: form.sourceCidr.trim() || undefined,
              autoFirewall: form.autoFirewall,
              hairpinNat: form.hairpinNat,
              lanInterface: form.hairpinNat ? form.lanInterface.trim() : undefined,
              lanCidr: form.hairpinNat ? form.lanCidr.trim() : undefined,
              wanAddress: form.hairpinNat && form.wanAddress.trim() ? form.wanAddress.trim() : undefined,
            },
          })
        : await changes.stage({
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
        title="NAT 与端口转发"
        description="管理端口转发，查看源 NAT 与多 WAN 摘要。"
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

      {loading && !data && <LoadingState label="正在读取 NAT 配置…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="sec-strip" aria-label="NAT 汇总">
            <span className="sec-stat">
              <span>端口转发</span>
              <strong>{stats.total}<small> 条</small></strong>
              <em>{stats.enabled} 条生效中</em>
            </span>
            <span className="sec-stat">
              <span>入站命中</span>
              <strong>{stats.hits === null ? '未知' : formatCount(stats.hits)}</strong>
            </span>
            {showSourceNat ? (
              <span className="sec-stat">
                <span>源 NAT 规则（只读）</span>
                <strong>{sourceStats.total}<small> 条</small></strong>
                <em>启用 {sourceStats.enabled} · 禁用 {sourceStats.disabled} · MASQUERADE {sourceStats.masquerade}</em>
              </span>
            ) : (
              <span className="sec-stat">
                <span>MASQUERADE 摘要</span>
                <strong>{data.masquerade.enabled ? 'MASQUERADE' : '未启用'}</strong>
                {data.masquerade.enabled && data.masquerade.interfaceName && <em>{data.masquerade.interfaceName}</em>}
              </span>
            )}
            <span className="sec-stat">
              <span>来源受限</span>
              <strong>{stats.restricted}<small> 条</small></strong>
            </span>
          </section>

          <section className="card table-card">
            <div className="card-head">
              <div>
                <div className="card-title"><ArrowLeftRight size={16} />目的 NAT 规则</div>
                <div className="card-sub">启停与删除需应用后生效</div>
              </div>
              <span className="table-count">{rules.length} 条记录</span>
            </div>
            {rules.length === 0 ? (
              <EmptyState
                icon={ArrowLeftRight}
                title="尚未配置端口转发"
                description="映射入站端口到内部主机。"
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
                            <span>{rule.bytes === null ? '未知' : formatBytes(rule.bytes)}</span>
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
              <span>请确认内部服务已监听目标端口，且防火墙已放行入站。</span>
            </div>
          </section>

          {showSourceNat && (
            <section className="card table-card nat-source-card" aria-label="Source NAT 规则（只读）">
              <div className="card-head">
                <div>
                  <div className="card-title"><Lock size={16} />源 NAT 规则（只读）</div>
                  <div className="card-sub">来自运行配置，含禁用规则；仅只读查看。</div>
                </div>
                <div className="nat-source-head-meta">
                  <Badge tone="neutral"><Lock size={12} /> 只读</Badge>
                  <span className="table-count">{sourceRules.length} 条规则</span>
                </div>
              </div>

              {(sourceStats.enabledOutboundInterfaces.length > 0 || sourceStats.enabledOutboundGroups.length > 0) && (
                <div className="nat-wan-summary" aria-label="多 WAN 摘要">
                  <div className="nat-wan-title"><Network size={14} aria-hidden="true" />多 WAN 摘要</div>
                  <div className="nat-wan-list">
                    {sourceStats.enabledOutboundInterfaces.map((name) => (
                      <span key={`wan-name-${name}`} className="nat-wan-item">
                        <em>出站接口</em>
                        <code className="mono">{name}</code>
                      </span>
                    ))}
                    {sourceStats.enabledOutboundGroups.map((name) => (
                      <span key={`wan-group-${name}`} className="nat-wan-item">
                        <em>出站接口组</em>
                        <code className="mono">{name}</code>
                      </span>
                    ))}
                  </div>
                  <span className="nat-wan-note">仅汇总已启用的源 NAT 规则；实际路由以「路由管理」为准。</span>
                </div>
              )}

              {sourceRules.length === 0 ? (
                <EmptyState
                  compact
                  icon={Lock}
                  title="未发现 Source NAT 规则"
                  description="运行配置中没有源 NAT 规则。"
                />
              ) : (
                <>
                  <div className="nat-source-facts" aria-label="源 NAT 统计">
                    <span className="nat-source-fact"><em>总数</em><strong>{sourceStats.total}</strong></span>
                    <span className="nat-source-fact"><em>启用</em><strong>{sourceStats.enabled}</strong></span>
                    <span className="nat-source-fact"><em>禁用</em><strong>{sourceStats.disabled}</strong></span>
                    <span className="nat-source-fact"><em>MASQUERADE</em><strong>{sourceStats.masquerade}</strong></span>
                    <span className={sourceStats.withUnsupported > 0 ? 'nat-source-fact is-warning' : 'nat-source-fact'}>
                      <em>含未结构化属性</em><strong>{sourceStats.withUnsupported}</strong>
                    </span>
                  </div>
                  <div className="table-wrap">
                    <table className="data-table nat-source-table">
                      <thead>
                        <tr>
                          <th style={{ width: 188 }}>规则</th>
                          <th style={{ width: 160 }}>出站 / 入口条件</th>
                          <th>源匹配</th>
                          <th>目的匹配</th>
                          <th style={{ width: 86 }}>协议</th>
                          <th style={{ width: 168 }}>转换（TNAT）</th>
                          <th style={{ width: 196 }}>只读与未结构化项</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sourceRules.map((rule) => {
                          const unsupported = Array.isArray(rule.unsupported) ? rule.unsupported : [];
                          const outboundText = rule.outboundInterface
                            ? `${rule.outboundInterfaceKind === 'group' ? '@' : ''}${rule.outboundInterface}`
                            : '未提供';
                          return (
                            <tr key={rule.id} data-source-rule={rule.id} className={cx(!rule.enabled && 'row-muted')}>
                              <td>
                                <div className="nat-source-rule-cell">
                                  <span className="rule-number">#{rule.id}</span>
                                  <div>
                                    <strong>{rule.description || `源 NAT 规则 #${rule.id}`}</strong>
                                    <span className="nat-source-tags">
                                      <Badge tone={rule.enabled ? 'success' : 'neutral'} dot>{rule.enabled ? '启用' : '禁用'}</Badge>
                                      {rule.log && <Badge tone="neutral">记录日志</Badge>}
                                      {rule.translationAddress === 'masquerade' && <Badge tone="info">MASQUERADE</Badge>}
                                    </span>
                                  </div>
                                </div>
                              </td>
                              <td>
                                <div className="nat-source-cond">
                                  <span className="mono nat-source-outbound">{outboundText}</span>
                                  {rule.outboundInterface && rule.outboundInterfaceKind === 'group' && <em>出站接口组</em>}
                                  {rule.inboundInterface && (
                                    <span className="nat-source-inbound">
                                      入口条件 <code className="mono">{rule.inboundInterfaceKind === 'group' ? '@' : ''}{rule.inboundInterface}</code>
                                      {rule.inboundInterfaceKind === 'group' ? '（接口组）' : ''}
                                    </span>
                                  )}
                                </div>
                              </td>
                              <td>
                                <SourceNatMatchChips addresses={rule.sourceAddresses} ports={rule.sourcePorts} groups={rule.sourceGroups} emptyLabel="任意来源" />
                              </td>
                              <td>
                                <SourceNatMatchChips addresses={rule.destinationAddresses} ports={rule.destinationPorts} groups={rule.destinationGroups} emptyLabel="任意目的" />
                              </td>
                              <td>
                                {rule.protocol
                                  ? <Badge tone={rule.protocol === 'tcp' ? 'info' : rule.protocol === 'udp' ? 'violet' : 'neutral'}>{rule.protocol.toUpperCase()}</Badge>
                                  : <span className="cell-muted">任意</span>}
                              </td>
                              <td>
                                <div className="nat-source-translation">
                                  {rule.translationAddress === 'masquerade' ? (
                                    <Badge tone="info">MASQUERADE</Badge>
                                  ) : rule.translationAddress ? (
                                    <code className="mono cell-strong">{rule.translationAddress}</code>
                                  ) : (
                                    <span className="cell-muted">未提供</span>
                                  )}
                                  {rule.translationPort && <span className="mono nat-source-port">:{rule.translationPort}</span>}
                                </div>
                              </td>
                              <td>
                                <div className="nat-source-limits">
                                  <span className="nat-readonly-tag" title={rule.readOnlyReason || '源 NAT 仅只读展示'}>
                                    <Lock size={11} aria-hidden="true" /> 只读
                                  </span>
                                  {unsupported.length === 0 ? (
                                    <span className="cell-muted nat-source-note">无</span>
                                  ) : (
                                    <span className="nat-source-unsupported">
                                      {unsupported.map((code) => <code key={code} className="mono">{code}</code>)}
                                    </span>
                                  )}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  <div className="table-footnote">
                    <span>源 NAT 规则来自 VyOS 运行配置，仅只读展示；未结构化项请以 VyOS 为准。</span>
                  </div>
                </>
              )}
            </section>
          )}
        </>
      )}

      <Modal
        open={modalOpen}
        onClose={() => { if (!saving) setModalOpen(false); }}
        title="添加端口转发"
        subtitle="映射外部端口到内部主机。"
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
              <select className="select" value={form.protocol} onChange={(event) => updateForm('protocol', event.target.value as 'tcp' | 'udp' | 'tcp_udp')} disabled={saving}>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="tcp_udp">TCP + UDP</option>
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
              <span className="field-hint">建议使用静态地址或 DHCP 保留地址</span>
            </label>
            <label className="field">
              <span className="field-label">来源限制</span>
              <input className="input mono" value={form.sourceCidr} onChange={(event) => updateForm('sourceCidr', event.target.value)} placeholder="留空表示任意来源" spellCheck={false} disabled={saving} />
              <span className="field-hint">IPv4 CIDR，例如 203.0.113.0/24</span>
            </label>
          </div>
          <div className="form-grid">
            <div className="field" style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', padding: '10px 12px', borderRadius: 10, border: '1px solid var(--border)' }}>
              <div>
                <span className="field-label" style={{ marginBottom: 2 }}>联动防火墙转发放行</span>
                <span className="field-hint">同步生成 forward 链 accept 规则</span>
              </div>
              <Switch checked={form.autoFirewall} onChange={(v) => updateForm('autoFirewall', v)} disabled={saving} label="联动防火墙转发放行" />
            </div>
            <div className="field" style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', padding: '10px 12px', borderRadius: 10, border: '1px solid var(--border)' }}>
              <div>
                <span className="field-label" style={{ marginBottom: 2 }}>启用 Hairpin NAT（内网回流）</span>
                <span className="field-hint">允许内网设备通过公网 IP/域名访问</span>
              </div>
              <Switch checked={form.hairpinNat} onChange={(v) => updateForm('hairpinNat', v)} disabled={saving} label="启用 Hairpin NAT" />
            </div>
          </div>
          {form.hairpinNat && (
            <div className="form-grid form-grid-3">
              <label className="field">
                <span className="field-label">内网接口 <em>*</em></span>
                <select className="select mono" value={form.lanInterface} onChange={(event) => updateForm('lanInterface', event.target.value)} disabled={saving}>
                  {interfaceNames.map((name) => <option key={name} value={name}>{name}</option>)}
                </select>
              </label>
              <label className="field">
                <span className="field-label">内网网段 CIDR <em>*</em></span>
                <input className="input mono" value={form.lanCidr} onChange={(event) => updateForm('lanCidr', event.target.value)} placeholder="192.168.10.0/24" spellCheck={false} disabled={saving} />
              </label>
              <label className="field">
                <span className="field-label">公网 / WAN IP（可选）</span>
                <input className="input mono" value={form.wanAddress} onChange={(event) => updateForm('wanAddress', event.target.value)} placeholder="留空匹配端口" spellCheck={false} disabled={saving} />
              </label>
            </div>
          )}
          {formError && <Notice tone="danger">{formError}</Notice>}
          <Notice tone="warning" compact>
            端口映射会暴露内部服务，请确认其具备强认证，勿映射管理端口。
          </Notice>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除端口转发？"
        description={
          deleteTarget ? (
            <>将删除规则 <strong>#{deleteTarget.id} {deleteTarget.description}</strong>，停止 <span className="mono">{deleteTarget.inboundInterface}:{deleteTarget.externalPort}/{deleteTarget.protocol.toUpperCase()}</span> 到 <span className="mono">{deleteTarget.internalAddress}:{deleteTarget.internalPort}</span> 的映射。应用前不生效。</>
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
