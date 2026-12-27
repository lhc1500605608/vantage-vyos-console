import { Fragment, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Boxes,
  CheckCircle2,
  ChevronRight,
  Copy,
  FileText,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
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
import {
  FIREWALL_ACTION_META,
  cx,
  formatBytes,
  formatCount,
  formatTime,
} from '../lib/format';
import type { FirewallAction, FirewallAlias, FirewallAliasRef, FirewallChain, FirewallData, FirewallRule } from '../../shared/types';

const CHAIN_META: Record<FirewallChain, { label: string; short: string; summary: string }> = {
  forward: { label: '转发过滤', short: 'FORWARD', summary: '转发' },
  input: { label: '管理面入站', short: 'INPUT', summary: '入站' },
  output: { label: '路由器出站', short: 'OUTPUT', summary: '出站' },
};

const CHAINS: FirewallChain[] = ['forward', 'input', 'output'];

interface RuleDraftState {
  chain: FirewallChain;
  description: string;
  action: FirewallAction;
  protocol: 'any' | 'tcp' | 'udp' | 'tcp_udp' | 'icmp';
  source: string;
  sourcePort: string;
  destination: string;
  destinationPort: string;
  sourceGroup: string;
  destinationGroup: string;
  sourcePortGroup: string;
  destinationPortGroup: string;
  log: boolean;
}

const EMPTY_DRAFT: RuleDraftState = {
  chain: 'forward',
  description: '',
  action: 'accept',
  protocol: 'any',
  source: '',
  sourcePort: '',
  destination: '',
  destinationPort: '',
  sourceGroup: '',
  destinationGroup: '',
  sourcePortGroup: '',
  destinationPortGroup: '',
  log: false,
};

const ADVANCED_FIELDS = ['sourceGroup', 'destinationGroup', 'sourcePort', 'sourcePortGroup', 'destinationPortGroup'] as const;

function advancedFieldCount(draft: RuleDraftState): number {
  return ADVANCED_FIELDS.filter((key) => Boolean(draft[key])).length;
}

function defaultActionTone(value: string): string {
  return value === 'drop' ? 'danger' : value === 'reject' ? 'warning' : 'success';
}

function defaultActionLabel(value: string): string {
  return value === 'drop' ? '默认丢弃' : value === 'reject' ? '默认拒绝' : value === 'accept' ? '默认允许' : value;
}

function defaultActionShort(value: string): string {
  return value === 'drop' ? '丢弃' : value === 'reject' ? '拒绝' : value === 'accept' ? '允许' : value;
}

function MatchConditions({ rule }: { rule: FirewallRule }) {
  const chips: { label: string; value: string }[] = [];
  if (rule.source) chips.push({ label: '源', value: rule.source });
  if (rule.sourceGroup) chips.push({ label: '源对象', value: `@${rule.sourceGroup.name}` });
  if (rule.sourcePort) chips.push({ label: '源端口', value: rule.sourcePort });
  if (rule.sourcePortGroup) chips.push({ label: '源端口对象', value: `@${rule.sourcePortGroup.name}` });
  if (rule.destination) chips.push({ label: '目的', value: rule.destination });
  if (rule.destinationGroup) chips.push({ label: '目的对象', value: `@${rule.destinationGroup.name}` });
  if (rule.protocol) {
    const protocolLabel = rule.protocol.toUpperCase();
    chips.push({ label: '协议', value: rule.destinationPort ? `${protocolLabel} :${rule.destinationPort}` : protocolLabel });
  }
  if (rule.destinationPortGroup) chips.push({ label: '目的端口对象', value: `@${rule.destinationPortGroup.name}` });
  if (!rule.protocol && rule.destinationPort) chips.push({ label: '目的端口', value: rule.destinationPort });
  return (
    <div className="match-list">
      {chips.length === 0 ? (
        <span className="match-any">任意来源 · 任意目标 · 任意协议</span>
      ) : (
        chips.map((chip) => (
          <span key={`${chip.label}-${chip.value}`} className="match-chip">
            <span>{chip.label}</span>
            <code className="mono">{chip.value}</code>
          </span>
        ))
      )}
    </div>
  );
}

export function FirewallPage() {
  useDocumentTitle('防火墙');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawChain = searchParams.get('chain');
  const activeChain: FirewallChain = rawChain === 'input' || rawChain === 'output' ? rawChain : 'forward';
  const highlightParam = searchParams.get('highlight');
  const highlightId = highlightParam && /^\d+$/.test(highlightParam) ? Number(highlightParam) : null;
  const { data, error, loading, refreshing, refetch } = useApi<FirewallData>('/firewall', { refreshMs: 20000 });
  const editable = canWrite(user?.role);
  const [modalOpen, setModalOpen] = useState(false);
  const [draft, setDraft] = useState<RuleDraftState>(EMPTY_DRAFT);
  const [editTarget, setEditTarget] = useState<{ chain: FirewallChain; id: number; description: string } | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [toggling, setToggling] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ chain: FirewallChain; rule: FirewallRule } | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [defaultBusy, setDefaultBusy] = useState(false);

  useEffect(() => {
    if (highlightId === null || !data) return;
    const timer = window.setTimeout(() => {
      document.querySelector('[data-rule-highlight="true"]')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 180);
    return () => window.clearTimeout(timer);
  }, [highlightId, data, activeChain]);

  const setChain = (next: FirewallChain) => {
    const params = new URLSearchParams(searchParams);
    params.set('chain', next);
    params.delete('highlight');
    setSearchParams(params, { replace: true });
  };

  const totals = useMemo(() => {
    const chains = data?.chains;
    let logRules = 0;
    if (chains) {
      for (const chainName of CHAINS) {
        for (const rule of chains[chainName].rules) {
          if (rule.enabled && rule.log) logRules += 1;
        }
      }
    }
    return { logRules };
  }, [data]);

  const aliases = data?.aliases ?? [];
  const hostAliases = aliases.filter((alias) => alias.type !== 'port');
  const portAliases = aliases.filter((alias) => alias.type === 'port');

  const openModal = () => {
    setEditTarget(null);
    setDraft({ ...EMPTY_DRAFT, chain: activeChain });
    setAdvancedOpen(false);
    setFormError(null);
    setModalOpen(true);
  };

  const openFromRule = (rule: FirewallRule, editing: boolean) => {
    setEditTarget(editing ? { chain: activeChain, id: rule.id, description: rule.description } : null);
    const nextDraft: RuleDraftState = {
      chain: activeChain,
      description: editing ? rule.description : `${rule.description}（副本）`.slice(0, 60),
      action: rule.action,
      protocol: (rule.protocol === 'tcp' || rule.protocol === 'udp' || rule.protocol === 'tcp_udp' || rule.protocol === 'icmp' ? rule.protocol : 'any'),
      source: rule.source ?? '',
      sourcePort: rule.sourcePort ?? '',
      destination: rule.destination ?? '',
      destinationPort: rule.destinationPort ?? '',
      sourceGroup: rule.sourceGroup?.name ?? '',
      destinationGroup: rule.destinationGroup?.name ?? '',
      sourcePortGroup: rule.sourcePortGroup?.name ?? '',
      destinationPortGroup: rule.destinationPortGroup?.name ?? '',
      log: rule.log,
    };
    setDraft(nextDraft);
    // Only existing rules auto-expand; populated copies start collapsed but show the set-field count.
    setAdvancedOpen(editing && advancedFieldCount(nextDraft) > 0);
    setFormError(null);
    setModalOpen(true);
  };

  const updateDraft = <K extends keyof RuleDraftState>(key: K, value: RuleDraftState[K]) => {
    setDraft((prev) => {
      const next = { ...prev, [key]: value };
      if (key === 'protocol' && value !== 'tcp' && value !== 'udp' && value !== 'tcp_udp') {
        next.destinationPort = '';
        next.sourcePort = '';
        next.destinationPortGroup = '';
        next.sourcePortGroup = '';
      }
      return next;
    });
  };

  const portEnabled = draft.protocol === 'tcp' || draft.protocol === 'udp' || draft.protocol === 'tcp_udp';
  const advancedCount = advancedFieldCount(draft);

  const resolveAlias = (name: string, allowed: FirewallAlias['type'][]): FirewallAliasRef | null => {
    if (!name) return null;
    const alias = aliases.find((item) => item.name === name);
    if (!alias || !allowed.includes(alias.type)) return null;
    return { type: alias.type, name: alias.name };
  };

  const handleAdd = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    if (!draft.description.trim()) {
      setFormError('请填写规则名称，便于日后审计与排障。');
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      const fields = {
        chain: draft.chain,
        description: draft.description.trim(),
        action: draft.action,
        protocol: draft.protocol,
        source: draft.source.trim() || undefined,
        sourcePort: portEnabled ? draft.sourcePort.trim() || undefined : undefined,
        destination: draft.destination.trim() || undefined,
        destinationPort: portEnabled ? draft.destinationPort.trim() || undefined : undefined,
        sourceGroup: resolveAlias(draft.sourceGroup, ['address', 'network', 'mac']),
        destinationGroup: resolveAlias(draft.destinationGroup, ['address', 'network', 'mac']),
        sourcePortGroup: portEnabled ? resolveAlias(draft.sourcePortGroup, ['port']) : null,
        destinationPortGroup: portEnabled ? resolveAlias(draft.destinationPortGroup, ['port']) : null,
        log: draft.log,
      };
      const change = await changes.stage(editTarget ? { type: 'firewall.rule.edit', payload: { ...fields, id: editTarget.id } } : { type: 'firewall.rule.add', payload: fields });
      toast.info(`“${change.title}”已暂存，请在页面底部查看差异并应用。`, '已加入变更队列');
      setModalOpen(false);
      setEditTarget(null);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDefaultAction = async (next: 'accept' | 'drop') => {
    if (!editable || !chain || chain.defaultAction === next) return;
    setDefaultBusy(true);
    try {
      const change = await changes.stage({ type: 'firewall.chain.default.set', payload: { chain: activeChain, defaultAction: next } });
      toast.info(`“${change.title}”已暂存，请在页面底部查看差异并应用。`, '已加入变更队列');
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存默认动作');
    } finally {
      setDefaultBusy(false);
    }
  };

  const handleToggle = async (chain: FirewallChain, rule: FirewallRule, enabled: boolean) => {
    if (!editable) return;
    const key = `${chain}-${rule.id}`;
    setToggling(key);
    try {
      const change = await changes.stage({ type: 'firewall.rule.toggle', payload: { chain, id: rule.id, enabled } });
      toast.info(`“${change.title}”已暂存，请在页面底部查看差异并应用。`, '已加入变更队列');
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
      const change = await changes.stage({ type: 'firewall.rule.delete', payload: { chain: deleteTarget.chain, id: deleteTarget.rule.id } });
      toast.info(`“${change.title}”已暂存，请在页面底部查看差异并应用。`, '已加入变更队列');
      setDeleteTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存删除');
    } finally {
      setDeleting(false);
    }
  };

  const chain = data?.chains[activeChain];
  const rules = chain?.rules ?? [];

  return (
    <div className="page firewall-page">
      <PageHeader
        title="防火墙"
        description="管理转发、入站与出站过滤规则"
        actions={
          <>
            <Link to="/firewall/objects" className="btn btn-secondary">
              <Boxes size={15} /> 对象库 <span className="badge tone-neutral">{aliases.length}</span>
            </Link>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
            <button type="button" className="btn btn-primary" onClick={openModal} disabled={!editable || loading} title={!editable ? '只读访客无法新建规则' : undefined}>
              <Plus size={16} />
              新建规则
            </button>
          </>
        }
      />

      {data?.notices?.map((notice) => <Notice key={notice} tone="info">{notice}</Notice>)}
      {loading && !data && <LoadingState label="正在读取防火墙规则链…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="fw-summary" aria-label="防火墙汇总">
            {CHAINS.map((item) => (
              <Fragment key={`count-${item}`}>
                <span className="fw-summary-item">
                  <span>{CHAIN_META[item].summary}</span>
                  <strong>{formatCount(data.chains[item].rules.length)}</strong>
                </span>
                <span className="fw-summary-sep" aria-hidden="true">·</span>
              </Fragment>
            ))}
            <span className="fw-summary-item">
              <span>日志规则</span>
              <strong>{formatCount(totals.logRules)}</strong>
            </span>
            <span className="fw-summary-sep" aria-hidden="true">·</span>
            <span className="fw-summary-item">
              <span>默认动作</span>
              <span className="fw-summary-defaults">
                {CHAINS.map((item) => `${CHAIN_META[item].summary}${defaultActionShort(data.chains[item].defaultAction)}`).join(' / ')}
              </span>
            </span>
          </section>

          <section className="card firewall-card">
            <div className="fw-toolbar">
              <Segmented
                ariaLabel="防火墙规则链"
                value={activeChain}
                onChange={setChain}
                options={CHAINS.map((item) => ({ value: item, label: CHAIN_META[item].label, count: data.chains[item].rules.length }))}
              />
              <div className="fw-default">
                <span>当前链默认动作</span>
                <Badge tone={defaultActionTone(chain?.defaultAction ?? 'accept')} dot>{defaultActionLabel(chain?.defaultAction ?? 'accept')}</Badge>
                {editable && (
                  <select
                    className="select fw-default-select"
                    aria-label={`设置${CHAIN_META[activeChain].label}链默认动作`}
                    value={chain?.defaultAction === 'accept' ? 'accept' : 'drop'}
                    onChange={(event) => void handleDefaultAction(event.target.value as 'accept' | 'drop')}
                    disabled={defaultBusy || Boolean(changes.state?.staged.length) || Boolean(changes.state?.pendingConfirm)}
                    title="修改默认动作会暂存为受控变更"
                  >
                    <option value="drop">设为默认丢弃</option>
                    <option value="accept">设为默认允许</option>
                  </select>
                )}
              </div>
            </div>

            {data.stateful && (
              <div className="fw-chain-info">
                <div className="fw-stateful">
                  <span>连接跟踪</span>
                  <em>已建立 <strong>{formatCount(data.stateful.established)}</strong></em>
                  <em>相关 <strong>{formatCount(data.stateful.related)}</strong></em>
                  <em>无效 <strong>{formatCount(data.stateful.invalid)}</strong></em>
                </div>
              </div>
            )}

            {rules.length === 0 ? (
              <EmptyState
                compact
                icon={ShieldCheck}
                title={`${CHAIN_META[activeChain].label}链暂无规则`}
                description={`未命中任何规则时执行「${defaultActionLabel(chain?.defaultAction ?? 'accept')}」。`}
                action={editable ? <button type="button" className="btn btn-primary" onClick={openModal}><Plus size={15} />新建第一条规则</button> : undefined}
              />
            ) : (
              <div className="table-wrap fw-table-wrap">
                <table className="data-table fw-table">
                  <thead>
                    <tr>
                      <th style={{ width: 62 }}>编号</th>
                      <th style={{ width: 66 }}>启用</th>
                      <th>规则名称</th>
                      <th>匹配条件</th>
                      <th style={{ width: 88 }}>动作</th>
                      <th style={{ width: 140 }}>命中 / 流量</th>
                      <th style={{ width: 56 }}>日志</th>
                      <th style={{ width: 58, textAlign: 'right' }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((rule) => {
                      const actionMeta = FIREWALL_ACTION_META[rule.action] ?? { label: rule.action, tone: 'neutral' };
                      const key = `${activeChain}-${rule.id}`;
                      const highlighted = highlightId === rule.id;
                      return (
                        <tr
                          key={rule.id}
                          data-rule-highlight={highlighted ? 'true' : undefined}
                          className={cx('fw-rule-row', !rule.enabled && 'row-muted', highlighted && 'row-highlight', `fw-action-${rule.action}`)}
                        >
                          <td>
                            <span className="rule-number fw-rule-number">#{rule.id}</span>
                          </td>
                          <td>
                            <Switch
                              checked={rule.enabled}
                              onChange={(next) => void handleToggle(activeChain, rule, next)}
                              disabled={!editable || toggling === key}
                              loading={toggling === key}
                              label={`${rule.enabled ? '禁用' : '启用'}防火墙规则 #${rule.id} ${rule.description}`}
                            />
                          </td>
                          <td>
                            <div className="fw-rule-name">
                              <strong>{rule.description}</strong>
                              <div className="fw-rule-tags">
                                {rule.managedBy === 'client' && <Badge tone="violet">终端隔离</Badge>}
                                {rule.managedBy === 'security' && <Badge tone="orange">安全封禁</Badge>}
                                {!rule.enabled && <Badge tone="neutral">已停用</Badge>}
                                {rule.lastHitAt && <span className="fw-last-hit">最近命中 {formatTime(rule.lastHitAt, true)}</span>}
                              </div>
                            </div>
                          </td>
                          <td><MatchConditions rule={rule} /></td>
                          <td>
                            <span className={`fw-action-badge fw-action-${rule.action}`}>
                              {rule.action === 'accept' ? <CheckCircle2 size={13} /> : rule.action === 'drop' ? <ShieldBan size={13} /> : <ShieldAlert size={13} />}
                              {actionMeta.label}
                            </span>
                          </td>
                          <td>
                            <div className="hit-cell">
                              <strong>{rule.hits === null ? '未采集' : `${formatCount(rule.hits)} 次`}</strong>
                              <span>{rule.bytes === null ? '流量计数未采集' : formatBytes(rule.bytes)}</span>
                            </div>
                          </td>
                          <td>
                            <span className={cx('log-indicator', rule.log && 'is-on')} title={rule.log ? '命中此规则时记录日志' : '未开启日志'}>
                              <FileText size={15} />
                              <span className="sr-only">{rule.log ? '已开启日志' : '未开启日志'}</span>
                            </span>
                          </td>
                          <td>
                            <div className="row-actions">
                              <button
                                type="button"
                                className="icon-btn"
                                title={rule.managedBy ? '托管规则请先在对应页面解除' : editable ? '编辑规则（原地替换匹配条件）' : '只读访客无法编辑'}
                                aria-label={`编辑防火墙规则 #${rule.id} ${rule.description}`}
                                onClick={() => openFromRule(rule, true)}
                                disabled={!editable || Boolean(rule.managedBy)}
                              >
                                <Pencil size={15} />
                              </button>
                              <button
                                type="button"
                                className="icon-btn"
                                title={editable ? '复制规则为新规则' : '只读访客无法复制'}
                                aria-label={`复制防火墙规则 #${rule.id} ${rule.description}`}
                                onClick={() => openFromRule(rule, false)}
                                disabled={!editable}
                              >
                                <Copy size={15} />
                              </button>
                              <button
                                type="button"
                                className="icon-btn danger-hover"
                                title={editable ? '删除规则' : '只读访客无法删除'}
                                aria-label={`删除防火墙规则 #${rule.id} ${rule.description}`}
                                onClick={() => setDeleteTarget({ chain: activeChain, rule })}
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
        title={editTarget ? `编辑防火墙规则 #${editTarget.id}` : '新建防火墙规则'}
        icon={editTarget ? <Pencil size={20} /> : <ShieldCheck size={20} />}
        size="lg"
        closeDisabled={saving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={saving}>取消</button>
            <button type="submit" form="firewall-add-form" className="btn btn-primary" disabled={saving}>
              {saving ? <Spinner size={15} /> : editTarget ? <Pencil size={15} /> : <Plus size={15} />}
              {editTarget ? '暂存修改' : '暂存更改'}
            </button>
          </>
        }
      >
        <form id="firewall-add-form" className="form-stack fw-rule-form" onSubmit={handleAdd}>
          <div className="form-grid form-grid-3">
            <label className="field">
              <span className="field-label">所属链 <em>*</em></span>
              <select className="select" value={draft.chain} onChange={(event) => updateDraft('chain', event.target.value as FirewallChain)} disabled={saving || Boolean(editTarget)}>
                {CHAINS.map((item) => <option key={item} value={item}>{CHAIN_META[item].label}（{CHAIN_META[item].short}）</option>)}
              </select>
            </label>
            <label className="field">
              <span className="field-label">动作 <em>*</em></span>
              <select className="select" value={draft.action} onChange={(event) => updateDraft('action', event.target.value as FirewallAction)} disabled={saving}>
                <option value="accept">允许（accept）</option>
                <option value="drop">丢弃（drop，不回复）</option>
                <option value="reject">拒绝（reject，返回拒绝响应）</option>
              </select>
            </label>
            <label className="field">
              <span className="field-label">协议 <em>*</em></span>
              <select className="select" value={draft.protocol} onChange={(event) => updateDraft('protocol', event.target.value as RuleDraftState['protocol'])} disabled={saving}>
                <option value="any">任意协议</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="tcp_udp">TCP + UDP（同一规则匹配两种协议）</option>
                <option value="icmp">ICMP</option>
              </select>
            </label>
          </div>

          <label className="field">
            <span className="field-label">规则名称 <em>*</em></span>
            <input className="input" value={draft.description} onChange={(event) => updateDraft('description', event.target.value)} placeholder="例如：禁止访客访问办公网管理端口" maxLength={60} data-autofocus disabled={saving} />
          </label>

          <div className="form-grid">
            <label className="field">
              <span className="field-label">源地址</span>
              <input className="input mono" value={draft.source} onChange={(event) => updateDraft('source', event.target.value)} placeholder="10.20.30.0/24 或 203.0.113.10" spellCheck={false} disabled={saving} />
            </label>
            <label className="field">
              <span className="field-label">目的地址</span>
              <input className="input mono" value={draft.destination} onChange={(event) => updateDraft('destination', event.target.value)} placeholder="10.10.10.0/24 或 172.16.30.10" spellCheck={false} disabled={saving} />
            </label>
          </div>

          <div className="form-grid">
            <label className="field">
              <span className="field-label">目的端口</span>
              <input className="input mono" value={draft.destinationPort} onChange={(event) => updateDraft('destinationPort', event.target.value)} placeholder={portEnabled ? '例如 443 或 80,443,8000-8080' : '仅 TCP / UDP 支持端口'} spellCheck={false} disabled={!portEnabled || saving} />
            </label>
            <div className="fw-log-field">
              <div className="fw-log-toggle">
                <span className="field-label">记录日志</span>
                <Switch checked={draft.log} onChange={(next) => updateDraft('log', next)} disabled={saving} label="记录规则命中日志" />
              </div>
            </div>
          </div>

          {formError && <Notice tone="danger" compact>{formError}</Notice>}

          <details
            className="fw-advanced"
            open={advancedOpen}
            onToggle={(event) => setAdvancedOpen(event.currentTarget.open)}
          >
            <summary className="fw-advanced-toggle">
              <ChevronRight size={14} className="fw-advanced-chevron" aria-hidden="true" />
              <span>高级匹配与对象引用</span>
              {advancedCount > 0 && <span className="fw-advanced-count">已设 {advancedCount} 项</span>}
            </summary>
            <div className="fw-advanced-grid">
              <label className="field fw-adv-src">
                <span className="field-label">来源对象</span>
                <select className="select" value={draft.sourceGroup} onChange={(event) => updateDraft('sourceGroup', event.target.value)} disabled={saving}>
                  <option value="">不引用来源对象</option>
                  {hostAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.description || alias.type}</option>)}
                </select>
              </label>
              <label className="field fw-adv-dst">
                <span className="field-label">目的对象</span>
                <select className="select" value={draft.destinationGroup} onChange={(event) => updateDraft('destinationGroup', event.target.value)} disabled={saving}>
                  <option value="">不引用目的对象</option>
                  {hostAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.description || alias.type}</option>)}
                </select>
              </label>
              <label className="field fw-adv-dportobj">
                <span className="field-label">目的端口对象</span>
                <select className="select" value={draft.destinationPortGroup} onChange={(event) => updateDraft('destinationPortGroup', event.target.value)} disabled={!portEnabled || saving}>
                  <option value="">不引用端口对象</option>
                  {portAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.members.join(', ').slice(0, 46)}</option>)}
                </select>
              </label>
              <label className="field fw-adv-sportobj">
                <span className="field-label">源端口对象</span>
                <select className="select" value={draft.sourcePortGroup} onChange={(event) => updateDraft('sourcePortGroup', event.target.value)} disabled={!portEnabled || saving}>
                  <option value="">不引用源端口对象</option>
                  {portAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.description || '端口对象'}</option>)}
                </select>
              </label>
              <label className="field fw-adv-sport">
                <span className="field-label">源端口</span>
                <input className="input mono" value={draft.sourcePort} onChange={(event) => updateDraft('sourcePort', event.target.value)} placeholder={portEnabled ? '通常留空' : '仅 TCP / UDP 支持端口'} spellCheck={false} disabled={!portEnabled || saving} />
              </label>
            </div>
          </details>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除防火墙规则？"
        description={
          deleteTarget ? (
            <>将从 <strong>{CHAIN_META[deleteTarget.chain].label}链</strong> 删除规则 <strong>#{deleteTarget.rule.id} {deleteTarget.rule.description}</strong>。删除会先进入待应用队列，确认前现有策略继续生效。</>
          ) : undefined
        }
        confirmLabel="暂存删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void handleDelete()}
      >
        {deleteTarget && (deleteTarget.rule.managedBy === 'security' || deleteTarget.rule.managedBy === 'client') && (
          <Notice tone="warning" compact>
            该规则由{deleteTarget.rule.managedBy === 'security' ? '安全封禁' : '终端隔离'}创建。单独删除后，对应的封禁或隔离状态可能不完整；建议在对应页面执行解除操作。
          </Notice>
        )}
      </ConfirmDialog>
    </div>
  );
}
