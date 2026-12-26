import { useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, Boxes, Fingerprint, Globe2, Hash, Network, Pencil, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { Badge, ConfirmDialog, EmptyState, ErrorState, LoadingState, Modal, Notice, PageHeader, Segmented, Spinner } from '../components/ui';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { formatCount } from '../lib/format';
import type { FirewallAlias, FirewallAliasType, FirewallData } from '../../shared/types';

const TYPE_META: Record<FirewallAliasType, { label: string; vyos: string; icon: typeof Globe2; tone: string; hint: string; placeholder: string }> = {
  address: {
    label: '地址对象',
    vyos: 'address-group',
    icon: Globe2,
    tone: 'green',
    hint: '单个 IPv4 地址或起止范围；适合运维终端、服务器白名单。',
    placeholder: '10.10.10.50\n10.88.0.10-10.88.0.20',
  },
  network: {
    label: '网段对象',
    vyos: 'network-group',
    icon: Network,
    tone: 'blue',
    hint: 'IPv4 CIDR 网段；适合办公网、访客网、VPN 地址池。',
    placeholder: '10.10.10.0/24\n10.20.30.0/24',
  },
  port: {
    label: '端口对象',
    vyos: 'port-group',
    icon: Hash,
    tone: 'amber',
    hint: '单个端口或 start-end 范围，每行一个；一个对象可包含多个端口。',
    placeholder: '80\n443\n8080-8443',
  },
  mac: {
    label: 'MAC 对象',
    vyos: 'mac-group',
    icon: Fingerprint,
    tone: 'violet',
    hint: '单播 MAC 地址；适合按设备网卡匹配，注意 MAC 可被伪造。',
    placeholder: 'A8:60:B6:1C:4E:21',
  },
};

const TYPE_ORDER: FirewallAliasType[] = ['address', 'network', 'port', 'mac'];

function splitMembers(text: string): string[] {
  return [...new Set(text.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean))];
}

export function FirewallObjectsPage() {
  useDocumentTitle('防火墙对象库');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const { data, error, loading, refreshing, refetch } = useApi<FirewallData>('/firewall', { refreshMs: 20000 });
  const editable = canWrite(user?.role);
  const [typeFilter, setTypeFilter] = useState<'all' | FirewallAliasType>('all');
  const [search, setSearch] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<FirewallAlias | null>(null);
  const [name, setName] = useState('');
  const [type, setType] = useState<FirewallAliasType>('address');
  const [description, setDescription] = useState('');
  const [membersText, setMembersText] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<FirewallAlias | null>(null);
  const [deleting, setDeleting] = useState(false);
  const aliases = data?.aliases ?? [];
  const meta = TYPE_META[type];

  const counts = useMemo(() => {
    const result: Record<FirewallAliasType, number> = { address: 0, network: 0, port: 0, mac: 0 };
    for (const alias of aliases) result[alias.type] += 1;
    return result;
  }, [aliases]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return aliases.filter((alias) => {
      if (typeFilter !== 'all' && alias.type !== typeFilter) return false;
      if (!needle) return true;
      return alias.name.toLowerCase().includes(needle) || alias.description.toLowerCase().includes(needle) || alias.members.some((member) => member.toLowerCase().includes(needle));
    });
  }, [aliases, search, typeFilter]);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setType('address');
    setDescription('');
    setMembersText('');
    setFormError(null);
    setModalOpen(true);
  };

  const openEdit = (alias: FirewallAlias) => {
    setEditing(alias);
    setName(alias.name);
    setType(alias.type);
    setDescription(alias.description);
    setMembersText(alias.members.join('\n'));
    setFormError(null);
    setModalOpen(true);
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    const members = splitMembers(membersText);
    if (!name.trim()) return setFormError('请填写对象名称。');
    if (members.length === 0) return setFormError('至少填写一个成员，每行一个。');
    setSaving(true);
    setFormError(null);
    try {
      const payload = { name: name.trim(), type, description: description.trim(), members };
      const change = await changes.stage({ type: editing ? 'firewall.alias.update' : 'firewall.alias.add', payload });
      toast.info(`“${change.title}”已暂存，请在页面底部核对差异并应用。`, '已加入变更队列');
      setModalOpen(false);
      setEditing(null);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const change = await changes.stage({ type: 'firewall.alias.delete', payload: { name: deleteTarget.name } });
      toast.info(`“${change.title}”已暂存，请在页面底部核对差异并应用。`, '已加入变更队列');
      setDeleteTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存删除');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="page objects-page">
      <PageHeader
        eyebrow={<><Boxes size={13} /> FIREWALL · OBJECT LIBRARY</>}
        title="防火墙对象库"
        description="把重复出现的地址、网段、端口和 MAC 维护为可复用对象（VyOS firewall groups），在过滤规则中按名称引用。更新成员会影响所有引用规则，删除前必须先解除引用。"
        actions={
          <>
            <Link to="/firewall" className="btn btn-secondary"><ArrowLeft size={15} /> 返回过滤规则</Link>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}><RefreshCw size={15} className={refreshing ? 'spin' : undefined} /> 刷新</button>
            <button type="button" className="btn btn-primary" onClick={openCreate} disabled={!editable || loading} title={!editable ? '只读访客无法新建对象' : undefined}><Plus size={16} /> 新建对象</button>
          </>
        }
      />
      {loading && !data && <LoadingState label="正在读取防火墙对象库…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}
      {data && (
        <>
          <Notice tone="info" compact>
            {data.mode === 'live' ? '对象来自 VyOS running config 的 firewall group 节点；引用统计仅覆盖本控制台可表示的 IPv4 过滤规则。' : '当前为演示模式：对象及规则只修改合成路由器状态。可新建一条过滤规则并引用下方对象体验完整流程。'}
          </Notice>
          <section className="metric-strip" aria-label="防火墙对象汇总">
            {TYPE_ORDER.map((item) => {
              const itemMeta = TYPE_META[item];
              const Icon = itemMeta.icon;
              return (
                <button key={item} type="button" className={`metric-tile object-metric ${typeFilter === item ? 'is-active' : ''}`} onClick={() => setTypeFilter(typeFilter === item ? 'all' : item)} aria-label={`筛选${itemMeta.label}`}>
                  <span className={`metric-icon tone-${itemMeta.tone}`}><Icon size={17} /></span>
                  <div><span>{itemMeta.label}</span><strong>{counts[item]}<small>个</small></strong><em>{itemMeta.vyos}</em></div>
                </button>
              );
            })}
          </section>
          <section className="card objects-card">
            <div className="objects-toolbar">
              <Segmented ariaLabel="对象类型" value={typeFilter} onChange={setTypeFilter} options={[
                { value: 'all', label: '全部', count: aliases.length },
                ...TYPE_ORDER.map((item) => ({ value: item, label: TYPE_META[item].label, count: counts[item] })),
              ]} />
              <input className="input objects-search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="搜索对象名称、描述或成员…" aria-label="搜索防火墙对象" />
            </div>
            {filtered.length === 0 ? (
              <EmptyState icon={Boxes} title={aliases.length === 0 ? '对象库为空' : '没有匹配的对象'} description={aliases.length === 0 ? '创建第一个地址或端口对象，然后在过滤规则中引用它。' : '尝试清除搜索关键字或切换对象类型。'} action={editable && aliases.length === 0 ? <button type="button" className="btn btn-primary" onClick={openCreate}><Plus size={15} />新建对象</button> : undefined} />
            ) : (
              <div className="objects-grid">
                {filtered.map((alias) => {
                  const itemMeta = TYPE_META[alias.type];
                  const Icon = itemMeta.icon;
                  return (
                    <article key={alias.name} className="object-card" data-object={alias.name}>
                      <header>
                        <span className={`object-icon tone-${itemMeta.tone}`}><Icon size={18} /></span>
                        <div className="object-title"><h3 className="mono">{alias.name}</h3><span>{itemMeta.label} · {itemMeta.vyos}</span></div>
                        <div className="row-actions">
                          <button type="button" className="icon-btn" aria-label={`编辑对象 ${alias.name}`} title={editable ? '编辑对象' : '只读访客无法编辑'} disabled={!editable} onClick={() => openEdit(alias)}><Pencil size={15} /></button>
                          <button type="button" className="icon-btn danger-hover" aria-label={`删除对象 ${alias.name}`} title={!editable ? '只读访客无法删除' : alias.usedBy > 0 ? `正被 ${alias.usedBy} 条规则引用，需先解除引用` : '删除对象'} disabled={!editable || alias.usedBy > 0} onClick={() => setDeleteTarget(alias)}><Trash2 size={15} /></button>
                        </div>
                      </header>
                      <p className="object-description">{alias.description || '未填写描述'}</p>
                      <div className="object-members">
                        {alias.members.map((member) => <code key={member} className="mono">{member}</code>)}
                      </div>
                      <footer>
                        <span>{alias.members.length} 个成员</span>
                        <Badge tone={alias.usedBy > 0 ? 'success' : 'neutral'}>{alias.usedBy > 0 ? `被 ${formatCount(alias.usedBy)} 条规则引用` : '尚未引用'}</Badge>
                      </footer>
                    </article>
                  );
                })}
              </div>
            )}
            <div className="fw-foot">
              <div className="fw-foot-note"><ShieldCheck size={14} /><span>对象新增、成员更新、描述修改和删除均走暂存 → 管理员应用 → 限时确认流程；不会直接写入运行配置。</span></div>
              <Link to="/firewall" className="btn btn-secondary btn-sm"><ShieldCheck size={14} /> 去规则页引用对象</Link>
            </div>
          </section>
        </>
      )}

      <Modal open={modalOpen} onClose={() => { if (!saving) setModalOpen(false); }} title={editing ? `编辑对象 ${editing.name}` : '新建防火墙对象'} subtitle="对象名称在规则中作为引用标识。创建后不可修改名称或类型；可随时更新描述与成员。" icon={<Boxes size={20} />} size="lg" closeDisabled={saving} footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={saving}>取消</button>
          <button type="submit" form="firewall-object-form" className="btn btn-primary" disabled={saving}>{saving ? <Spinner size={15} /> : editing ? <Pencil size={15} /> : <Plus size={15} />}{editing ? '暂存更新' : '暂存新建'}</button>
        </>
      }>
        <form id="firewall-object-form" className="form-stack" onSubmit={handleSubmit}>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">对象名称 <em>*</em></span>
              <input className="input mono" value={name} onChange={(event) => setName(event.target.value)} disabled={saving || Boolean(editing)} placeholder="例如 OFFICE_NETS" maxLength={40} data-autofocus />
              <span className="field-hint">字母开头，可含字母、数字、下划线、连字符和点；最多 40 字符</span>
            </label>
            <label className="field">
              <span className="field-label">对象类型 <em>*</em></span>
              <select className="select" value={type} onChange={(event) => setType(event.target.value as FirewallAliasType)} disabled={saving || Boolean(editing)}>
                {TYPE_ORDER.map((item) => <option key={item} value={item}>{TYPE_META[item].label}（{TYPE_META[item].vyos}）</option>)}
              </select>
              <span className="field-hint">类型映射到 VyOS 对应 group 节点，创建后不可更改</span>
            </label>
          </div>
          <label className="field">
            <span className="field-label">用途描述</span>
            <input className="input" value={description} onChange={(event) => setDescription(event.target.value)} placeholder="说明哪些规则或业务使用该对象" maxLength={80} disabled={saving} />
          </label>
          <label className="field">
            <span className="field-label">成员列表 <em>*</em></span>
            <textarea className="input mono object-members-input" rows={8} value={membersText} onChange={(event) => setMembersText(event.target.value)} placeholder={meta.placeholder} disabled={saving} spellCheck={false} />
            <span className="field-hint">{meta.hint} 每行一个成员，也可用逗号分隔；自动去重、校验并规范化。</span>
          </label>
          {editing && editing.usedBy > 0 && <Notice tone="warning" compact>该对象正被 {editing.usedBy} 条规则引用。删除成员或更换地址后，相关规则会在管理员应用并确认后按新成员集合生效。</Notice>}
          {formError && <Notice tone="danger">{formError}</Notice>}
          <Notice tone="info" compact>新建或更新对象本身不会改变过滤行为，直到某条规则引用它并由管理员应用确认。</Notice>
        </form>
      </Modal>

      <ConfirmDialog open={Boolean(deleteTarget)} title="暂存删除防火墙对象？" description={deleteTarget ? <>将删除 {TYPE_META[deleteTarget.type].label} <strong className="mono">{deleteTarget.name}</strong>（{deleteTarget.members.length} 个成员）。当前没有规则引用它。</> : undefined} confirmLabel="暂存删除" busy={deleting} onClose={() => { if (!deleting) setDeleteTarget(null); }} onConfirm={() => void handleDelete()} />
    </div>
  );
}
