import { useMemo, useState, type FormEvent } from 'react';
import { Laptop, Pencil, Plus, Power, RefreshCw, Trash2 } from 'lucide-react';
import { Badge, ConfirmDialog, EmptyState, ErrorState, LoadingState, Modal, Notice, Spinner, Switch } from './ui';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { formatDateTime } from '../lib/format';
import type {
  ClientData,
  ClientRecord,
  WolResult,
  WolTarget,
  WolTargetList,
  WolTargetPayload,
  WolTargetResponse,
  WolTargetWakeResult,
} from '../../shared/types';

interface WolForm {
  name: string;
  clientId: string;
  mac: string;
  host: string;
  broadcast: string;
  iface: string;
  note: string;
  enabled: boolean;
}

const EMPTY_FORM: WolForm = { name: '', clientId: '', mac: '', host: '', broadcast: '', iface: '', note: '', enabled: true };

const wakeText = (text: string): string => text
  .replace(/（演示模拟）/g, '')
  .replace(/^(?:演示模拟|模拟结果)：/, '')
  .replace(/，且演示结果不代表设备真实唤醒/, '');

const clientLabel = (client: ClientRecord): string => (client.name || client.hostname || client.ip || client.mac || client.id).trim();

export function WolTargetsPanel({
  allowed,
  onWoke,
  onWakeError,
}: {
  allowed: boolean;
  onWoke: (result: WolResult) => void;
  onWakeError: (message: string) => void;
}) {
  const toast = useToast();
  const { data, error, loading, refreshing, refetch } = useApi<WolTargetList>('/wol/targets');
  const targets = data?.targets ?? [];

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<WolTarget | null>(null);
  const [form, setForm] = useState<WolForm>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<WolTarget | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [wakeTarget, setWakeTarget] = useState<WolTarget | null>(null);
  const [waking, setWaking] = useState(false);
  const [wakingId, setWakingId] = useState<number | null>(null);

  const clientsApi = useApi<ClientData<ClientRecord>>('/clients', { enabled: modalOpen });
  const clients = useMemo(() => (clientsApi.data?.clients ?? []).filter((client) => Boolean(client.mac)), [clientsApi.data]);
  const bound = Boolean(form.clientId);
  const matchedClient = bound ? clients.find((client) => client.id === form.clientId) : undefined;
  const missingBinding = bound && !matchedClient;
  const hostLocked = Boolean(matchedClient?.ip);
  const hostValue = bound && hostLocked ? (matchedClient?.ip ?? '') : form.host;
  const macValue = matchedClient ? matchedClient.mac : form.mac;

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY_FORM);
    setFormError(null);
    setModalOpen(true);
    clientsApi.refetch();
  };

  const openEdit = (target: WolTarget) => {
    setEditing(target);
    setForm({
      name: target.name,
      clientId: target.clientId ?? '',
      mac: target.mac,
      host: target.host ?? '',
      broadcast: target.broadcast ?? '',
      iface: target.interface ?? '',
      note: target.note ?? '',
      enabled: target.enabled,
    });
    setFormError(null);
    setModalOpen(true);
    clientsApi.refetch();
  };

  const selectClient = (clientId: string) => {
    if (!clientId) {
      setForm((prev) => ({ ...prev, clientId: '' }));
      return;
    }
    const client = clients.find((item) => item.id === clientId);
    setForm((prev) => {
      const previous = prev.clientId ? clients.find((item) => item.id === prev.clientId) : undefined;
      const previousLabel = previous ? clientLabel(previous) : '';
      const shouldReplaceName = !prev.name.trim() || prev.name.trim() === previousLabel || prev.name.trim() === (editing?.clientName ?? '');
      return {
        ...prev,
        clientId,
        name: shouldReplaceName && client ? clientLabel(client) : prev.name,
        host: client ? (client.ip || '') : prev.host,
      };
    });
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!allowed || saving) return;
    const name = form.name.trim();
    if (!name && !bound) {
      setFormError('请填写设备名称。');
      return;
    }
    if (!bound && !form.mac.trim()) {
      setFormError('请填写网卡 MAC，或选择要绑定的已发现设备。');
      return;
    }
    const payload: WolTargetPayload = {
      name: name || undefined,
      mac: bound ? undefined : form.mac.trim(),
      host: form.host.trim() || undefined,
      broadcast: form.broadcast.trim() || undefined,
      interface: form.iface.trim() || undefined,
      note: form.note.trim() || undefined,
      clientId: form.clientId || undefined,
      enabled: form.enabled,
    };
    setSaving(true);
    setFormError(null);
    try {
      if (editing) {
        await api<WolTargetResponse>(`/wol/targets/${editing.id}`, { method: 'PUT', body: payload });
        toast.success(`已更新“${name || editing.name}”。`);
      } else {
        await api<WolTargetResponse>('/wol/targets', { method: 'POST', body: payload });
        toast.success(`已添加“${name || '唤醒设备'}”。`);
      }
      setModalOpen(false);
      setEditing(null);
      refetch();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const confirmWake = async () => {
    if (!wakeTarget || waking) return;
    const target = wakeTarget;
    setWaking(true);
    setWakingId(target.id);
    try {
      const response = await api<WolTargetWakeResult>(`/wol/targets/${target.id}/wake`, { method: 'POST' });
      onWoke(response.result);
    } catch (err) {
      onWakeError(errorMessage(err));
    } finally {
      setWaking(false);
      setWakingId(null);
      setWakeTarget(null);
      refetch();
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget || deleting) return;
    const target = deleteTarget;
    setDeleting(true);
    try {
      await api<{ ok: boolean }>(`/wol/targets/${target.id}`, { method: 'DELETE' });
      toast.success(`已删除“${target.name}”。`);
      setDeleteTarget(null);
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '删除失败');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <>
      <div className="diag-wol-targets-head">
        <div className="diag-wol-subhead">
          <h3>已保存的唤醒设备</h3>
          <span>绑定已发现设备或手动填写 MAC，保存后可一键唤醒并记录发送结果。</span>
        </div>
        <div className="diag-wol-actions">
          <button type="button" className="btn btn-secondary btn-sm" onClick={refetch} disabled={loading || refreshing}>
            <RefreshCw size={14} className={refreshing ? 'spin' : undefined} /> 刷新
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={openCreate} disabled={!allowed} title={!allowed ? '只读访客无法添加唤醒设备' : undefined}>
            <Plus size={15} /> 添加设备
          </button>
        </div>
      </div>

      {!allowed && <Notice tone="info" compact>只读访客可查看已保存的唤醒设备，无法添加、编辑、删除或发送魔术包。</Notice>}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}
      {error && data && <Notice tone="warning" compact>刷新唤醒设备列表失败：{error}</Notice>}
      {loading && !data && <LoadingState label="正在加载唤醒设备…" rows={2} />}
      {data && targets.length === 0 && (
        <EmptyState
          compact
          icon={Power}
          title="尚未保存唤醒设备"
          description={allowed ? '点击“添加设备”，从已发现设备中选择或手动填写 MAC，之后即可一键唤醒。' : '当前没有已保存的唤醒设备。'}
          action={allowed ? <button type="button" className="btn btn-primary btn-sm" onClick={openCreate}><Plus size={15} /> 添加设备</button> : undefined}
        />
      )}
      {targets.length > 0 && (
        <div className="diag-wol-grid">
          {targets.map((target) => (
            <article key={target.id} className={`diag-wol-card ${target.enabled ? '' : 'is-disabled'}`} data-wol-target={target.id}>
              <header className="diag-wol-card-head">
                <span className="diag-wol-card-icon"><Laptop size={17} /></span>
                <div className="diag-wol-card-title">
                  <h3>{target.name}</h3>
                  <span className="mono">{target.mac}</span>
                </div>
                {!target.enabled && (
                  <div className="diag-wol-card-badges">
                    <Badge tone="neutral">已停用</Badge>
                  </div>
                )}
              </header>
              {(target.clientId || target.host || target.broadcast || target.interface || target.note) && (
                <dl className="diag-wol-meta">
                  {target.clientId && <div><dt>绑定设备</dt><dd>{target.clientName || target.clientId}</dd></div>}
                  {target.host && <div><dt>IP / 主机名</dt><dd className="mono">{target.host}</dd></div>}
                  {target.broadcast && <div><dt>广播地址</dt><dd className="mono">{target.broadcast}:9</dd></div>}
                  {target.interface && <div><dt>接口（备注）</dt><dd className="mono">{target.interface}</dd></div>}
                  {target.note && <div><dt>备注</dt><dd>{target.note}</dd></div>}
                </dl>
              )}
              <div className="diag-wol-last">
                {target.lastWakeAt ? (
                  <>
                    <span className={`diag-wol-state-dot ${target.lastWakeOk ? 'is-ok' : 'is-fail'}`} aria-hidden="true" />
                    <span>{formatDateTime(target.lastWakeAt, true)}</span>
                    <Badge tone={target.lastWakeOk ? 'success' : 'danger'}>
                      {target.lastWakeOk ? (target.lastWakeSimulated ? '模拟发送' : '已发送') : '发送失败'}
                    </Badge>
                    {target.lastWakeOk && !target.lastWakeSimulated && target.lastWakeBytes !== null && (
                      <span className="mono">{target.lastWakeBytes} 字节</span>
                    )}
                  </>
                ) : (
                  <span>尚未唤醒</span>
                )}
              </div>
              {target.lastWakeSummary && <p className="diag-wol-summary" title={target.lastWakeSummary}>{wakeText(target.lastWakeSummary)}</p>}
              <footer className="diag-wol-card-actions">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={!allowed || !target.enabled || wakingId !== null}
                  title={!allowed ? '只读访客无法发送唤醒包' : !target.enabled ? '该设备已停用，请先编辑启用' : undefined}
                  onClick={() => setWakeTarget(target)}
                >
                  {wakingId === target.id ? <Spinner size={14} /> : <Power size={14} />} 唤醒
                </button>
                <span className="diag-wol-card-tools">
                  <button type="button" className="icon-btn" aria-label={`编辑唤醒设备 ${target.name}`} title={allowed ? '编辑设备' : '只读访客无法编辑'} disabled={!allowed} onClick={() => openEdit(target)}>
                    <Pencil size={15} />
                  </button>
                  <button type="button" className="icon-btn danger-hover" aria-label={`删除唤醒设备 ${target.name}`} title={allowed ? '删除设备' : '只读访客无法删除'} disabled={!allowed} onClick={() => setDeleteTarget(target)}>
                    <Trash2 size={15} />
                  </button>
                </span>
              </footer>
            </article>
          ))}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => { if (!saving) setModalOpen(false); }}
        title={editing ? '编辑唤醒设备' : '添加唤醒设备'}
        subtitle={editing ? `${editing.name} · ${editing.mac}` : '保存后可在网络诊断页一键唤醒；UDP 魔术包没有送达确认。'}
        icon={<Power size={19} />}
        size="lg"
        closeDisabled={saving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={saving}>取消</button>
            <button type="submit" form="wol-target-form" className="btn btn-primary" disabled={saving}>
              {saving ? <Spinner size={15} /> : editing ? <Pencil size={15} /> : <Plus size={15} />}
              {editing ? '保存修改' : '保存设备'}
            </button>
          </>
        }
      >
        <form id="wol-target-form" className="form-stack" onSubmit={(event) => void submit(event)}>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">绑定已发现设备（可选）</span>
              <select className="select" value={form.clientId} onChange={(event) => selectClient(event.target.value)} disabled={saving} aria-label="绑定已发现设备">
                <option value="">不绑定，手动填写 MAC</option>
                {missingBinding && (
                  <option value={form.clientId}>{`${editing?.clientName || '已绑定设备'} · ${editing?.mac || form.mac}（当前未发现，保留已保存快照）`}</option>
                )}
                {clients.map((client) => (
                  <option key={client.id} value={client.id}>{`${clientLabel(client)} · ${client.mac}${client.ip ? ` · ${client.ip}` : ''}`}</option>
                ))}
              </select>
              <span className="field-hint">
                {clientsApi.loading
                  ? '正在读取已发现设备…'
                  : clientsApi.error
                    ? '无法读取已发现设备列表，可手动填写 MAC。'
                    : clients.length === 0
                      ? '未发现可绑定设备，可手动填写 MAC。'
                      : missingBinding
                        ? '已绑定设备当前不在发现列表中；若仍不可见，保存时保留已保存的名称/MAC 快照。'
                        : bound
                          ? '绑定后由服务端按设备发现结果写入 MAC、IP 与名称。'
                          : '从租约/邻居表选择设备，避免手动输入 MAC 出错。'}
              </span>
            </label>
            <label className="field">
              <span className="field-label">设备名称 {!bound && <em>*</em>}</span>
              <input className="input" value={form.name} onChange={(event) => setForm((prev) => ({ ...prev, name: event.target.value }))} placeholder="例如 书房台式机" maxLength={64} disabled={saving} data-autofocus aria-label="设备名称" />
              <span className="field-hint">最多 64 个字符，用于在设备列表中识别。</span>
            </label>
          </div>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">目标网卡 MAC {!bound && <em>*</em>}</span>
              <input className="input mono" value={macValue} onChange={(event) => setForm((prev) => ({ ...prev, mac: event.target.value }))} placeholder="A8:60:B6:1C:4E:21" maxLength={32} spellCheck={false} disabled={saving || bound} readOnly={bound} aria-label="设备 MAC 地址" />
              <span className="field-hint">{bound ? '由绑定设备提供；选择“不绑定”后可手动修改。' : '支持冒号、连字符、点或空格分隔，保存时规范化为大写冒号格式。'}</span>
            </label>
            <label className="field">
              <span className="field-label">IP / 主机名（可选）</span>
              <input className="input mono" value={hostValue} onChange={(event) => setForm((prev) => ({ ...prev, host: event.target.value }))} placeholder="例如 192.168.1.20 或 nas.lan" maxLength={253} spellCheck={false} disabled={saving || (bound && hostLocked)} aria-label="设备 IP 或主机名" />
              <span className="field-hint">仅作记录与展示，不参与魔术包发送。</span>
            </label>
          </div>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">定向广播地址（可选）</span>
              <input className="input mono" value={form.broadcast} onChange={(event) => setForm((prev) => ({ ...prev, broadcast: event.target.value }))} placeholder="留空使用 255.255.255.255" maxLength={45} spellCheck={false} disabled={saving} aria-label="定向广播地址" />
              <span className="field-hint">跨网段时填写如 10.10.10.255 的 IPv4 定向广播地址。</span>
            </label>
            <label className="field">
              <span className="field-label">网络接口（可选）</span>
              <input className="input mono" value={form.iface} onChange={(event) => setForm((prev) => ({ ...prev, iface: event.target.value }))} placeholder="例如 br0" maxLength={32} spellCheck={false} disabled={saving} aria-label="网络接口" />
              <span className="field-hint">仅作备注；实际发送路径由主机路由表决定。</span>
            </label>
          </div>
          <label className="field">
            <span className="field-label">备注（可选）</span>
            <input className="input" value={form.note} onChange={(event) => setForm((prev) => ({ ...prev, note: event.target.value }))} placeholder="例如 书房主机，夜间休眠" maxLength={200} disabled={saving} aria-label="设备备注" />
          </label>
          <div className="diag-wol-enabled">
            <Switch checked={form.enabled} onChange={(next) => setForm((prev) => ({ ...prev, enabled: next }))} disabled={saving} label="启用唤醒" />
            <div><strong>启用唤醒</strong><span>停用后保留设备记录，但拒绝发送魔术包。</span></div>
          </div>
          {formError && <Notice tone="danger">{formError}</Notice>}
          <Notice tone="info" compact>绑定设备时，后端会按当前设备发现结果写入 MAC、IP 与名称快照；手动模式请核对 MAC。</Notice>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(wakeTarget)}
        title="发送唤醒魔术包？"
        description={wakeTarget ? (
          <>将向 <strong>{wakeTarget.name}</strong>（<code className="mono">{wakeTarget.mac}</code>）的广播地址 <code className="mono">{wakeTarget.broadcast || '255.255.255.255'}:9</code> 发送魔术包。UDP 无送达确认，发送成功不代表设备一定开机。</>
        ) : undefined}
        confirmLabel="发送唤醒"
        cancelLabel="取消"
        tone="primary"
        busy={waking}
        onClose={() => { if (!waking) setWakeTarget(null); }}
        onConfirm={() => void confirmWake()}
      />
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="删除唤醒设备？"
        description={deleteTarget ? (
          <>将删除 <strong>{deleteTarget.name}</strong>（<code className="mono">{deleteTarget.mac}</code>）的已保存记录，不会更改目标设备。</>
        ) : undefined}
        confirmLabel="删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void confirmDelete()}
      />
    </>
  );
}
