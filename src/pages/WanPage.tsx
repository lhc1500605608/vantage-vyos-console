import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Clock3,
  Info,
  KeyRound,
  LockKeyhole,
  Pencil,
  Plus,
  RadioTower,
  RefreshCw,
  Route,
  Ruler,
  Trash2,
} from 'lucide-react';
import { Badge, EmptyState, ErrorState, LoadingState, Modal, Notice, PageHeader, Spinner, Switch } from '../components/ui';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { errorMessage } from '../api';
import { useDocumentTitle } from '../components/AppShell';
import { formatBits, formatBytes, formatCount, formatDateTime } from '../lib/format';
import type { InterfaceInfo, SecretListResult, WanBalanceRule, WanData, WanLoadBalancing, WanRuntime, WanSession, WanSessionCreateDraft, WanSessionEditDraft, WanSummary, WanVersionProfile } from '../../shared/types';
import '../styles/wan.css';

const HEALTH_META: Record<string, { label: string; tone: string }> = {
  connected: { label: '已连接', tone: 'success' },
  dialing_or_down: { label: '拨号中或未连通', tone: 'warning' },
  disconnected: { label: '未连接', tone: 'danger' },
  disabled: { label: '已禁用', tone: 'neutral' },
  unknown: { label: '未知', tone: 'info' },
};

const UNKNOWN_HEALTH = { label: '未知', tone: 'info' };

function bytesText(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '未采集' : formatBytes(value);
}

function bitsText(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '未采集' : formatBits(value);
}

function countText(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '未采集' : formatCount(value);
}

function dialModeText(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return '常在线';
  if (seconds === 0) return '按需拨号 · 无空闲超时';
  return `按需拨号 · 空闲 ${seconds} 秒`;
}

function ipv6Text(enabled: boolean | null | undefined): string {
  if (enabled === null || enabled === undefined) return '未配置';
  return enabled ? '已启用' : '已禁用';
}

function defaultRouteText(defaultRoute: string | null | undefined): string {
  if (defaultRoute === null || defaultRoute === undefined || defaultRoute === '') return '未配置';
  if (defaultRoute === 'auto') return '自动安装';
  if (defaultRoute === 'none') return '不安装';
  return defaultRoute;
}

function splitAddresses(addresses: string[] | null | undefined): { v4: string[]; v6: string[] } {
  const v4: string[] = [];
  const v6: string[] = [];
  for (const address of addresses ?? []) {
    if (!address) continue;
    if (address.includes(':')) v6.push(address);
    else v4.push(address);
  }
  return { v4, v6 };
}

function noticeTone(notice: string): 'info' | 'warning' {
  return /未采集|不可用|无法|失败/.test(notice) ? 'warning' : 'info';
}

function WanOverview({ summary, demoUnmodeled }: { summary: WanSummary; demoUnmodeled: boolean }) {
  const v4 = summary.defaultEgressInterfaces ?? [];
  const v6 = summary.defaultEgressV6 ?? [];
  const value = (count: number) => (demoUnmodeled ? '—' : formatCount(count));
  const egressChips = (devices: string[]) => (
    <div className="wan-chips">
      {devices.map((device) => <code key={device} className="mono wan-chip">{device}</code>)}
    </div>
  );

  return (
    <section className="wan-overview" aria-label="WAN 概览">
      <div className="wan-kpis">
        <div className="wan-kpi">
          <span>总会话</span>
          <strong>{value(summary.total)}</strong>
          <em>{demoUnmodeled ? '未模拟' : `${summary.enabled} 个已启用`}</em>
        </div>
        <div className="wan-kpi">
          <span>已连接</span>
          <strong>{value(summary.connected)}</strong>
          <em>{demoUnmodeled ? '未模拟' : '健康状态为已连接'}</em>
        </div>
        <div className="wan-kpi">
          <span>未连接</span>
          <strong>{value(summary.disconnected)}</strong>
          <em>{demoUnmodeled ? '未模拟' : '含拨号中或未连通'}</em>
        </div>
        <div className="wan-kpi">
          <span>多 WAN</span>
          <strong className="wan-kpi-word">{demoUnmodeled ? '—' : summary.multiWan ? '是' : '否'}</strong>
          <em>{demoUnmodeled ? '未模拟' : summary.multiWan ? '已识别多出口' : '未识别多出口'}</em>
        </div>
      </div>
      <div className="wan-egress">
        <div className="wan-egress-row">
          <span className="wan-egress-label">IPv4 默认出口</span>
          {demoUnmodeled
            ? <span className="wan-chip-empty">未模拟</span>
            : v4.length > 0 ? egressChips(v4) : <span className="wan-chip-empty">未观测到默认出口</span>}
        </div>
        <div className="wan-egress-row">
          <span className="wan-egress-label">IPv6 默认出口</span>
          {demoUnmodeled
            ? <span className="wan-chip-empty">未模拟</span>
            : v6.length > 0 ? egressChips(v6) : <span className="wan-chip-empty">未观测到默认出口</span>}
        </div>
        <div className="wan-egress-note">
          <span>运行态：{demoUnmodeled ? '未模拟' : summary.runtimeAvailable ? '已采集' : '未采集'}</span>
          <span>默认出口取自内核路由表；多 WAN 按启用会话数与默认出口判定。</span>
        </div>
      </div>
    </section>
  );
}

function WanRuntimeBlock({ name, runtime }: { name: string; runtime: WanRuntime | null | undefined }) {
  const available = Boolean(runtime?.available);
  const { v4, v6 } = splitAddresses(runtime?.addresses);
  const linkBits: string[] = [];
  if (available && runtime) {
    if (runtime.up !== null && runtime.up !== undefined) linkBits.push(runtime.up ? 'UP' : 'DOWN');
    if (runtime.operState) linkBits.push(`operState ${runtime.operState}`);
    if (runtime.carrier !== null && runtime.carrier !== undefined) linkBits.push(runtime.carrier ? '载波正常' : '无载波');
    if (runtime.lowerUp !== null && runtime.lowerUp !== undefined) linkBits.push(runtime.lowerUp ? '下层 UP' : '下层 DOWN');
  }

  return (
    <section className="wan-runtime" aria-label={`${name} 运行态`} data-wan-runtime={available ? 'available' : 'unavailable'}>
      <div className="wan-runtime-head">
        <h4><Activity size={13} aria-hidden="true" />接口运行态</h4>
        {available
          ? <span className="wan-link-bits">{linkBits.length > 0 ? linkBits.join(' · ') : '链路状态未采集'}</span>
          : <Badge tone="neutral">未采集</Badge>}
      </div>
      {!available ? (
        <p className="wan-runtime-empty">
          未采集到该接口的运行态。
        </p>
      ) : (
        <>
          <div className="wan-addr-rows">
            <div>
              <span>动态 IPv4</span>
              {v4.length > 0
                ? <div className="wan-chips">{v4.map((address) => <code key={address} className="mono wan-chip">{address}</code>)}</div>
                : <em>未获取到地址</em>}
            </div>
            <div>
              <span>动态 IPv6</span>
              {v6.length > 0
                ? <div className="wan-chips">{v6.map((address) => <code key={address} className="mono wan-chip">{address}</code>)}</div>
                : <em>未获取到地址</em>}
            </div>
          </div>
          <dl className="wan-metrics">
            <div><dt><ArrowDown size={12} aria-hidden="true" />实时接收</dt><dd className="mono">{bitsText(runtime?.rxBps)}</dd></div>
            <div><dt><ArrowUp size={12} aria-hidden="true" />实时发送</dt><dd className="mono">{bitsText(runtime?.txBps)}</dd></div>
            <div><dt><ArrowDown size={12} aria-hidden="true" />累计接收</dt><dd className="mono">{bytesText(runtime?.rxBytes)}</dd></div>
            <div><dt><ArrowUp size={12} aria-hidden="true" />累计发送</dt><dd className="mono">{bytesText(runtime?.txBytes)}</dd></div>
          </dl>
          <dl className="wan-errors">
            <div><dt>接收错误</dt><dd className="mono">{countText(runtime?.rxErrors)}</dd></div>
            <div><dt>发送错误</dt><dd className="mono">{countText(runtime?.txErrors)}</dd></div>
            <div><dt>接收丢包</dt><dd className="mono">{countText(runtime?.rxDrops)}</dd></div>
            <div><dt>发送丢包</dt><dd className="mono">{countText(runtime?.txDrops)}</dd></div>
          </dl>
        </>
      )}
    </section>
  );
}

function WanSessionCreateModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const changes = useChanges();
  const toast = useToast();
  const interfaces = useApi<InterfaceInfo[]>(open ? '/interfaces' : null);
  const secrets = useApi<SecretListResult>(open ? '/admin/secrets' : null);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [sourceInterface, setSourceInterface] = useState('');
  const [usernameSecret, setUsernameSecret] = useState('');
  const [passwordSecret, setPasswordSecret] = useState('');
  const [mtuText, setMtuText] = useState('');
  const [mruText, setMruText] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setName('');
    setDescription('');
    setSourceInterface('');
    setUsernameSecret('');
    setPasswordSecret('');
    setMtuText('');
    setMruText('');
    setFormError(null);
  }, [open]);

  const sourceOptions = (interfaces.data ?? []).filter((item) => item.name && !item.name.startsWith('pppoe'));
  const secretOptions = secrets.data?.secrets ?? [];
  const vaultAvailable = Boolean(secrets.data?.available);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (saving) return;
    const normalizedName = name.trim();
    if (!/^pppoe[0-9]{1,4}$/.test(normalizedName)) {
      setFormError('接口名须为 pppoe 加 1–4 位数字，例如 pppoe2。');
      return;
    }
    if (!sourceInterface) {
      setFormError('请选择非 PPPoE 的源接口。');
      return;
    }
    const secretPattern = /^[a-z][a-z0-9_]{1,63}$/;
    if (!secretPattern.test(usernameSecret) || !secretPattern.test(passwordSecret)) {
      setFormError('请选择用户名和密码的 Vault 密钥。');
      return;
    }
    if (usernameSecret === passwordSecret) {
      setFormError('用户名与密码须使用不同密钥。');
      return;
    }
    const parseOptional = (raw: string): number | null | 'invalid' => {
      const value = raw.trim();
      if (value === '') return null;
      if (!/^[0-9]+$/.test(value)) return 'invalid';
      const num = Number(value);
      if (!Number.isInteger(num) || num < 576 || num > 9000) return 'invalid';
      return num;
    };
    const mtu = parseOptional(mtuText);
    const mru = parseOptional(mruText);
    if (mtu === 'invalid' || mru === 'invalid') {
      setFormError('MTU/MRU 可选，填写时须为 576–9000 的整数。');
      return;
    }
    if (mtu !== null && mru !== null && mru > mtu) {
      setFormError('MRU 不得大于 MTU。');
      return;
    }
    const payload: WanSessionCreateDraft = { name: normalizedName, description: description.trim(), sourceInterface, usernameSecret, passwordSecret };
    if (mtu !== null) payload.mtu = mtu;
    if (mru !== null) payload.mru = mru;
    setSaving(true);
    setFormError(null);
    try {
      const change = await changes.stage({ type: 'pppoe.session.create', payload });
      toast.info(`“${change.title}”已暂存为禁用会话，请在变更中心应用并确认。`, '已加入变更队列');
      onClose();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => { if (!saving) onClose(); }}
      title="新建 PPPoE 会话（禁用状态）"
      subtitle="仅管理员可用；只保存 Vault 密钥引用，不接收明文凭据。"
      icon={<Plus size={20} />}
      closeDisabled={saving}
      footer={(
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button>
          <button type="submit" form="wan-create-session-form" className="btn btn-primary" disabled={saving || !vaultAvailable || secretOptions.length < 2}>
            {saving ? <Spinner size={15} /> : <Plus size={15} />}
            {saving ? '正在暂存…' : '暂存禁用会话'}
          </button>
        </>
      )}
    >
      <form id="wan-create-session-form" className="form-stack wan-edit-form" noValidate onSubmit={(event) => void handleSubmit(event)}>
        <Notice tone="info" compact title="Vault 密钥引用">
          请先在 <a href="/secrets">密钥库</a> 为用户名和密码分别创建密钥，再在此选择。新会话默认禁用，启用需另行确认。
        </Notice>
        {secrets.error && <Notice tone="danger" compact>读取 Vault 密钥列表失败：{secrets.error}</Notice>}
        {!secrets.loading && secrets.data && !vaultAvailable && <Notice tone="warning" compact>Vault 当前不可用，无法创建会话。</Notice>}
        {!secrets.loading && vaultAvailable && secretOptions.length < 2 && <Notice tone="warning" compact>密钥库至少需要两项密钥（用户名、密码各一项）。</Notice>}
        <div className="form-grid form-grid-3">
          <label className="field">
            <span className="field-label">会话接口 <em>*</em></span>
            <input className="input mono" value={name} onChange={(event) => setName(event.target.value)} placeholder="例如 pppoe2" maxLength={9} spellCheck={false} autoComplete="off" data-autofocus disabled={saving} />
            <span className="field-hint">pppoe + 1–4 位数字，且未被占用。</span>
          </label>
          <label className="field">
            <span className="field-label">源接口 <em>*</em></span>
            <select className="select mono" value={sourceInterface} onChange={(event) => setSourceInterface(event.target.value)} disabled={saving || interfaces.loading}>
              <option value="">{interfaces.loading ? '正在读取接口…' : '请选择源接口'}</option>
              {sourceOptions.map((item) => <option key={item.name} value={item.name}>{item.name}{item.description ? ` · ${item.description}` : ''}</option>)}
            </select>
            <span className="field-hint">不能选择 PPPoE 接口。</span>
          </label>
          <label className="field">
            <span className="field-label">说明 <em>可选</em></span>
            <input className="input" value={description} onChange={(event) => setDescription(event.target.value)} placeholder="例如：备用移动宽带" maxLength={60} disabled={saving} />
            <span className="field-hint">最多 60 个字符。</span>
          </label>
        </div>
        <div className="form-grid">
          <label className="field">
            <span className="field-label"><KeyRound size={13} aria-hidden="true" /> 用户名 Vault 密钥 <em>*</em></span>
            <select className="select mono" value={usernameSecret} onChange={(event) => setUsernameSecret(event.target.value)} disabled={saving || !vaultAvailable}>
              <option value="">请选择密钥引用</option>
              {secretOptions.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}
            </select>
            <span className="field-hint">保存密钥名称，不保存用户名值。</span>
          </label>
          <label className="field">
            <span className="field-label"><KeyRound size={13} aria-hidden="true" /> 密码 Vault 密钥 <em>*</em></span>
            <select className="select mono" value={passwordSecret} onChange={(event) => setPasswordSecret(event.target.value)} disabled={saving || !vaultAvailable}>
              <option value="">请选择密钥引用</option>
              {secretOptions.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}
            </select>
            <span className="field-hint">须与用户名密钥不同。</span>
          </label>
        </div>
        <div className="form-grid">
          <label className="field">
            <span className="field-label">MTU <em>可选</em></span>
            <input className="input mono" type="number" inputMode="numeric" min={576} max={9000} step={1} value={mtuText} onChange={(event) => setMtuText(event.target.value)} placeholder="留空使用 VyOS 默认（常见 1492）" disabled={saving} />
          </label>
          <label className="field">
            <span className="field-label">MRU <em>可选</em></span>
            <input className="input mono" type="number" inputMode="numeric" min={576} max={9000} step={1} value={mruText} onChange={(event) => setMruText(event.target.value)} placeholder="留空使用 VyOS 默认" disabled={saving} />
            <span className="field-hint">范围 576–9000；MRU 不得大于 MTU。</span>
          </label>
        </div>
        <div className="wan-edit-preserve" role="note">
          <LockKeyhole size={14} aria-hidden="true" />
          <span>默认路由、按需拨号、IPv6、负载均衡和认证替换不在此配置。</span>
        </div>
        {formError && <Notice tone="danger" compact>{formError}</Notice>}
      </form>
    </Modal>
  );
}

function WanMtuMruModal({ session, onClose }: { session: WanSession | null; onClose: () => void }) {
  const changes = useChanges(); const toast = useToast();
  const [mtuText, setMtuText] = useState(''); const [mruText, setMruText] = useState(''); const [saving, setSaving] = useState(false); const [formError, setFormError] = useState<string | null>(null);
  useEffect(() => { if (!session) return; setMtuText(session.mtu == null ? '' : String(session.mtu)); setMruText(session.mru == null ? '' : String(session.mru)); setFormError(null); }, [session]);
  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault(); if (!session || saving) return;
    if (session.enabled) { setFormError('请先禁用该会话并确认。'); return; }
    if (!/^[0-9]+$/.test(mtuText.trim()) || !/^[0-9]+$/.test(mruText.trim())) { setFormError('MTU 与 MRU 须填写整数。'); return; }
    const mtu = Number(mtuText.trim()); const mru = Number(mruText.trim());
    if (mtu < 576 || mtu > 9000 || mru < 576 || mru > 9000) { setFormError('MTU 与 MRU 须在 576–9000 之间。'); return; }
    if (mru > mtu) { setFormError('MRU 不得大于 MTU。'); return; }
    if (mtu === session.mtu && mru === session.mru) { setFormError('MTU/MRU 未发生变化。'); return; }
    setSaving(true); setFormError(null);
    try { const change = await changes.stage({ type: 'pppoe.mtu.set', payload: { name: session.name, mtu, mru } }); toast.info(`“${change.title}”已暂存，重新启用或重拨后生效。`, '已加入变更队列'); onClose(); }
    catch (err) { setFormError(errorMessage(err)); } finally { setSaving(false); }
  };
  return (
    <Modal open={Boolean(session)} onClose={() => { if (!saving) onClose(); }} title={session ? `成对调整 MTU/MRU ${session.name}` : '成对调整 MTU/MRU'} subtitle="仅已禁用会话可用；MTU 与 MRU 同时写入。" icon={<Ruler size={20} />} closeDisabled={saving}
      footer={<><button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button><button type="submit" form="wan-mtu-mru-form" className="btn btn-primary" disabled={saving || Boolean(session?.enabled)}>{saving ? <Spinner size={15} /> : <Ruler size={15} />}{saving ? '正在暂存…' : '暂存成对变更'}</button></>}>
      <form id="wan-mtu-mru-form" className="form-stack wan-edit-form" noValidate onSubmit={(event) => void handleSubmit(event)}>
        <Notice tone="warning" compact title="仅维护窗口使用">仅支持已禁用会话，MTU/MRU 同时写入；重新启用会重新拨号，可能中断该线路，确认超时自动回滚。</Notice>
        <div className="form-grid">
          <label className="field"><span className="field-label">MTU <em>*</em></span><input className="input mono" type="number" min={576} max={9000} step={1} value={mtuText} onChange={(e) => setMtuText(e.target.value)} disabled={saving || Boolean(session?.enabled)} data-autofocus /></label>
          <label className="field"><span className="field-label">MRU <em>*</em></span><input className="input mono" type="number" min={576} max={9000} step={1} value={mruText} onChange={(e) => setMruText(e.target.value)} disabled={saving || Boolean(session?.enabled)} /></label>
        </div>
        <div className="wan-edit-preserve"><LockKeyhole size={14} aria-hidden="true" /><span>仅修改 {session?.name} 的 MTU/MRU，其它配置保持不变。</span></div>
        {session?.enabled && <Notice tone="danger" compact>该会话已启用，请先禁用并确认。</Notice>}
        {formError && <Notice tone="danger" compact>{formError}</Notice>}
      </form>
    </Modal>
  );
}

function WanAuthReplaceModal({ session, onClose }: { session: WanSession | null; onClose: () => void }) {
  const changes = useChanges(); const toast = useToast();
  const secrets = useApi<SecretListResult>(session ? '/admin/secrets' : null);
  const [userRef, setUserRef] = useState(''); const [passRef, setPassRef] = useState(''); const [saving, setSaving] = useState(false); const [formError, setFormError] = useState<string | null>(null);
  useEffect(() => { setUserRef(''); setPassRef(''); setFormError(null); }, [session]);
  const options = secrets.data?.secrets ?? []; const available = Boolean(secrets.data?.available);
  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault(); if (!session || saving) return;
    if (session.enabled) { setFormError('请先禁用该会话并确认。'); return; }
    const pattern = /^[a-z][a-z0-9_]{1,63}$/;
    if (!pattern.test(userRef) || !pattern.test(passRef) || userRef === passRef) { setFormError('请选择两个不同的 Vault 密钥，分别用于用户名和密码。'); return; }
    setSaving(true); setFormError(null);
    try {
      const change = await changes.stage({ type: 'pppoe.authentication.set', payload: { name: session.name, usernameSecret: userRef, passwordSecret: passRef } });
      toast.info(`“${change.title}”已暂存，请在变更中心应用并确认。`, '已加入变更队列'); onClose();
    } catch (err) { setFormError(errorMessage(err)); } finally { setSaving(false); }
  };
  return (
    <Modal open={Boolean(session)} onClose={() => { if (!saving) onClose(); }} title={session ? `更换 PPPoE 认证引用 ${session.name}` : '更换 PPPoE 认证引用'} subtitle="仅已禁用会话可用；只保存两项 Vault 密钥引用。" icon={<KeyRound size={20} />} closeDisabled={saving}
      footer={<><button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button><button type="submit" form="wan-auth-replace-form" className="btn btn-primary" disabled={saving || !available || options.length < 2 || Boolean(session?.enabled)}>{saving ? <Spinner size={15} /> : <KeyRound size={15} />}{saving ? '正在暂存…' : '暂存引用替换'}</button></>}>
      <form id="wan-auth-replace-form" className="form-stack wan-edit-form" noValidate onSubmit={(event) => void handleSubmit(event)}>
        <Notice tone="warning" compact title="认证替换影响">仅已禁用会话可用；新凭据在启用或重连后生效。只保存 Vault 引用，历史快照可能保留旧配置。</Notice>
        {secrets.error && <Notice tone="danger" compact>读取 Vault 密钥失败：{secrets.error}</Notice>}
        {!secrets.loading && !available && <Notice tone="warning" compact>Vault 当前不可用。</Notice>}
        {!secrets.loading && available && options.length < 2 && <Notice tone="warning" compact>密钥库至少需要两项密钥。</Notice>}
        <div className="wan-edit-preserve"><LockKeyhole size={14} aria-hidden="true" /><span>仅替换认证引用，不改 MTU/MRU、IPv6 或路由。</span></div>
        <div className="form-grid">
          <label className="field"><span className="field-label"><KeyRound size={13} aria-hidden="true" /> 新用户名 Vault 密钥 <em>*</em></span><select className="select mono" value={userRef} onChange={(e) => setUserRef(e.target.value)} disabled={saving || !available || Boolean(session?.enabled)}><option value="">请选择密钥引用</option>{options.map((o) => <option key={o.name} value={o.name}>{o.name}</option>)}</select></label>
          <label className="field"><span className="field-label"><KeyRound size={13} aria-hidden="true" /> 新密码 Vault 密钥 <em>*</em></span><select className="select mono" value={passRef} onChange={(e) => setPassRef(e.target.value)} disabled={saving || !available || Boolean(session?.enabled)}><option value="">请选择密钥引用</option>{options.map((o) => <option key={o.name} value={o.name}>{o.name}</option>)}</select></label>
        </div>
        {session?.enabled && <Notice tone="danger" compact>该会话已启用，请先禁用并确认。</Notice>}
        {formError && <Notice tone="danger" compact>{formError}</Notice>}
      </form>
    </Modal>
  );
}

function WanSessionDeleteModal({ session, onClose }: { session: WanSession | null; onClose: () => void }) {
  const changes = useChanges();
  const toast = useToast();
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  useEffect(() => { setFormError(null); }, [session]);
  const handleDelete = async (event: FormEvent) => {
    event.preventDefault();
    if (!session || saving || session.enabled) return;
    setSaving(true); setFormError(null);
    try {
      const change = await changes.stage({ type: 'pppoe.session.delete', payload: { name: session.name } });
      toast.info(`“${change.title}”已暂存，请在变更中心应用并确认。`, '已加入变更队列');
      onClose();
    } catch (err) { setFormError(errorMessage(err)); } finally { setSaving(false); }
  };
  return (
    <Modal open={Boolean(session)} onClose={() => { if (!saving) onClose(); }} title={session ? `删除 PPPoE 会话 ${session.name}` : '删除 PPPoE 会话'} subtitle="仅已禁用会话可删除。" icon={<Trash2 size={20} />} closeDisabled={saving}
      footer={<><button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button><button type="submit" form="wan-delete-session-form" className="btn btn-danger" disabled={saving || !session || session.enabled}>{saving ? <Spinner size={15} /> : <Trash2 size={15} />}{saving ? '正在暂存…' : '暂存删除'}</button></>}>
      <form id="wan-delete-session-form" className="form-stack" onSubmit={(event) => void handleDelete(event)}>
        <Notice tone="warning" compact title="删除整段会话配置">将删除 <code>interfaces pppoe {session?.name}</code> 的全部配置（认证、MTU/MRU、IPv6 等），不影响源接口、其它会话或防火墙。应用后生效，确认超时自动回滚。</Notice>
        <div className="wan-edit-preserve"><LockKeyhole size={14} aria-hidden="true" /><span>历史快照可能仍保留认证信息。</span></div>
        {session?.enabled && <Notice tone="danger" compact>该会话已启用，请先禁用并确认。</Notice>}
        {formError && <Notice tone="danger" compact>{formError}</Notice>}
      </form>
    </Modal>
  );
}

function WanSessionEditModal({ session, onClose }: { session: WanSession | null; onClose: () => void }) {
  const changes = useChanges();
  const toast = useToast();
  const [description, setDescription] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [mtuText, setMtuText] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    if (!session) return;
    setDescription(session.description ?? '');
    setEnabled(session.enabled);
    setMtuText(session.mtu === null || session.mtu === undefined ? '' : String(session.mtu));
    setFormError(null);
  }, [session]);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!session || saving) return;
    const nextDescription = description.trim();
    const rawMtu = mtuText.trim();
    if (nextDescription.length > 60) {
      setFormError('会话说明不能超过 60 个字符。');
      return;
    }
    if (rawMtu !== '' && !/^[0-9]+$/.test(rawMtu)) {
      setFormError('MTU 须为 576–9000 的整数，或留空使用默认值。');
      return;
    }
    const nextMtu = rawMtu === '' ? null : Number(rawMtu);
    if (nextMtu !== null && (!Number.isInteger(nextMtu) || nextMtu < 576 || nextMtu > 9000)) {
      setFormError('MTU 须在 576–9000 之间，留空恢复默认值。');
      return;
    }
    const previousMtu = session.mtu === null || session.mtu === undefined ? null : session.mtu;
    if (session.enabled && enabled && nextMtu !== previousMtu) {
      setFormError('已启用会话禁止在线修改 MTU，请先禁用。');
      return;
    }
    if (nextDescription === (session.description ?? '').trim() && nextMtu === previousMtu && enabled === session.enabled) {
      setFormError('没有可暂存的修改。');
      return;
    }
    const payload: WanSessionEditDraft = { name: session.name, description: nextDescription, enabled, mtu: nextMtu };
    setSaving(true);
    setFormError(null);
    try {
      const change = await changes.stage({ type: 'pppoe.session.edit', payload });
      toast.info(`“${change.title}”已暂存，请在变更中心应用并确认，超时自动回滚。`, '已加入变更队列');
      onClose();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={Boolean(session)}
      onClose={() => { if (!saving) onClose(); }}
      title={session ? `编辑 PPPoE 会话 ${session.name}` : '编辑 PPPoE 会话'}
      subtitle="仅修改说明、MTU 与启用状态；不涉及认证凭据。"
      icon={<Pencil size={20} />}
      closeDisabled={saving}
      footer={(
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button>
          <button type="submit" form="wan-session-edit-form" className="btn btn-primary" disabled={saving || !session}>
            {saving ? <Spinner size={15} /> : <Pencil size={15} />}
            {saving ? '正在暂存…' : '暂存变更'}
          </button>
        </>
      )}
    >
      <form id="wan-session-edit-form" className="form-stack wan-edit-form" noValidate onSubmit={(event) => void handleSubmit(event)}>
        <Notice tone="warning" compact title="写入影响">
          启停会话或修改 MTU 可能重建接口并中断流量。暂存后须在变更中心应用并确认，超时自动回滚。
        </Notice>
        <label className="field">
          <span className="field-label">会话接口</span>
          <input className="input mono" value={session?.name ?? ''} readOnly disabled aria-label="不可更改的 PPPoE 接口名" />
          <span className="field-hint">接口名不可修改。</span>
        </label>
        <label className="field">
          <span className="field-label">说明 <em>可选</em></span>
          <input className="input" value={description} onChange={(event) => setDescription(event.target.value)} placeholder="例如：电信主用宽带（办公出口）" maxLength={60} data-autofocus disabled={saving} />
          <span className="field-hint">最多 60 个字符；留空则不设置说明。</span>
        </label>
        <label className="field">
          <span className="field-label">MTU <em>可选</em></span>
          <input className="input mono" type="number" inputMode="numeric" min={576} max={9000} step={1} value={mtuText} readOnly placeholder="使用 MTU/MRU 专用入口" disabled />
          <span className="field-hint">此处不修改 MTU/MRU（当前 MTU {session?.mtu ?? '未配置'} / MRU {session?.mru ?? '未显式配置'}）；成对修改请先禁用会话，再使用卡片上的“MTU/MRU”。</span>
        </label>
        <div className="wan-edit-switch-row">
          <div>
            <span className="field-label">启用会话</span>
            <span className="field-hint">{enabled ? '保存后启用，拨号模式按既有配置。' : '保存后禁用，不删除会话或认证配置。'}</span>
          </div>
          <Switch checked={enabled} onChange={setEnabled} disabled={saving} label={`启用 PPPoE 会话 ${session?.name ?? ''}`} />
        </div>
        <div className="wan-edit-preserve" role="note">
          <LockKeyhole size={14} aria-hidden="true" />
          <span>认证、源接口、默认路由、拨号模式、IPv6、地址与负载均衡配置保持不变。</span>
        </div>
        {formError && <Notice tone="danger" compact>{formError}</Notice>}
      </form>
    </Modal>
  );
}

function WanSessionCard({ session, onEdit, onDelete, onReplaceAuth, onMtuMru }: { session: WanSession; onEdit?: (session: WanSession) => void; onDelete?: (session: WanSession) => void; onReplaceAuth?: (session: WanSession) => void; onMtuMru?: (session: WanSession) => void }) {
  const health = HEALTH_META[session.health] ?? UNKNOWN_HEALTH;
  const reasons = session.reasons ?? [];
  const configured = [...(session.configuredIPv4 ?? []), ...(session.configuredIPv6 ?? [])];
  const mtu = session.mtu === null || session.mtu === undefined ? '未配置' : String(session.mtu);
  const mru = session.mru === null || session.mru === undefined ? '未配置' : String(session.mru);

  return (
    <article
      className="card wan-session"
      data-wan-session={session.name}
      data-wan-health={session.health}
      data-wan-egress={session.defaultEgress ? 'true' : 'false'}
    >
      <header className="wan-session-head">
        <div className="wan-session-copy">
          <h3>
            <RadioTower size={15} aria-hidden="true" />
            <span className="mono">{session.name}</span>
            <small>{session.kind === 'pppoe' ? 'PPPoE' : session.kind}</small>
          </h3>
          <p>{session.description?.trim() ? session.description : '无描述'}</p>
        </div>
        <div className="wan-session-badges">
          <Badge tone={health.tone} dot>{health.label}</Badge>
          <Badge tone={session.defaultEgress ? 'info' : 'neutral'}>
            {session.defaultEgress ? '当前默认出口' : '非默认出口'}
          </Badge>
          {onEdit && (
            <button
              type="button"
              className="btn btn-secondary btn-sm wan-edit-btn"
              onClick={() => onEdit(session)}
              aria-label={`编辑 PPPoE 会话 ${session.name}`}
              title="编辑说明、MTU 与启用状态"
            >
              <Pencil size={13} aria-hidden="true" />编辑
            </button>
          )}
          {onMtuMru && !session.enabled && (
            <button type="button" className="btn btn-secondary btn-sm wan-edit-btn" onClick={() => onMtuMru(session)} aria-label={`调整 ${session.name} 的 MTU/MRU`} title="成对调整 MTU/MRU，重新启用后生效"><Ruler size={13} aria-hidden="true" />MTU/MRU</button>
          )}
          {onReplaceAuth && !session.enabled && (
            <button type="button" className="btn btn-secondary btn-sm wan-edit-btn" onClick={() => onReplaceAuth(session)} aria-label={`更换 ${session.name} 的 Vault 认证引用`} title="更换 Vault 认证引用"><KeyRound size={13} aria-hidden="true" />更换凭据</button>
          )}
          {onDelete && !session.enabled && (
            <button type="button" className="btn btn-secondary btn-sm wan-edit-btn danger-hover" onClick={() => onDelete(session)} aria-label={`删除 PPPoE 会话 ${session.name}`} title="删除会话，经变更中心确认"><Trash2 size={13} aria-hidden="true" />删除</button>
          )}
        </div>
      </header>

      <div className="wan-session-body">
        <dl className="wan-facts">
          <div><dt>来源物理口</dt><dd className="mono">{session.sourceInterface || '未配置'}</dd></div>
          <div><dt>MTU / MRU</dt><dd className="mono">{mtu} / {mru}</dd></div>
          <div><dt>拨号模式</dt><dd>{dialModeText(session.dialOnDemandSeconds)}</dd></div>
          <div><dt>IPv6 配置</dt><dd>{ipv6Text(session.ipv6Enabled)}</dd></div>
          <div><dt>默认路由配置</dt><dd className="mono">{defaultRouteText(session.defaultRoute)}{session.defaultRouteDistance != null ? ` · distance ${session.defaultRouteDistance}` : ''}</dd></div>
          {session.holdoffSeconds != null && <div><dt>断线重拨等待</dt><dd className="mono">{session.holdoffSeconds} 秒（holdoff）</dd></div>}
          <div>
            <dt>认证配置</dt>
            <dd>
              用户名 {session.hasUsername ? '已配置' : '未配置'} · 密码 {session.hasPasswordConfigured ? '已配置' : '未配置'}
              {session.authRedacted && <em className="wan-fact-note">不回显用户名与密码</em>}
            </dd>
          </div>
          <div><dt>会话开关</dt><dd>{session.enabled ? '已启用' : '已禁用'}</dd></div>
          <div><dt>当前默认出口</dt><dd>{session.defaultEgress ? '是 · 承载默认流量' : '否'}</dd></div>
        </dl>

        {configured.length > 0 && (
          <div className="wan-configured">
            <span>配置地址</span>
            <div className="wan-chips">
              {configured.map((address) => <code key={address} className="mono wan-chip">{address}</code>)}
            </div>
          </div>
        )}

        <WanRuntimeBlock name={session.name} runtime={session.runtime} />

        {reasons.length > 0 && (
          <ul className="wan-reasons" aria-label="健康判定原因">
            {reasons.map((reason, index) => (
              <li key={`${index}-${reason}`}><Info size={12} aria-hidden="true" /><span>{reason}</span></li>
            ))}
          </ul>
        )}
      </div>
    </article>
  );
}

const ERA_LABELS: Record<string, string> = {
  calendar_2026_11_plus: '2026.11 及之后',
  rolling_1x: '1.4+ / rolling',
  legacy_1x: '1.3 及更早',
  unknown: '未知',
};
const DIALECT_LABELS: Record<string, string> = {
  rolling: 'rolling 新语法',
  legacy: '旧版语法',
  mixed: '新旧字段混用',
  not_configured: '未配置 PPPoE 会话',
  unknown: '证据不足',
};
const VERSION_SOURCE_LABELS: Record<string, string> = {
  vyos_info: 'VyOS API 版本信息',
  config_only: '仅由配置推断',
  unavailable: '不可用',
};

function WanVersionPanel({ profile }: { profile: WanVersionProfile }) {
  const expected = DIALECT_LABELS[profile.expectedDialect] ?? profile.expectedDialect;
  const configured = DIALECT_LABELS[profile.configDialect] ?? profile.configDialect;
  const warnings = Array.isArray(profile.warnings) ? profile.warnings : [];
  return (
    <section className="card wan-version" aria-label="VyOS 版本与拨号语法">
      <div className="card-head">
        <div>
          <div className="card-title"><Info size={16} aria-hidden="true" />版本与拨号语法</div>
          <div className="card-sub">对照版本预期与运行配置方言，提示兼容性风险</div>
        </div>
        <Badge tone={profile.dialectConflict ? 'warning' : profile.versionSource === 'vyos_info' ? 'info' : 'neutral'}>
          {profile.dialectConflict ? '语法不一致' : profile.versionSource === 'vyos_info' ? '已取得版本' : '版本证据有限'}
        </Badge>
      </div>
      <div className="card-body wan-version-body">
        <dl className="wan-version-facts">
          <div><dt>观测版本</dt><dd className="mono">{profile.observedVersion || '未取得'}</dd><small>{VERSION_SOURCE_LABELS[profile.versionSource] ?? profile.versionSource}</small></div>
          <div><dt>版本代际</dt><dd>{ERA_LABELS[profile.era] ?? profile.era}</dd><small>按版本文本分类</small></div>
          <div><dt>版本预期方言</dt><dd>{expected}</dd><small>仅作提示</small></div>
          <div><dt>运行配置方言</dt><dd>{configured}</dd><small>仅检查字段名与层级</small></div>
        </dl>
        {profile.dialectConflict && (
          <div className="wan-version-alert" role="status">
            <Info size={14} aria-hidden="true" />
            <span>版本预期与运行配置方言不一致；仅只读展示，不自动迁移。</span>
          </div>
        )}
        {warnings.length > 0 && (
          <ul className="wan-version-warnings">
            {warnings.map((warning, index) => <li key={`${index}-${warning}`}>{warning}</li>)}
          </ul>
        )}
        <p className="wan-version-note"><Info size={13} aria-hidden="true" /><span>{profile.notice} 负载均衡配置：{profile.loadBalancingObserved ? '已观测' : '未观测'}。</span></p>
      </div>
    </section>
  );
}

function matcherText(matcher: { addresses: string[]; ports: string[]; groups: string[] }): string {
  const parts = [...matcher.addresses, ...matcher.ports.map((port) => `port ${port}`), ...matcher.groups.map((group) => `@${group}`)];
  return parts.length > 0 ? parts.join(' · ') : '任意';
}

function WanBalanceRuleCard({ rule }: { rule: WanBalanceRule }) {
  const mode = rule.exclude ? '排除（走系统路由表）' : rule.failover ? '故障切换（主备）' : rule.perPacketBalancing ? '逐包均衡' : '逐流均衡';
  return (
    <article className="wan-lb-rule">
      <header className="wan-lb-rule-head">
        <div><strong>规则 #{rule.id}</strong><span>{rule.description || '无描述'}</span></div>
        <div className="wan-lb-chips"><Badge tone={rule.exclude ? 'neutral' : rule.failover ? 'warning' : 'info'}>{mode}</Badge>{rule.protocol && <Badge tone="neutral">{rule.protocol.toUpperCase()}</Badge>}</div>
      </header>
      <dl className="wan-lb-facts">
        <div><dt>入接口</dt><dd className="mono">{rule.inboundInterface || '未配置'}</dd></div>
        <div><dt>来源匹配</dt><dd>{matcherText(rule.source)}</dd></div>
        <div><dt>目的匹配</dt><dd>{matcherText(rule.destination)}</dd></div>
        <div><dt>线路 / 权重</dt><dd>{rule.interfaces.length > 0 ? rule.interfaces.map((path) => `${path.interface}${path.weight != null ? ` × ${path.weight}` : ''}`).join('、') : '未配置'}</dd></div>
        {rule.limit && <div><dt>包速率限制</dt><dd className="mono">{[rule.limit.rate && `rate ${rule.limit.rate}`, rule.limit.burst && `burst ${rule.limit.burst}`, rule.limit.period, rule.limit.threshold && `threshold ${rule.limit.threshold}`].filter(Boolean).join(' · ') || '已配置'}</dd></div>}
      </dl>
      {rule.unsupported.length > 0 && <div className="wan-lb-unknown"><span>未识别的字段：</span>{rule.unsupported.map((code) => <code key={code}>{code}</code>)}</div>}
    </article>
  );
}

function WanLoadBalancingPanel({ lb }: { lb: WanLoadBalancing }) {
  return (
    <section className="card wan-lb" aria-label="WAN 负载均衡">
      <div className="card-head">
        <div>
          <div className="card-title"><Activity size={16} aria-hidden="true" />WAN 负载均衡与健康策略</div>
          <div className="card-sub">只读展示 VyOS <code>load-balancing wan</code> 配置</div>
        </div>
        <Badge tone={lb.configured ? 'info' : 'neutral'}><LockKeyhole size={12} aria-hidden="true" />{lb.configured ? '已配置 · 只读' : '未配置 · 只读'}</Badge>
      </div>
      <div className="card-body wan-lb-body">
        {!lb.configured ? <p className="wan-lb-note"><Info size={13} aria-hidden="true" /><span>{lb.notice}</span></p> : (
          <>
            <div className="wan-lb-chips">
              {lb.disableSourceNat && <Badge tone="neutral">disable-source-nat</Badge>}
              {lb.stickyConnectionsInbound && <Badge tone="neutral">sticky-connections inbound</Badge>}
              {lb.flushConnections && <Badge tone="warning">flush-connections 已配置（可能影响现有会话）</Badge>}
            </div>
            <div className="wan-lb-section-title">线路健康探测 <span>{lb.interfaceHealth.length} 条线路</span></div>
            {lb.interfaceHealth.length === 0 ? <p className="wan-lb-note">未配置线路健康探测，不推断线路健康。</p> : (
              <div className="wan-lb-health-grid">
                {lb.interfaceHealth.map((item) => (
                  <article className="wan-lb-health" key={item.interface}>
                    <header><strong className="mono">{item.interface}</strong><Badge tone="neutral">只读配置</Badge></header>
                    <dl>
                      <div><dt>下一跳</dt><dd className="mono">{item.nexthop || '未配置'}</dd></div>
                      <div><dt>失败阈值</dt><dd>{item.failureCount ?? '默认'}</dd></div>
                      <div><dt>成功恢复阈值</dt><dd>{item.successCount ?? '默认'}</dd></div>
                    </dl>
                    {item.tests.length > 0 ? <ul>{item.tests.map((test) => <li key={test.id}>#{test.id} <strong>{test.type || '未指定类型'}</strong>{test.target ? <code>{test.target}</code> : null}{test.respTimeSeconds != null && <span>响应≤{test.respTimeSeconds}s</span>}{test.ttlLimit != null && <span>TTL≤{test.ttlLimit}</span>}{test.customScript && <span>自定义脚本已配置</span>}</li>)}</ul> : <span className="wan-lb-muted">使用 VyOS 默认健康探测。</span>}
                  </article>
                ))}
              </div>
            )}
            <div className="wan-lb-section-title">负载均衡与分流规则 <span>{lb.rules.length} 条</span></div>
            {lb.rules.length === 0 ? <p className="wan-lb-note">未配置负载均衡规则。</p> : <div className="wan-lb-rules">{lb.rules.map((rule) => <WanBalanceRuleCard key={rule.id} rule={rule} />)}</div>}
          </>
        )}
        {lb.unsupported.length > 0 && <div className="wan-lb-unknown"><span>未识别的字段：</span>{lb.unsupported.map((code) => <code key={code}>{code}</code>)}</div>}
        <p className="wan-lb-note"><Info size={13} aria-hidden="true" /><span>{lb.notice} 仅展示配置，实际拨号与出口见上方会话与概览。</span></p>
      </div>
    </section>
  );
}

function WanRoadmap({ reason }: { reason?: string | null }) {
  return (
    <section className="card wan-roadmap" aria-label="多拨能力说明">
      <div className="card-head">
        <div>
          <div className="card-title"><Route size={16} aria-hidden="true" />多拨聚合路线</div>
          <div className="card-sub">态势只读；受控写入仅限已有会话的说明、MTU 与启停。</div>
        </div>
        <Badge tone="neutral"><LockKeyhole size={12} aria-hidden="true" />边界说明</Badge>
      </div>
      <div className="card-body wan-roadmap-body">
        <div className="wan-roadmap-cols">
          <div className="wan-roadmap-col">
            <div className="wan-roadmap-head">
              <CheckCircle2 size={14} aria-hidden="true" />
              <h4>已支持 · 观测与受控编辑</h4>
              <Badge tone="success" dot>当前可用</Badge>
            </div>
            <ul className="wan-roadmap-list">
              <li><strong>已有 PPPoE 会话受控编辑</strong>：说明、MTU 与启用状态，经变更中心确认。</li>
              <li>版本与拨号语法：提示预期方言与实际方言的不一致，不自动迁移。</li>
              <li>会话清单、启用配置与健康状态。</li>
              <li>每条线路的源接口、MTU、拨号模式、IPv6、默认路由与认证配置状态。</li>
              <li>运行态地址、速率、流量、错误与丢包；未采集时明确标注。</li>
              <li>IPv4 / IPv6 默认出口与多 WAN 判定。</li>
              <li>VyOS <code>load-balancing wan</code> 只读展示：健康探测、规则与匹配条件。</li>
            </ul>
          </div>
          <div className="wan-roadmap-col is-planned">
            <div className="wan-roadmap-head">
              <Clock3 size={14} aria-hidden="true" />
              <h4>规划中 · 尚未开放</h4>
              <Badge tone="neutral" dot>未开放</Badge>
            </div>
            <ul className="wan-roadmap-list">
              <li><strong>完整多拨编排</strong>：新增/删除会话与认证配置，设置源接口、默认路由、拨号模式及 IPv6。</li>
              <li><strong>负载均衡写入</strong>：带宽聚合、策略路由与流量分流。</li>
              <li><strong>故障切换</strong>：链路探测与默认出口自动切换。</li>
            </ul>
          </div>
        </div>
        <p className="wan-roadmap-reason">
          <Info size={13} aria-hidden="true" />
          <span>{reason || 'WAN 态势只读；写操作仅限已开放的受控变更。'}</span>
        </p>
      </div>
    </section>
  );
}

export function WanPage() {
  useDocumentTitle('多线接入');
  const { meta, user } = useAuth();
  const [editSession, setEditSession] = useState<WanSession | null>(null);
  const [deleteSession, setDeleteSession] = useState<WanSession | null>(null);
  const [authSession, setAuthSession] = useState<WanSession | null>(null);
  const [mtuSession, setMtuSession] = useState<WanSession | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  // The Go API advertises meta.features and serves /api/wan; the legacy Node server has neither.
  // Gating on the capability avoids issuing a guaranteed 404 on every visit to this page.
  const backendSupportsWan = Boolean(meta?.features);
  const wan = useApi<WanData>(backendSupportsWan ? '/wan' : null);
  const data = wan.data;
  const sessions = data?.sessions ?? [];
  const demoUnmodeled = Boolean(data && data.mode === 'demo' && sessions.length === 0);
  // The demo notice duplicates the empty state and the global mode pill; keep the other notices.
  const notices = (data?.notices ?? []).filter((notice) => !(demoUnmodeled && notice.includes('演示模式')));

  return (
    <div className="page wan-page">
      <PageHeader
        title="多线接入 · WAN 与 PPPoE"
        description="态势只读；会话的说明、MTU 与启停经变更中心受控提交。"
        actions={backendSupportsWan ? (
          <>
            {Boolean(data?.capabilities?.sessionCreate) && data?.mode === 'live' && user?.role === 'admin' && (
              <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)} disabled={!canWrite(user?.role)}>
                <Plus size={15} />新建会话
              </button>
            )}
            <Badge tone="neutral"><LockKeyhole size={12} aria-hidden="true" />态势只读 · 变更受控</Badge>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={wan.refetch}
              disabled={wan.loading || wan.refreshing}
            >
              <RefreshCw size={15} className={wan.refreshing ? 'spin' : undefined} />
              刷新
            </button>
          </>
        ) : undefined}
      />

      {!backendSupportsWan && (
        <>
          <Notice tone="info" compact title="WAN 观测不可用">
            当前后端不支持 <code>/api/wan</code>，请升级后端。
          </Notice>
          <div className="wan-unavailable">
            <section className="card wan-empty-card">
              <EmptyState
                icon={RadioTower}
                title="尚无可用的 WAN 观测"
                description="新版后端支持 WAN 与 PPPoE 观测。"
              />
            </section>
            <WanRoadmap />
          </div>
        </>
      )}

      {backendSupportsWan && (
        <>
          {wan.loading && !data && <LoadingState label="正在读取 WAN 态势…" rows={6} />}
          {wan.error && !data && <ErrorState message={wan.error} onRetry={wan.refetch} />}
          {data && (
            <>
              {wan.error && (
                <Notice tone="warning" compact title="刷新 WAN 态势失败">
                  {wan.error} 以下为上次读取的数据。
                </Notice>
              )}
              {notices.length > 0 && (
                <div className="wan-notices">
                  {notices.map((notice, index) => (
                    <Notice key={`${index}-${notice}`} tone={noticeTone(notice)} compact>{notice}</Notice>
                  ))}
                </div>
              )}
              {data.versionProfile && <WanVersionPanel profile={data.versionProfile} />}
              <WanOverview summary={data.summary} demoUnmodeled={demoUnmodeled} />
              {sessions.length === 0 ? (
                <section className="card wan-empty-card">
                  {demoUnmodeled ? (
                    <EmptyState
                      icon={RadioTower}
                      title="演示环境未模拟多 WAN / PPPoE"
                      description="演示环境不包含 PPPoE 会话与运行态。"
                    />
                  ) : (
                    <EmptyState
                      icon={RadioTower}
                      title="尚未配置 PPPoE 会话"
                      description="暂无 PPPoE 会话，可新建会话或在 VyOS 中配置后刷新。"
                    />
                  )}
                </section>
              ) : (
                <section className="wan-sessions" aria-label="PPPoE 会话态势与受控编辑">
                  {sessions.map((session) => (
                    <WanSessionCard
                      key={session.name}
                      session={session}
                      onEdit={Boolean(data.capabilities?.sessionSettings) && data.mode === 'live' && canWrite(user?.role) ? setEditSession : undefined}
                      onDelete={Boolean(data.capabilities?.sessionDelete) && data.mode === 'live' && canWrite(user?.role) ? setDeleteSession : undefined}
                      onReplaceAuth={Boolean(data.capabilities?.sessionSettings) && data.mode === 'live' && user?.role === 'admin' ? setAuthSession : undefined}
                      onMtuMru={Boolean(data.capabilities?.sessionSettings) && data.mode === 'live' && canWrite(user?.role) ? setMtuSession : undefined}
                    />
                  ))}
                </section>
              )}
              {data.loadBalancing && <WanLoadBalancingPanel lb={data.loadBalancing} />}
              <WanRoadmap reason={data.capabilities?.reason} />
              <p className="wan-foot">
                <Info size={13} aria-hidden="true" />
                <span>数据生成于 {formatDateTime(data.generatedAt, true)}（本地时间），点击“刷新”更新。编辑操作须在变更中心应用并确认。</span>
              </p>
            </>
          )}
        </>
      )}
      <WanSessionCreateModal open={createOpen} onClose={() => setCreateOpen(false)} />
      <WanMtuMruModal session={mtuSession} onClose={() => setMtuSession(null)} />
      <WanAuthReplaceModal session={authSession} onClose={() => setAuthSession(null)} />
      <WanSessionDeleteModal session={deleteSession} onClose={() => setDeleteSession(null)} />
      <WanSessionEditModal session={editSession} onClose={() => setEditSession(null)} />
    </div>
  );
}
