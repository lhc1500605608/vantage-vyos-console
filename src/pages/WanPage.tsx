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
  if (seconds === null || seconds === undefined) return '常在线（默认持续拨号）';
  if (seconds === 0) return '按需拨号 · 未设空闲超时';
  return `按需拨号 · 空闲 ${seconds} 秒`;
}

function ipv6Text(enabled: boolean | null | undefined): string {
  if (enabled === null || enabled === undefined) return '未配置';
  return enabled ? '已启用' : '已禁用';
}

function defaultRouteText(defaultRoute: string | null | undefined): string {
  if (defaultRoute === null || defaultRoute === undefined || defaultRoute === '') return '未配置';
  if (defaultRoute === 'auto') return '自动安装（VyOS 默认）';
  if (defaultRoute === 'none') return '不安装（no-default-route）';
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
          <em>{demoUnmodeled ? '演示未模拟' : `${summary.enabled} 个已启用`}</em>
        </div>
        <div className="wan-kpi">
          <span>已连接</span>
          <strong>{value(summary.connected)}</strong>
          <em>{demoUnmodeled ? '演示未模拟' : '健康判定为已连接'}</em>
        </div>
        <div className="wan-kpi">
          <span>未连接</span>
          <strong>{value(summary.disconnected)}</strong>
          <em>{demoUnmodeled ? '演示未模拟' : '含拨号中或未连通'}</em>
        </div>
        <div className="wan-kpi">
          <span>多 WAN</span>
          <strong className="wan-kpi-word">{demoUnmodeled ? '—' : summary.multiWan ? '是' : '否'}</strong>
          <em>{demoUnmodeled ? '演示未模拟' : summary.multiWan ? '已识别多出口条件' : '未识别多出口'}</em>
        </div>
      </div>
      <div className="wan-egress">
        <div className="wan-egress-row">
          <span className="wan-egress-label">IPv4 默认出口</span>
          {demoUnmodeled
            ? <span className="wan-chip-empty">演示未模拟</span>
            : v4.length > 0 ? egressChips(v4) : <span className="wan-chip-empty">未观测到内核默认出口</span>}
        </div>
        <div className="wan-egress-row">
          <span className="wan-egress-label">IPv6 默认出口</span>
          {demoUnmodeled
            ? <span className="wan-chip-empty">演示未模拟</span>
            : v6.length > 0 ? egressChips(v6) : <span className="wan-chip-empty">未观测到内核默认出口</span>}
        </div>
        <div className="wan-egress-note">
          <span>运行态：{demoUnmodeled ? '演示未模拟' : summary.runtimeAvailable ? '已采集' : '未采集'}</span>
          <span>默认出口取自内核默认路由（0.0.0.0/0、::/0）；多 WAN 判定综合启用会话数与默认出口数。</span>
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
          未采集到该接口的运行态事实（hostfacts 不可用或内核未发现该设备）；动态地址、速率、累计流量、错误与丢包均为未采集，不以 0 代替。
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
      setFormError('会话接口名必须是 pppoe 加 1–4 位数字，例如 pppoe2。');
      return;
    }
    if (!sourceInterface) {
      setFormError('请选择已存在的物理/逻辑源接口（不能选择 PPPoE 接口）。');
      return;
    }
    const secretPattern = /^[a-z][a-z0-9_]{1,63}$/;
    if (!secretPattern.test(usernameSecret) || !secretPattern.test(passwordSecret)) {
      setFormError('请分别选择用户名和密码的 Vault 密钥引用。');
      return;
    }
    if (usernameSecret === passwordSecret) {
      setFormError('用户名与密码必须引用两个不同的 Vault 密钥。');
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
      setFormError('MTU 与 MRU 可选，但填写时必须是 576–9000 的整数。');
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
      toast.info(`“${change.title}”已暂存为禁用会话；请在变更中心核对差异、应用并确认。凭据仅在应用时从 Vault 内存解析。`, '已加入变更队列');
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
      subtitle="仅管理员可操作；只提交 Vault 密钥引用，不接收明文用户名或密码。"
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
        <Notice tone="info" compact title="Vault 凭据边界">
          请先在 <a href="/secrets">密钥库</a> 为用户名和密码分别创建加密密钥，再在此仅选择密钥名称。变更动作、差异、数据库和普通日志只保存引用；真实凭据仅在应用时于内存解析。新会话始终以 disable 配置，不会自动拨号；启用需另经高风险确认。guardd 的 root-only 完整配置快照仍属于受保护的配置备份边界。
        </Notice>
        {secrets.error && <Notice tone="danger" compact>读取 Vault 密钥列表失败：{secrets.error}</Notice>}
        {!secrets.loading && secrets.data && !vaultAvailable && <Notice tone="warning" compact>Vault 当前不可用或未配置数据密钥，无法创建会话。</Notice>}
        {!secrets.loading && vaultAvailable && secretOptions.length < 2 && <Notice tone="warning" compact>至少需要在密钥库中创建两项密钥（用户名一项、密码一项）才能新建。</Notice>}
        <div className="form-grid form-grid-3">
          <label className="field">
            <span className="field-label">会话接口 <em>*</em></span>
            <input className="input mono" value={name} onChange={(event) => setName(event.target.value)} placeholder="例如 pppoe2" maxLength={9} spellCheck={false} autoComplete="off" data-autofocus disabled={saving} />
            <span className="field-hint">必须未被现有会话占用；pppoe + 1–4 位数字。</span>
          </label>
          <label className="field">
            <span className="field-label">源接口 <em>*</em></span>
            <select className="select mono" value={sourceInterface} onChange={(event) => setSourceInterface(event.target.value)} disabled={saving || interfaces.loading}>
              <option value="">{interfaces.loading ? '正在读取接口…' : '请选择源接口'}</option>
              {sourceOptions.map((item) => <option key={item.name} value={item.name}>{item.name}{item.description ? ` · ${item.description}` : ''}</option>)}
            </select>
            <span className="field-hint">后端再次验证接口存在于运行配置且不能是 PPPoE 接口。</span>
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
            <span className="field-hint">保存的是密钥名称，不是用户名值。</span>
          </label>
          <label className="field">
            <span className="field-label"><KeyRound size={13} aria-hidden="true" /> 密码 Vault 密钥 <em>*</em></span>
            <select className="select mono" value={passwordSecret} onChange={(event) => setPasswordSecret(event.target.value)} disabled={saving || !vaultAvailable}>
              <option value="">请选择密钥引用</option>
              {secretOptions.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}
            </select>
            <span className="field-hint">必须与用户名引用不同；明文绝不回显或进入差异。</span>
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
            <span className="field-hint">可选范围 576–9000，若同时填写 MRU 不得大于 MTU。新会话禁用，后续启用不会自动改 MTU/MRU。</span>
          </label>
        </div>
        <div className="wan-edit-preserve" role="note">
          <LockKeyhole size={14} aria-hidden="true" />
          <span>本表单不会读取或显示密钥值，不发送明文凭据；默认路由、按需拨号、IPv6、负载均衡和认证替换仍不可在此配置。</span>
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
    if (session.enabled) { setFormError('启用中的会话不能调整 MTU/MRU，请先独立禁用并确认。'); return; }
    if (!/^[0-9]+$/.test(mtuText.trim()) || !/^[0-9]+$/.test(mruText.trim())) { setFormError('MTU 与 MRU 都必须填写整数。'); return; }
    const mtu = Number(mtuText.trim()); const mru = Number(mruText.trim());
    if (mtu < 576 || mtu > 9000 || mru < 576 || mru > 9000) { setFormError('MTU 与 MRU 必须在 576–9000 之间。'); return; }
    if (mru > mtu) { setFormError('MRU 不得大于 MTU。'); return; }
    if (mtu === session.mtu && mru === session.mru) { setFormError('MTU/MRU 未发生变化。'); return; }
    setSaving(true); setFormError(null);
    try { const change = await changes.stage({ type: 'pppoe.mtu.set', payload: { name: session.name, mtu, mru } }); toast.info(`“${change.title}”已暂存；MTU/MRU 成对写入，仅在该会话重新启用/重拨时由 pppd 使用新值协商。`, '已加入变更队列'); onClose(); }
    catch (err) { setFormError(errorMessage(err)); } finally { setSaving(false); }
  };
  return (
    <Modal open={Boolean(session)} onClose={() => { if (!saving) onClose(); }} title={session ? `成对调整 MTU/MRU ${session.name}` : '成对调整 MTU/MRU'} subtitle="仅已禁用会话；同时写入 MTU 与 MRU，避免在线MTU/MRU不一致和断流。" icon={<Ruler size={20} />} closeDisabled={saving}
      footer={<><button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button><button type="submit" form="wan-mtu-mru-form" className="btn btn-primary" disabled={saving || Boolean(session?.enabled)}>{saving ? <Spinner size={15} /> : <Ruler size={15} />}{saving ? '正在暂存…' : '暂存成对变更'}</button></>}>
      <form id="wan-mtu-mru-form" className="form-stack wan-edit-form" noValidate onSubmit={(event) => void handleSubmit(event)}>
        <Notice tone="warning" compact title="仅维护窗口使用">生产 pppoe0 曾因只降低 MTU 或在线修改导致 VyOS 拒绝/流量异常。本操作只允许禁用会话，两条 set 同时写入 MTU/MRU；之后启用会重新拨号并按新值协商，可能中断该线路，需 guardd 确认或自动回滚。</Notice>
        <div className="form-grid">
          <label className="field"><span className="field-label">MTU <em>*</em></span><input className="input mono" type="number" min={576} max={9000} step={1} value={mtuText} onChange={(e) => setMtuText(e.target.value)} disabled={saving || Boolean(session?.enabled)} data-autofocus /></label>
          <label className="field"><span className="field-label">MRU <em>*</em></span><input className="input mono" type="number" min={576} max={9000} step={1} value={mruText} onChange={(e) => setMruText(e.target.value)} disabled={saving || Boolean(session?.enabled)} /></label>
        </div>
        <div className="wan-edit-preserve"><LockKeyhole size={14} aria-hidden="true" /><span>只生成 set interfaces pppoe {session?.name} mtu 与 mru 两条操作；认证、说明、源接口、IPv6、路由与其它会话保持不变。生产当前两线均启用，因此本入口对它们不开放。</span></div>
        {session?.enabled && <Notice tone="danger" compact>该会话已启用；请先在变更中心禁用并确认，之后才能成对调整。</Notice>}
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
    if (session.enabled) { setFormError('启用中的会话必须先禁用并确认，才能替换认证引用。'); return; }
    const pattern = /^[a-z][a-z0-9_]{1,63}$/;
    if (!pattern.test(userRef) || !pattern.test(passRef) || userRef === passRef) { setFormError('请选择两个不同的合法 Vault 密钥引用，分别用于用户名和密码。'); return; }
    setSaving(true); setFormError(null);
    try {
      const change = await changes.stage({ type: 'pppoe.authentication.set', payload: { name: session.name, usernameSecret: userRef, passwordSecret: passRef } });
      toast.info(`“${change.title}”已暂存；旧凭据不会被读取或显示，新引用仅在应用时解析。`, '已加入变更队列'); onClose();
    } catch (err) { setFormError(errorMessage(err)); } finally { setSaving(false); }
  };
  return (
    <Modal open={Boolean(session)} onClose={() => { if (!saving) onClose(); }} title={session ? `更换 PPPoE 认证引用 ${session.name}` : '更换 PPPoE 认证引用'} subtitle="仅对已禁用会话；只保存两项 Vault 密钥名称，不读取旧值、不接收明文。" icon={<KeyRound size={20} />} closeDisabled={saving}
      footer={<><button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button><button type="submit" form="wan-auth-replace-form" className="btn btn-primary" disabled={saving || !available || options.length < 2 || Boolean(session?.enabled)}>{saving ? <Spinner size={15} /> : <KeyRound size={15} />}{saving ? '正在暂存…' : '暂存引用替换'}</button></>}>
      <form id="wan-auth-replace-form" className="form-stack wan-edit-form" noValidate onSubmit={(event) => void handleSubmit(event)}>
        <Notice tone="warning" compact title="认证替换影响">替换认证会在之后启用/重连时使用新凭据；当前仅允许禁用会话，启用中请先独立禁用并确认。本表单不读取旧用户名/密码，只提交新的 Vault 引用；应用时由 guardd 内存解析，差异/DB/普通日志无明文。root-only guardd 快照仍可能保留新旧配置版本。</Notice>
        {secrets.error && <Notice tone="danger" compact>读取 Vault 密钥失败：{secrets.error}</Notice>}
        {!secrets.loading && !available && <Notice tone="warning" compact>Vault 当前不可用。</Notice>}
        {!secrets.loading && available && options.length < 2 && <Notice tone="warning" compact>密钥库至少需要两项密钥供选择；如已有两项但想复用旧值，也可选择对应引用。</Notice>}
        <div className="wan-edit-preserve"><LockKeyhole size={14} aria-hidden="true" /><span>旧认证配置保持到应用；替换动作仅对 authentication username/password 两条 set，不删除会话、不改 MTU/MRU/IPv6/路由。</span></div>
        <div className="form-grid">
          <label className="field"><span className="field-label"><KeyRound size={13} aria-hidden="true" /> 新用户名 Vault 密钥 <em>*</em></span><select className="select mono" value={userRef} onChange={(e) => setUserRef(e.target.value)} disabled={saving || !available || Boolean(session?.enabled)}><option value="">请选择密钥引用</option>{options.map((o) => <option key={o.name} value={o.name}>{o.name}</option>)}</select></label>
          <label className="field"><span className="field-label"><KeyRound size={13} aria-hidden="true" /> 新密码 Vault 密钥 <em>*</em></span><select className="select mono" value={passRef} onChange={(e) => setPassRef(e.target.value)} disabled={saving || !available || Boolean(session?.enabled)}><option value="">请选择密钥引用</option>{options.map((o) => <option key={o.name} value={o.name}>{o.name}</option>)}</select></label>
        </div>
        {session?.enabled && <Notice tone="danger" compact>该会话当前已启用，无法更换认证；请先关闭启用并确认。</Notice>}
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
      toast.info(`“${change.title}”已暂存；请在变更中心核对并应用，guardd 确认前仍可自动回滚。`, '已加入变更队列');
      onClose();
    } catch (err) { setFormError(errorMessage(err)); } finally { setSaving(false); }
  };
  return (
    <Modal open={Boolean(session)} onClose={() => { if (!saving) onClose(); }} title={session ? `删除 PPPoE 会话 ${session.name}` : '删除 PPPoE 会话'} subtitle="仅允许删除当前已禁用的会话；启用中的线路必须先单独受控禁用并确认。" icon={<Trash2 size={20} />} closeDisabled={saving}
      footer={<><button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>取消</button><button type="submit" form="wan-delete-session-form" className="btn btn-danger" disabled={saving || !session || session.enabled}>{saving ? <Spinner size={15} /> : <Trash2 size={15} />}{saving ? '正在暂存…' : '暂存删除'}</button></>}>
      <form id="wan-delete-session-form" className="form-stack" onSubmit={(event) => void handleDelete(event)}>
        <Notice tone="warning" compact title="删除配置会移除整段会话">将从运行配置删除 <code>interfaces pppoe {session?.name}</code>，包括其认证、MTU/MRU、IPv6 等全部配置；不会改动源物理接口、其它会话或防火墙。暂存不会立即生效，必须应用并由 guardd 确认或超时回滚。</Notice>
        <div className="wan-edit-preserve"><LockKeyhole size={14} aria-hidden="true" /><span>此处仅显示会话元数据，不读取或显示认证值。root-only guardd 原生 LKG 快照仍可能保留历史配置，直到按保留策略轮转。</span></div>
        {session?.enabled && <Notice tone="danger" compact>该会话当前已启用，后端会拒绝删除；请先禁用它并完成确认。</Notice>}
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
      setFormError('MTU 必须是 576–9000 的整数，或留空恢复 VyOS 默认值。');
      return;
    }
    const nextMtu = rawMtu === '' ? null : Number(rawMtu);
    if (nextMtu !== null && (!Number.isInteger(nextMtu) || nextMtu < 576 || nextMtu > 9000)) {
      setFormError('MTU 必须在 576–9000 之间；留空表示恢复 VyOS 默认值。');
      return;
    }
    const previousMtu = session.mtu === null || session.mtu === undefined ? null : session.mtu;
    if (session.enabled && enabled && nextMtu !== previousMtu) {
      setFormError('当前会话已启用，禁止在线修改 MTU；请先关闭启用开关，在同一受控变更中禁用后再调整。');
      return;
    }
    if (nextDescription === (session.description ?? '').trim() && nextMtu === previousMtu && enabled === session.enabled) {
      setFormError('说明、MTU 与启用状态均未变化，没有可暂存的修改。');
      return;
    }
    const payload: WanSessionEditDraft = { name: session.name, description: nextDescription, enabled, mtu: nextMtu };
    setSaving(true);
    setFormError(null);
    try {
      const change = await changes.stage({ type: 'pppoe.session.edit', payload });
      toast.info(`“${change.title}”已暂存，请在变更中心核对差异、应用并在时限内确认；超时将自动回滚。`, '已加入变更队列');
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
      subtitle="仅修改现有会话的说明、MTU 与启用状态；不新增、不删除、不读取或修改认证凭据。"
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
        <Notice tone="warning" compact title="写入影响与安全边界">
          启用/禁用会话或变更 MTU 可能重建 PPPoE 接口并影响默认出口与在线流量；说明变更也会进入受控提交。暂存不会立即生效，必须应用后由 guardd 监护确认，确认超时会自动回滚。
        </Notice>
        <label className="field">
          <span className="field-label">会话接口</span>
          <input className="input mono" value={session?.name ?? ''} readOnly disabled aria-label="不可更改的 PPPoE 接口名" />
          <span className="field-hint">只允许修改运行配置中已存在的 <code>interfaces pppoe &lt;名称&gt;</code>；不可通过本表单改名。</span>
        </label>
        <label className="field">
          <span className="field-label">说明 <em>可选</em></span>
          <input className="input" value={description} onChange={(event) => setDescription(event.target.value)} placeholder="例如：电信主用宽带（办公出口）" maxLength={60} data-autofocus disabled={saving} />
          <span className="field-hint">最多 60 个字符；留空将删除 description 配置节点。</span>
        </label>
        <label className="field">
          <span className="field-label">MTU <em>可选</em></span>
          <input className="input mono" type="number" inputMode="numeric" min={576} max={9000} step={1} value={mtuText} readOnly placeholder="使用 MTU/MRU 专用入口" disabled />
          <span className="field-hint">本编辑表单不修改 MTU/MRU（当前 MTU {session?.mtu ?? '未配置'} / MRU {session?.mru ?? '未显式配置'}）。成对修改请先将会话禁用并确认，再使用卡片“MTU/MRU”专用入口；旧接口的单独 MTU 编辑仍被后端安全规则限制。</span>
        </label>
        <div className="wan-edit-switch-row">
          <div>
            <span className="field-label">启用会话</span>
            <span className="field-hint">{enabled ? '保存后移除 disable 标记（常在线/按需拨号仍按既有配置执行）。' : '保存后设置 disable 标记；不会删除会话或认证配置，可再次编辑启用。'}</span>
          </div>
          <Switch checked={enabled} onChange={setEnabled} disabled={saving} label={`启用 PPPoE 会话 ${session?.name ?? ''}`} />
        </div>
        <div className="wan-edit-preserve" role="note">
          <LockKeyhole size={14} aria-hidden="true" />
          <span>认证用户名/密码、源接口、默认路由、拨号模式、IPv6、地址与负载均衡配置均原样保留，本表单不提交这些字段。</span>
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
          <p>{session.description?.trim() ? session.description : '未填写描述'}</p>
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
              aria-label={`编辑 PPPoE 会话 ${session.name} 的说明、MTU 与启用状态`}
              title="经变更中心受控编辑说明、MTU 与启用状态；不涉及认证凭据"
            >
              <Pencil size={13} aria-hidden="true" />编辑
            </button>
          )}
          {onMtuMru && !session.enabled && (
            <button type="button" className="btn btn-secondary btn-sm wan-edit-btn" onClick={() => onMtuMru(session)} aria-label={`成对调整已禁用的 PPPoE 会话 ${session.name} 的 MTU/MRU`} title="仅已禁用会话可成对调整 MTU/MRU；重启用时重新协商"><Ruler size={13} aria-hidden="true" />MTU/MRU</button>
          )}
          {onReplaceAuth && !session.enabled && (
            <button type="button" className="btn btn-secondary btn-sm wan-edit-btn" onClick={() => onReplaceAuth(session)} aria-label={`更换已禁用的 PPPoE 会话 ${session.name} 的 Vault 认证引用`} title="仅已禁用会话可更换认证；只提交两项 Vault 引用"><KeyRound size={13} aria-hidden="true" />更换凭据</button>
          )}
          {onDelete && !session.enabled && (
            <button type="button" className="btn btn-secondary btn-sm wan-edit-btn danger-hover" onClick={() => onDelete(session)} aria-label={`删除已禁用的 PPPoE 会话 ${session.name}`} title="仅已禁用会话可删除；经变更中心与 guardd 受控确认"><Trash2 size={13} aria-hidden="true" />删除</button>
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
              {session.authRedacted && <em className="wan-fact-note">仅显示布尔值，不回显用户名与密码</em>}
            </dd>
          </div>
          <div><dt>会话开关</dt><dd>{session.enabled ? '已启用' : '已禁用（disable）'}</dd></div>
          <div><dt>当前默认出口</dt><dd>{session.defaultEgress ? '是 · 承载内核默认流量' : '否'}</dd></div>
        </dl>

        {configured.length > 0 && (
          <div className="wan-configured">
            <span>配置地址（非运行态）</span>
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
  calendar_2026_11_plus: '2026.11 及之后的日历版本',
  rolling_1x: '1.4+ / rolling 滚动版',
  legacy_1x: '1.3 及更早版本',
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
  config_only: '仅运行配置推断（无版本信息）',
  unavailable: '不可用',
};

function WanVersionPanel({ profile }: { profile: WanVersionProfile }) {
  const expected = DIALECT_LABELS[profile.expectedDialect] ?? profile.expectedDialect;
  const configured = DIALECT_LABELS[profile.configDialect] ?? profile.configDialect;
  const warnings = Array.isArray(profile.warnings) ? profile.warnings : [];
  return (
    <section className="card wan-version" aria-label="VyOS版本与拨号语法证据">
      <div className="card-head">
        <div>
          <div className="card-title"><Info size={16} aria-hidden="true" />VyOS 版本与拨号语法证据</div>
          <div className="card-sub">通用只读适配：对照版本预期与运行配置方言，提示兼容性风险；不据此推断可写或已实测</div>
        </div>
        <Badge tone={profile.dialectConflict ? 'warning' : profile.versionSource === 'vyos_info' ? 'info' : 'neutral'}>
          {profile.dialectConflict ? '语法证据不一致' : profile.versionSource === 'vyos_info' ? '已取得版本' : '版本证据有限'}
        </Badge>
      </div>
      <div className="card-body wan-version-body">
        <dl className="wan-version-facts">
          <div><dt>观测版本</dt><dd className="mono">{profile.observedVersion || '未取得'}</dd><small>{VERSION_SOURCE_LABELS[profile.versionSource] ?? profile.versionSource}</small></div>
          <div><dt>版本代际</dt><dd>{ERA_LABELS[profile.era] ?? profile.era}</dd><small>仅依据版本文本分类</small></div>
          <div><dt>版本预期方言</dt><dd>{expected}</dd><small>用于提示，不是命令白名单校验</small></div>
          <div><dt>运行配置方言</dt><dd>{configured}</dd><small>仅检查已知字段名与层级，不读取字段值</small></div>
        </dl>
        {profile.dialectConflict && (
          <div className="wan-version-alert" role="status">
            <Info size={14} aria-hidden="true" />
            <span>版本预期与运行配置方言不一致。保留原始配置只读展示，不自动迁移字段，也不开放写入。</span>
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
        <div><strong>规则 #{rule.id}</strong><span>{rule.description || '未填写描述'}</span></div>
        <div className="wan-lb-chips"><Badge tone={rule.exclude ? 'neutral' : rule.failover ? 'warning' : 'info'}>{mode}</Badge>{rule.protocol && <Badge tone="neutral">{rule.protocol.toUpperCase()}</Badge>}</div>
      </header>
      <dl className="wan-lb-facts">
        <div><dt>入接口</dt><dd className="mono">{rule.inboundInterface || '未配置'}</dd></div>
        <div><dt>来源匹配</dt><dd>{matcherText(rule.source)}</dd></div>
        <div><dt>目的匹配</dt><dd>{matcherText(rule.destination)}</dd></div>
        <div><dt>线路 / 权重</dt><dd>{rule.interfaces.length > 0 ? rule.interfaces.map((path) => `${path.interface}${path.weight != null ? ` × ${path.weight}` : ''}`).join('、') : '未配置'}</dd></div>
        {rule.limit && <div><dt>包速率限制</dt><dd className="mono">{[rule.limit.rate && `rate ${rule.limit.rate}`, rule.limit.burst && `burst ${rule.limit.burst}`, rule.limit.period, rule.limit.threshold && `threshold ${rule.limit.threshold}`].filter(Boolean).join(' · ') || '已配置'}</dd></div>}
      </dl>
      {rule.unsupported.length > 0 && <div className="wan-lb-unknown"><span>仅原样标记、未解释的字段代码：</span>{rule.unsupported.map((code) => <code key={code}>{code}</code>)}</div>}
    </article>
  );
}

function WanLoadBalancingPanel({ lb }: { lb: WanLoadBalancing }) {
  return (
    <section className="card wan-lb" aria-label="WAN负载均衡只读观测">
      <div className="card-head">
        <div>
          <div className="card-title"><Activity size={16} aria-hidden="true" />WAN 负载均衡与健康策略</div>
          <div className="card-sub">只读解析 VyOS <code>load-balancing wan</code>；不修改权重、主备、探测目标、脚本或会话表</div>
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
            {lb.interfaceHealth.length === 0 ? <p className="wan-lb-note">未配置 interface-health；未设置探测的线路由 VyOS 使用默认可用性假设，本页不推断其健康。</p> : (
              <div className="wan-lb-health-grid">
                {lb.interfaceHealth.map((item) => (
                  <article className="wan-lb-health" key={item.interface}>
                    <header><strong className="mono">{item.interface}</strong><Badge tone="neutral">只读配置</Badge></header>
                    <dl>
                      <div><dt>下一跳</dt><dd className="mono">{item.nexthop || '未配置'}</dd></div>
                      <div><dt>失败阈值</dt><dd>{item.failureCount ?? '默认'}</dd></div>
                      <div><dt>成功恢复阈值</dt><dd>{item.successCount ?? '默认'}</dd></div>
                    </dl>
                    {item.tests.length > 0 ? <ul>{item.tests.map((test) => <li key={test.id}>#{test.id} <strong>{test.type || '未指定类型'}</strong>{test.target ? <code>{test.target}</code> : null}{test.respTimeSeconds != null && <span>响应≤{test.respTimeSeconds}s</span>}{test.ttlLimit != null && <span>TTL≤{test.ttlLimit}</span>}{test.customScript && <span>自定义脚本已配置（不回显路径/内容）</span>}</li>)}</ul> : <span className="wan-lb-muted">未配置自定义 test，使用 VyOS 默认健康探测。</span>}
                  </article>
                ))}
              </div>
            )}
            <div className="wan-lb-section-title">负载均衡与分流规则 <span>{lb.rules.length} 条</span></div>
            {lb.rules.length === 0 ? <p className="wan-lb-note">未配置规则；该状态下不会有 Vantage 定义的流量均衡策略。</p> : <div className="wan-lb-rules">{lb.rules.map((rule) => <WanBalanceRuleCard key={rule.id} rule={rule} />)}</div>}
          </>
        )}
        {lb.unsupported.length > 0 && <div className="wan-lb-unknown"><span>顶层未建模字段代码（仅名称）：</span>{lb.unsupported.map((code) => <code key={code}>{code}</code>)}</div>}
        <p className="wan-lb-note"><Info size={13} aria-hidden="true" /><span>{lb.notice} 仅展示配置，不读取运行中线路权重/实时健康状态；实际拨号与内核出口见上方会话与概览。</span></p>
      </div>
    </section>
  );
}

function WanRoadmap({ reason }: { reason?: string | null }) {
  return (
    <section className="card wan-roadmap" aria-label="多拨聚合能力边界说明">
      <div className="card-head">
        <div>
          <div className="card-title"><Route size={16} aria-hidden="true" />多拨聚合路线</div>
          <div className="card-sub">能力边界说明：态势数据只读；受控写入仅限已有会话的说明、MTU 与启停，其余规划项尚未开放</div>
        </div>
        <Badge tone="neutral"><LockKeyhole size={12} aria-hidden="true" />边界说明</Badge>
      </div>
      <div className="card-body wan-roadmap-body">
        <div className="wan-roadmap-cols">
          <div className="wan-roadmap-col">
            <div className="wan-roadmap-head">
              <CheckCircle2 size={14} aria-hidden="true" />
              <h4>已支持 · 观测与窄写入</h4>
              <Badge tone="success" dot>当前可用</Badge>
            </div>
            <ul className="wan-roadmap-list">
              <li><strong>已有 PPPoE 会话受控编辑</strong>：仅说明、MTU（576–9000 或清空恢复默认）与启用状态；经变更中心暂存、差异查看、guardd 提交确认与超时自动回滚。不读取或修改认证凭据，不新增/删除会话。</li>
              <li>通用版本与拨号语法证据：依据 VyOS 版本文本与配置中已知字段，提示预期方言、实际方言及不一致；未知版本不臆测，不执行迁移。</li>
              <li>PPPoE 会话清单、启用配置与健康判定（已连接 / 未连接 / 拨号中或未连通 / 已禁用 / 未知）。</li>
              <li>每条线路的来源物理口、MTU、拨号模式、IPv6 与默认路由配置、认证是否已配置（仅布尔）。</li>
              <li>运行态动态地址、实时速率、累计流量、错误与丢包；无事实时明确标注未采集。</li>
              <li>内核 IPv4 / IPv6 默认出口与多 WAN 判定。</li>
              <li>VyOS <code>load-balancing wan</code> 的只读投影：线路健康探测、权重/主备/排除规则、来源与目的匹配及未建模字段提示。</li>
            </ul>
          </div>
          <div className="wan-roadmap-col is-planned">
            <div className="wan-roadmap-head">
              <Clock3 size={14} aria-hidden="true" />
              <h4>规划中 · 尚未开放</h4>
              <Badge tone="neutral" dot>未开放</Badge>
            </div>
            <ul className="wan-roadmap-list">
              <li><strong>完整多拨编排</strong>：通过 Vault 引用安全新增/删除 PPPoE 会话与认证配置，写入源接口、默认路由、按需拨号/自动重拨及 IPv6 参数。</li>
              <li><strong>负载均衡写入</strong>：多线路带宽聚合、策略路由与流量分流的创建/修改及生效验证。</li>
              <li><strong>故障切换</strong>：链路探测、自动切换默认出口与故障恢复回切。</li>
            </ul>
          </div>
        </div>
        <p className="wan-roadmap-reason">
          <Info size={13} aria-hidden="true" />
          <span>{reason || 'WAN 态势为只读；不支持新增、删除 PPPoE 会话、认证凭据、拨号/断开、默认路由、源接口、IPv6 或负载均衡写入。'}</span>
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
        description="运行态势只读；已有会话的说明、MTU 与启停可经变更中心受控提交，不提供拨号、新增/删除或负载均衡写入。"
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
          <Notice tone="info" compact title="WAN 观测接口不可用（旧版后端）">
            当前后端未声明 WAN 观测能力，<code>/api/wan</code> 由新版 Go API 提供。本页不会自动探测不存在的接口，因此不会反复产生 404；升级后端后，这里将展示只读的 PPPoE 会话、健康状态与运行态。
          </Notice>
          <div className="wan-unavailable">
            <section className="card wan-empty-card">
              <EmptyState
                icon={RadioTower}
                title="尚无可用的 WAN 观测"
                description="WAN 与 PPPoE 态势只读展示依赖新版后端。当前仍可正常使用接口、路由与流量等既有功能，页面不会伪造会话或运行态。"
              />
            </section>
            <WanRoadmap />
          </div>
        </>
      )}

      {backendSupportsWan && (
        <>
          {wan.loading && !data && <LoadingState label="正在读取 WAN 与 PPPoE 会话态势…" rows={6} />}
          {wan.error && !data && <ErrorState message={wan.error} onRetry={wan.refetch} />}
          {data && (
            <>
              {wan.error && (
                <Notice tone="warning" compact title="刷新 WAN 态势失败">
                  {wan.error} 已保留上次读取的观测，可能不是最新。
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
                      description="演示环境不模拟多拨会话或写入，不包含演示运行态与速率；连接真实 VyOS 设备后，将展示实际 PPPoE 会话，并按权限提供已有会话的受控编辑。"
                    />
                  ) : (
                    <EmptyState
                      icon={RadioTower}
                      title="尚未配置 PPPoE 会话"
                      description="在 VyOS running config 的 interfaces pppoe 中配置会话后，这里会展示每条线路的态势。本页不伪造会话、不提供新增/删除或凭据写入；已有会话的说明、MTU 与启停只能经变更中心受控提交。"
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
                <span>观测数据生成于 {formatDateTime(data.generatedAt, true)}（本地时间）；点击“刷新”获取最新运行态，本页不自动轮询。编辑操作只暂存到变更中心，须另行应用并确认。</span>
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
