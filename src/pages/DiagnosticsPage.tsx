import { useState, type FormEvent } from 'react';
import { Activity, CheckCircle2, Clock, Globe2, Hash, Play, Power, Route, Server, ShieldCheck, XCircle } from 'lucide-react';
import { Badge, Notice, PageHeader, Spinner } from '../components/ui';
import { api, errorMessage } from '../api';
import { useAuth, canWrite } from '../context/AuthContext';
import { useDocumentTitle } from '../components/AppShell';
import { formatTime } from '../lib/format';
import type { DiagnosticKind, DiagnosticResult, DnsRecordType, OperatingMode, WolResult } from '../../shared/types';

const TOOLS: Record<DiagnosticKind, { label: string; title: string; description: string; icon: typeof Activity; placeholder: string; button: string }> = {
  ping: { label: 'Ping', title: 'ICMP 连通性探测', description: '发送少量 ICMP Echo 请求，检查目标是否可达以及延迟与丢包。', icon: Activity, placeholder: '192.0.2.10 或 edge-gw-01.example', button: '开始 Ping' },
  traceroute: { label: '路由追踪', title: '路径追踪（Traceroute）', description: '逐跳观察到达目标经过的网关与延迟，帮助定位中断或绕路。', icon: Route, placeholder: '192.0.2.10 或 nas.finance.example', button: '开始追踪' },
  dns: { label: 'DNS 查询', title: 'DNS 记录解析', description: '查询 A / AAAA / CNAME / MX / TXT / NS 记录，核对域名解析与邮件配置。', icon: Globe2, placeholder: 'nas.finance.example', button: '查询 DNS' },
  tcp: { label: 'TCP 端口', title: 'TCP 端口连通性', description: '对指定主机端口完成 TCP 三次握手后立即关闭，用于验证服务暴露与防火墙策略。', icon: Hash, placeholder: '192.0.2.10 或 service.example', button: '测试连接' },
};

const ORDER: DiagnosticKind[] = ['ping', 'traceroute', 'dns', 'tcp'];
const DNS_TYPES: DnsRecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS'];

export function DiagnosticsPage() {
  useDocumentTitle('网络诊断');
  const { user, mode: authMode } = useAuth();
  const mode: OperatingMode = authMode ?? 'demo';
  const allowed = canWrite(user?.role);
  const [kind, setKind] = useState<DiagnosticKind>('ping');
  const [host, setHost] = useState('');
  const [count, setCount] = useState(3);
  const [maxHops, setMaxHops] = useState(8);
  const [recordType, setRecordType] = useState<DnsRecordType>('A');
  const [port, setPort] = useState('443');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DiagnosticResult | null>(null);
  const [history, setHistory] = useState<DiagnosticResult[]>([]);
  const [wolMac, setWolMac] = useState('');
  const [wolBroadcast, setWolBroadcast] = useState('');
  const [wolRunning, setWolRunning] = useState(false);
  const [wolResult, setWolResult] = useState<WolResult | null>(null);
  const [wolError, setWolError] = useState<string | null>(null);
  const tool = TOOLS[kind];

  const sendWake = async (event: FormEvent) => {
    event.preventDefault();
    if (!allowed || wolRunning) return;
    setWolRunning(true);
    setWolError(null);
    try {
      const response = await api<WolResult>('/tools/wol', { method: 'POST', body: { mac: wolMac.trim(), broadcast: wolBroadcast.trim() || undefined } });
      setWolResult(response);
    } catch (err) {
      setWolError(errorMessage(err));
    } finally {
      setWolRunning(false);
    }
  };

  const switchKind = (next: DiagnosticKind) => {
    setKind(next);
    setError(null);
    setResult(null);
  };

  const run = async (event: FormEvent) => {
    event.preventDefault();
    if (!allowed || running) return;
    setRunning(true);
    setError(null);
    try {
      const body = kind === 'ping'
        ? { host: host.trim(), count }
        : kind === 'traceroute'
          ? { host: host.trim(), maxHops }
          : kind === 'dns'
            ? { hostname: host.trim(), type: recordType }
            : { host: host.trim(), port: Number(port) };
      const next = await api<DiagnosticResult>(`/diagnostics/${kind}`, { method: 'POST', body });
      setResult(next);
      setHistory((items) => [next, ...items].slice(0, 8));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="page diagnostics-page">
      <PageHeader eyebrow={<><Activity size={13} /> NETWORK · DIAGNOSTICS</>} title="网络诊断" description="把排障常用工具集中到控制台：Ping、路由追踪、DNS 解析与 TCP 端口探测。每次诊断都会记录操作人、目标与结果摘要到审计日志。" />
      {mode === 'demo' ? (
        <Notice tone="info" compact>当前为演示模式：诊断结果是确定性合成数据，<b>不会向目标发送真实网络包</b>。每条结果均标注“演示模拟”。</Notice>
      ) : (
        <Notice tone="warning" compact>实时模式：探测由 <b>Vantage 控制台主机</b> 发出，而不是在 VyOS 路由器本机执行；结果取决于控制台主机的网络、DNS 与防火墙，且服务器需已安装系统 <code>ping</code> / <code>tracert</code>（Linux 为 <code>traceroute</code>）。TCP/DNS 使用 Node.js 原生网络能力，不调用 shell。</Notice>
      )}
      {!allowed && <Notice tone="info" compact>当前账号为只读访客，不能发起主动网络探测；管理员与操作员可使用诊断工具。</Notice>}

      <section className="diag-tool-grid" aria-label="诊断工具">
        {ORDER.map((item) => {
          const info = TOOLS[item];
          const Icon = info.icon;
          return (
            <button key={item} type="button" className={`diag-tool-card ${kind === item ? 'is-active' : ''}`} onClick={() => switchKind(item)} aria-pressed={kind === item}>
              <span className="diag-tool-icon"><Icon size={19} /></span>
              <span><strong>{info.title}</strong><em>{info.description}</em></span>
            </button>
          );
        })}
      </section>

      <div className="diag-layout">
        <section className="card diag-console">
          <header className="diag-console-head">
            <span className="diag-terminal-mark"><Server size={18} /></span>
            <div><h2>{tool.title}</h2><p>{tool.description}</p></div>
            <Badge tone={mode === 'demo' ? 'info' : 'success'}>{mode === 'demo' ? '演示模拟' : '控制台主机实测'}</Badge>
          </header>
          <form className="diag-form" onSubmit={(event) => void run(event)}>
            <label className="field diag-target-field">
              <span className="field-label">{kind === 'dns' ? '域名' : kind === 'tcp' ? '目标主机' : '目标主机名或 IP'} <em>*</em></span>
              <input className="input mono" value={host} onChange={(event) => setHost(event.target.value)} placeholder={tool.placeholder} maxLength={253} spellCheck={false} disabled={!allowed || running} aria-label="诊断目标" />
              <span className="field-hint">仅接受 IPv4 / IPv6 地址或合法主机名；不接受 URL、空格或命令行参数。</span>
            </label>
            <div className="diag-options">
              {kind === 'ping' && (
                <label className="field"><span className="field-label">探测次数</span><select className="select" value={count} onChange={(event) => setCount(Number(event.target.value))} disabled={!allowed || running}>{[1, 2, 3, 4].map((value) => <option key={value} value={value}>{value} 次</option>)}</select></label>
              )}
              {kind === 'traceroute' && (
                <label className="field"><span className="field-label">最大跳数</span><select className="select" value={maxHops} onChange={(event) => setMaxHops(Number(event.target.value))} disabled={!allowed || running}>{[4, 8, 12, 16].map((value) => <option key={value} value={value}>{value} 跳</option>)}</select></label>
              )}
              {kind === 'dns' && (
                <label className="field"><span className="field-label">记录类型</span><select className="select" value={recordType} onChange={(event) => setRecordType(event.target.value as DnsRecordType)} disabled={!allowed || running}>{DNS_TYPES.map((value) => <option key={value} value={value}>{value}</option>)}</select></label>
              )}
              {kind === 'tcp' && (
                <label className="field"><span className="field-label">TCP 端口</span><input className="input mono" type="number" min={1} max={65535} value={port} onChange={(event) => setPort(event.target.value)} disabled={!allowed || running} /></label>
              )}
              <button type="submit" className="btn btn-primary diag-run" disabled={!allowed || running || !host.trim()}>{running ? <Spinner size={15} /> : <Play size={15} />}{running ? '正在探测…' : tool.button}</button>
            </div>
          </form>
          {error && <Notice tone="danger">{error}</Notice>}
          {result ? (
            <div className={`diag-result ${result.ok ? 'is-ok' : 'is-fail'}`} aria-live="polite" data-diag-result={result.ok ? 'ok' : 'fail'}>
              <div className="diag-result-head">
                <span className="diag-result-icon">{result.ok ? <CheckCircle2 size={20} /> : <XCircle size={20} />}</span>
                <div><strong>{result.ok ? '探测完成' : '探测未成功'}</strong><p>{result.summary}</p></div>
                <Badge tone={result.ok ? 'success' : 'danger'} dot>{result.ok ? '成功' : '失败'}</Badge>
              </div>
              <div className="diag-result-meta"><span><Clock size={13} /> {result.durationMs} ms</span><span>{result.target}</span><span>{result.simulated ? 'demo-simulator · 未发送真实流量' : 'console-host · 实测'}</span></div>
              {result.fields.length > 0 && <dl className="diag-fields">{result.fields.map((field) => <div key={field.label}><dt>{field.label}</dt><dd className="mono">{field.value}</dd></div>)}</dl>}
              <pre className="diag-output mono" aria-label="诊断原始输出">{result.lines.length > 0 ? result.lines.join('\n') : '（无输出）'}</pre>
            </div>
          ) : (
            <div className="diag-placeholder"><Activity size={24} /><strong>等待诊断请求</strong><p>填写目标后点击“{tool.button}”。结果、关键指标与原始输出会显示在这里。</p></div>
          )}
        </section>

        <aside className="card diag-history">
          <div className="card-head"><div><h2>最近探测</h2><p>本页面本次打开的会话记录，最多保留 8 条。</p></div><Badge tone="neutral">{history.length}</Badge></div>
          {history.length === 0 ? (
            <div className="diag-history-empty"><ShieldCheck size={22} /><p>尚无探测记录</p></div>
          ) : (
            <div className="diag-history-list">
              {history.map((item, index) => (
                <button key={`${item.startedAt}-${index}`} type="button" className="diag-history-row" onClick={() => { setResult(item); setKind(item.kind); }}>
                  <span className={`diag-history-dot ${item.ok ? 'is-ok' : 'is-fail'}`} />
                  <span><strong>{TOOLS[item.kind].label} · <code className="mono">{item.target}</code></strong><em>{item.summary}</em></span>
                  <time>{formatTime(item.startedAt, true)}</time>
                </button>
              ))}
            </div>
          )}
          <div className="diag-history-note"><ShieldCheck size={14} /><span>诊断只读执行，不修改路由器或 Vantage 配置；目标与结果摘要写入管理员可查看的操作审计，操作员不能在审计页查看。</span></div>
        </aside>
      </div>

      <section className="card diag-wol" aria-label="Wake-on-LAN 网络唤醒">
        <div className="diag-wol-head">
          <span className="diag-terminal-mark"><Power size={18} /></span>
          <div><h2>Wake-on-LAN 网络唤醒</h2><p>向同一二层网络内的网卡发送标准 102 字节魔术包。适合远程唤醒 NAS、台式机或瘦客户端；UDP 没有回执，发送成功不代表设备一定开机。</p></div>
          <Badge tone={mode === 'demo' ? 'info' : 'success'}>{mode === 'demo' ? '演示模拟' : '控制台主机发包'}</Badge>
        </div>
        <form className="diag-wol-form" onSubmit={(event) => void sendWake(event)}>
          <label className="field">
            <span className="field-label">目标网卡 MAC <em>*</em></span>
            <input className="input mono" value={wolMac} onChange={(event) => setWolMac(event.target.value)} placeholder="A8:60:B6:1C:4E:21" maxLength={32} spellCheck={false} disabled={!allowed || wolRunning} aria-label="唤醒目标 MAC" />
          </label>
          <label className="field">
            <span className="field-label">定向广播地址（可选）</span>
            <input className="input mono" value={wolBroadcast} onChange={(event) => setWolBroadcast(event.target.value)} placeholder="默认 255.255.255.255；跨网段填如 10.10.10.255" maxLength={45} spellCheck={false} disabled={!allowed || wolRunning} aria-label="唤醒广播地址" />
          </label>
          <button type="submit" className="btn btn-primary diag-run" disabled={!allowed || wolRunning || !wolMac.trim()}><Power size={15} />{wolRunning ? '正在发送…' : '发送魔术包'}</button>
        </form>
        {wolError && <Notice tone="danger">{wolError}</Notice>}
        {wolResult && (
          <div className={`diag-wol-result ${wolResult.simulated ? 'is-simulated' : 'is-live'}`} role="status">
            <strong>{wolResult.summary}</strong>
            <span className="mono">{wolResult.mac} → {wolResult.broadcast}:{wolResult.port} · {wolResult.simulated ? '模拟数据，未发包' : `${wolResult.bytesSent} 字节已交给 UDP 套接字`} · {wolResult.durationMs} ms</span>
            {wolResult.warning && <p>{wolResult.warning}</p>}
          </div>
        )}
        <p className="diag-wol-note"><ShieldCheck size={13} /> 仅管理员与操作员可用，每来源每分钟最多 10 次并写入审计。先确认目标与 Vantage 主机在同一广播域，且 BIOS、操作系统和网卡均启用 Wake-on-LAN；跨 VLAN 需要路由器配置定向广播转发。</p>
      </section>
    </div>
  );
}
