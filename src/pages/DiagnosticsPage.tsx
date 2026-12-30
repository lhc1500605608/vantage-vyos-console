import { useState, type FormEvent } from 'react';
import { Activity, CheckCircle2, Clock, Globe2, Hash, Play, Power, Route, Server, ShieldCheck, XCircle } from 'lucide-react';
import { Badge, Notice, PageHeader, Spinner } from '../components/ui';
import { WolTargetsPanel } from '../components/WolTargetsPanel';
import { api, errorMessage } from '../api';
import { useAuth, canWrite } from '../context/AuthContext';
import { useDocumentTitle } from '../components/AppShell';
import { formatTime } from '../lib/format';
import type { DiagnosticKind, DiagnosticResult, DnsRecordType, OperatingMode, WolResult } from '../../shared/types';

const TOOLS: Record<DiagnosticKind, { label: string; title: string; description: string; icon: typeof Activity; placeholder: string; button: string }> = {
  ping: { label: 'Ping', title: 'ICMP 连通性探测', description: 'ICMP 可达性、延迟与丢包', icon: Activity, placeholder: '192.0.2.10 或 edge-gw-01.example', button: '开始 Ping' },
  traceroute: { label: '路由追踪', title: '路径追踪（Traceroute）', description: '逐跳路径与网关延迟', icon: Route, placeholder: '192.0.2.10 或 nas.finance.example', button: '开始追踪' },
  dns: { label: 'DNS 查询', title: 'DNS 记录解析', description: 'A / AAAA / CNAME / MX / TXT / NS 解析', icon: Globe2, placeholder: 'nas.finance.example', button: '查询 DNS' },
  tcp: { label: 'TCP 端口', title: 'TCP 端口连通性', description: 'TCP 端口握手探测', icon: Hash, placeholder: '192.0.2.10 或 service.example', button: '测试连接' },
};

const ORDER: DiagnosticKind[] = ['ping', 'traceroute', 'dns', 'tcp'];
const DNS_TYPES: DnsRecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS'];
const LIVE_ORIGIN_HINT = '探测由控制台主机发出，结果取决于其网络与防火墙。';
// Environment mode is presented once in the global top bar, not repeated on every probe line.
const probeText = (text: string): string => text
  .replace(/（演示模拟）/g, '')
  .replace(/^(?:演示模拟|模拟结果)：/, '')
  .replace(/，且演示结果不代表设备真实唤醒/, '');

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
    setWolResult(null);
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
      <PageHeader title="网络诊断" description="连通性探测与网络唤醒工具" />
      {!allowed && <Notice tone="info" compact>只读访客无法发起探测或发送唤醒包。</Notice>}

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
            <div><h2>{tool.title}</h2></div>
          </header>
          <form className="diag-form" onSubmit={(event) => void run(event)}>
            <label className="field diag-target-field">
              <span className="field-label">{kind === 'dns' ? '域名' : kind === 'tcp' ? '目标主机' : '目标主机名或 IP'} <em>*</em></span>
              <input className="input mono" value={host} onChange={(event) => setHost(event.target.value)} placeholder={tool.placeholder} maxLength={253} spellCheck={false} disabled={!allowed || running} aria-label="诊断目标" />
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
              {mode === 'live' && (
                <span className="diag-origin" role="note" title={LIVE_ORIGIN_HINT} aria-label={LIVE_ORIGIN_HINT}>
                  <Server size={12} aria-hidden="true" />控制台主机发出
                </span>
              )}
            </div>
          </form>
          {error && <Notice tone="danger">{error}</Notice>}
          {result ? (
            <div className={`diag-result ${result.ok ? 'is-ok' : 'is-fail'}`} aria-live="polite" data-diag-result={result.ok ? 'ok' : 'fail'}>
              <div className="diag-result-head">
                <span className="diag-result-icon">{result.ok ? <CheckCircle2 size={20} /> : <XCircle size={20} />}</span>
                <div><strong>{result.ok ? '探测完成' : '探测未成功'}</strong><p>{probeText(result.summary)}</p></div>
                <Badge tone={result.ok ? 'success' : 'danger'} dot>{result.ok ? '成功' : '失败'}</Badge>
              </div>
              <div className="diag-result-meta"><span><Clock size={13} aria-hidden="true" /> {result.durationMs} ms</span><span>{result.target}</span></div>
              {result.fields.length > 0 && <dl className="diag-fields">{result.fields.map((field) => <div key={field.label}><dt>{field.label}</dt><dd className="mono">{field.value}</dd></div>)}</dl>}
              <pre className="diag-output mono" aria-label="诊断原始输出">{result.lines.length > 0 ? result.lines.map(probeText).join('\n') : '（无输出）'}</pre>
            </div>
          ) : (
            <div className="diag-placeholder"><Activity size={24} /><strong>等待诊断请求</strong><p>填写目标后点击“{tool.button}”。</p></div>
          )}
        </section>

        <aside className="card diag-history">
          <div className="card-head"><div><h2>最近探测</h2><p>本次会话 · 最多保留 8 条</p></div><Badge tone="neutral">{history.length}</Badge></div>
          {history.length === 0 ? (
            <div className="diag-history-empty"><ShieldCheck size={22} /><p>暂无探测记录。</p></div>
          ) : (
            <div className="diag-history-list">
              {history.map((item, index) => (
                <button key={`${item.startedAt}-${index}`} type="button" className="diag-history-row" onClick={() => { setResult(item); setKind(item.kind); }}>
                  <span className={`diag-history-dot ${item.ok ? 'is-ok' : 'is-fail'}`} />
                  <span><strong>{TOOLS[item.kind].label} · <code className="mono">{item.target}</code></strong><em>{probeText(item.summary)}</em></span>
                  <time>{formatTime(item.startedAt, true)}</time>
                </button>
              ))}
            </div>
          )}
          <div className="diag-history-note"><ShieldCheck size={14} aria-hidden="true" /><span>只读操作，不修改配置；探测目标与结果摘要会记入审计日志。</span></div>
        </aside>
      </div>

      <section className="card diag-wol" aria-label="Wake-on-LAN 网络唤醒">
        <div className="diag-wol-head">
          <span className="diag-terminal-mark"><Power size={18} /></span>
          <div><h2>Wake-on-LAN 网络唤醒</h2><p>保存并绑定局域网设备，一键发送 UDP 魔术包。</p></div>
        </div>
        <WolTargetsPanel
          allowed={allowed}
          onWoke={(next) => { setWolError(null); setWolResult(next); }}
          onWakeError={(message) => { setWolResult(null); setWolError(message); }}
        />
        <div className="diag-wol-divider" role="presentation" />
        <div className="diag-wol-subhead">
          <h3>快速唤醒（不保存）</h3>
          <span>临时向任意 MAC 发送一次魔术包，不写入设备列表。</span>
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
            <strong>{probeText(wolResult.summary)}</strong>
            <span className="mono">
              {wolResult.mac} → {wolResult.broadcast}:{wolResult.port}
              {!wolResult.simulated && ` · 已发送 ${wolResult.bytesSent} 字节`}
              {' · '}{wolResult.durationMs} ms
            </span>
            {wolResult.warning && <p>{probeText(wolResult.warning)}</p>}
          </div>
        )}
        <p className="diag-wol-note"><ShieldCheck size={13} aria-hidden="true" /> UDP 无回执，发送成功不代表设备已开机。</p>
      </section>
    </div>
  );
}
