import { execFile } from 'node:child_process';
import { Resolver } from 'node:dns/promises';
import { existsSync } from 'node:fs';
import { isIP, createConnection } from 'node:net';
import { posix, win32 } from 'node:path';
import { z } from 'zod';
import type { DiagnosticKind, DiagnosticResult, DnsRecordType, OperatingMode } from '../shared/types';
import { AppError } from './errors';

const targetInput = z.string().trim().min(1, '请输入目标主机名或 IP 地址').max(253, '目标长度不能超过 253 个字符');
const pingSchema = z.object({ host: targetInput, count: z.number().int().min(1).max(4).optional() }).strict();
const traceSchema = z.object({ host: targetInput, maxHops: z.number().int().min(1).max(16).optional() }).strict();
const dnsSchema = z.object({ hostname: targetInput, type: z.enum(['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS']) }).strict();
const tcpSchema = z.object({ host: targetInput, port: z.number().int().min(1).max(65535) }).strict();

export type SystemExecutable = 'ping' | 'traceroute';

export interface ExecutableResolveOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  fileExists?: (candidate: string) => boolean;
}

const UNIX_PING_CANDIDATES = ['/usr/bin/ping', '/bin/ping', '/usr/sbin/ping', '/sbin/ping'];
const DARWIN_PING_CANDIDATES = ['/sbin/ping', '/usr/sbin/ping', '/usr/bin/ping', '/bin/ping'];
const UNIX_TRACEROUTE_CANDIDATES = ['/usr/bin/traceroute', '/usr/sbin/traceroute', '/bin/traceroute', '/sbin/traceroute'];
const DARWIN_TRACEROUTE_CANDIDATES = ['/usr/sbin/traceroute', '/sbin/traceroute', '/usr/bin/traceroute', '/bin/traceroute'];

function windowsSystemRoot(value: string | undefined, fallback: string): string {
  const root = value?.trim() ?? '';
  if (!root || root.length > 260 || /[\0\r\n]/.test(root) || !win32.isAbsolute(root)) return fallback;
  return root;
}

/** Fixed absolute locations for system diagnostic binaries; never derived from request input or PATH. */
export function systemExecutableCandidates(
  name: SystemExecutable,
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
): string[] {
  if (platform === 'win32') {
    const root = windowsSystemRoot(env.SystemRoot || env.windir, 'C:\\Windows');
    return [win32.join(root, 'System32', name === 'ping' ? 'ping.exe' : 'tracert.exe')];
  }
  const darwin = platform === 'darwin';
  if (name === 'ping') return [...(darwin ? DARWIN_PING_CANDIDATES : UNIX_PING_CANDIDATES)];
  return [...(darwin ? DARWIN_TRACEROUTE_CANDIDATES : UNIX_TRACEROUTE_CANDIDATES)];
}

/** Resolve a system diagnostic binary to an existing absolute path, or null when none of the fixed locations exist. */
export function resolveSystemExecutable(name: SystemExecutable, options: ExecutableResolveOptions = {}): string | null {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const fileExists = options.fileExists ?? existsSync;
  const isAbsolute = platform === 'win32' ? win32.isAbsolute : posix.isAbsolute;
  return systemExecutableCandidates(name, platform, env).find((candidate) => isAbsolute(candidate) && fileExists(candidate)) ?? null;
}

function parseInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const result = schema.safeParse(input);
  if (!result.success) throw new AppError(400, 'VALIDATION_ERROR', result.error.issues[0]?.message ?? '诊断参数无效。');
  return result.data;
}

/** Accepts IP literals or RFC-style hostnames; rejects whitespace, shell metacharacters and malformed labels. */
export function normalizeDiagnosticHost(raw: string): string {
  const value = raw.trim().replace(/\.$/, '');
  if (isIP(value) !== 0) return value.toLowerCase();
  if (!value || value.length > 253) throw new AppError(400, 'VALIDATION_ERROR', '目标主机名或 IP 地址无效。');
  const labels = value.split('.');
  if (labels.some((label) => !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label))) {
    throw new AppError(400, 'VALIDATION_ERROR', '目标必须是有效的 IPv4/IPv6 地址或主机名（仅字母、数字、连字符与点）。');
  }
  return value.toLowerCase();
}

function stableHash(text: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function isSimulatedOffline(host: string): boolean {
  const value = host.toLowerCase();
  return value.includes('offline') || value.includes('unreachable') || value.endsWith('.invalid') || value.endsWith('.down');
}

function simulatedIp(host: string, seed = 0): string {
  if (isIP(host) === 4) return host;
  if (isIP(host) === 6) return host;
  if (host === 'localhost') return '127.0.0.1';
  const hash = stableHash(`${host}:${seed}`);
  return `203.0.113.${10 + (hash % 230)}`;
}

function baseResult(mode: OperatingMode, kind: DiagnosticKind, target: string, startedAt: number): DiagnosticResult {
  return {
    kind,
    target,
    mode,
    source: mode === 'demo' ? 'demo-simulator' : 'console-host',
    simulated: mode === 'demo',
    ok: false,
    startedAt,
    durationMs: 0,
    summary: '',
    fields: [],
    lines: [],
    error: null,
  };
}

function simulatedPing(host: string, count: number, startedAt: number): DiagnosticResult {
  const result = baseResult('demo', 'ping', host, startedAt);
  const hash = stableHash(`ping:${host}`);
  const offline = isSimulatedOffline(host);
  const avg = Number((2 + (hash % 2300) / 100).toFixed(2));
  const jitter = Number((avg * 0.18).toFixed(2));
  result.durationMs = Number((avg * count + 4 + (hash % 9)).toFixed(2));
  result.ok = !offline;
  result.summary = offline ? '模拟结果：目标不可达，100% 丢包。' : `模拟结果：${count} 个探测全部收到回复，平均 ${avg} ms。`;
  const rawFields: [string, string][] = offline
    ? [['发送', String(count)], ['收到', '0'], ['丢包率', '100%']]
    : [
        ['发送', String(count)],
        ['收到', String(count)],
        ['丢包率', '0%'],
        ['最短 RTT', `${Math.max(0.1, avg - jitter).toFixed(2)} ms`],
        ['平均 RTT', `${avg} ms`],
        ['最长 RTT', `${(avg + jitter).toFixed(2)} ms`],
      ];
  result.fields = rawFields.map(([label, value]) => ({ label, value }));
  result.lines = offline
    ? Array.from({ length: count }, (_, index) => `模拟请求 ${index + 1}：请求超时。`)
    : Array.from({ length: count }, (_, index) => {
        const rtt = Number((avg + ((stableHash(`${host}:${index}`) % 100) / 100 - 0.5) * jitter * 2).toFixed(2));
        return `64 bytes from ${simulatedIp(host)}: icmp_seq=${index + 1} ttl=57 time=${Math.max(0.12, rtt).toFixed(2)} ms（演示模拟）`;
      });
  return result;
}

function simulatedTraceroute(host: string, maxHops: number, startedAt: number): DiagnosticResult {
  const result = baseResult('demo', 'traceroute', host, startedAt);
  const hash = stableHash(`trace:${host}`);
  const offline = isSimulatedOffline(host);
  const destination = simulatedIp(host, 3);
  const gateway = isIP(host) === 6 ? 'fe80::1' : '10.10.10.1';
  const path = [gateway, '172.16.0.1', '203.0.113.1', destination];
  result.lines = [];
  if (offline) {
    result.lines = ['1  10.10.10.1  0.82 ms（演示模拟）', '2  *  *  *', `3  *  *  *  目标 ${host} 未响应（演示模拟）`];
    result.durationMs = 3080;
    result.summary = '模拟结果：追踪在中间跳后超时，目标不可达。';
    result.fields = [{ label: '观察到跳数', value: '1' }, { label: '目标响应', value: '否' }];
    return result;
  }
  const hops = Math.min(maxHops, 2 + (hash % 3));
  let total = 0;
  for (let index = 0; index < hops; index += 1) {
    const latency = Number((0.4 + ((stableHash(`${host}:hop:${index}`) % 1900) / 100)).toFixed(2));
    total += latency;
    const address = index === hops - 1 ? destination : path[index % (path.length - 1)];
    const label = index === hops - 1 ? `${address}  ${latency.toFixed(2)} ms（目标，演示模拟）` : `${address}  ${latency.toFixed(2)} ms（演示模拟）`;
    result.lines.push(`${index + 1}  ${label}`);
  }
  result.ok = true;
  result.durationMs = Math.round(total * 3 + 12);
  result.summary = `模拟结果：经过 ${hops} 跳到达 ${host}。`;
  result.fields = [{ label: '观察到的跳数', value: String(hops) }, { label: '目标地址', value: destination }];
  return result;
}

function simulatedDns(hostname: string, type: DnsRecordType, startedAt: number): DiagnosticResult {
  const result = baseResult('demo', 'dns', hostname, startedAt);
  const hash = stableHash(`${type}:${hostname}`);
  const offline = isSimulatedOffline(hostname);
  let records: string[] = [];
  if (!offline) {
    if (type === 'A') records = [simulatedIp(hostname), simulatedIp(hostname, 2)];
    else if (type === 'AAAA') records = [`2001:db8::${(hash % 0xffff).toString(16)}:${(stableHash(hostname) % 0xffff).toString(16)}`];
    else if (type === 'CNAME') records = [`${hostname.split('.')[0]}-edge.cdn.example.`];
    else if (type === 'MX') records = [`10 mail1.${hostname}.`, `20 mail2.${hostname}.`];
    else if (type === 'TXT') records = ['"v=spf1 include:mail.example -all"', '"vantage-demo-verification=simulated"'];
    else records = [`ns1.${hostname}.`, `ns2.${hostname}.`];
  }
  result.durationMs = 4 + (hash % 86);
  result.ok = records.length > 0;
  result.summary = offline ? `模拟结果：${hostname} 未找到 ${type} 记录。` : `模拟结果：解析到 ${records.length} 条 ${type} 记录。`;
  result.fields = [{ label: '记录类型', value: type }, { label: '记录数量', value: String(records.length) }];
  result.lines = records.length > 0 ? records : [`${type}: NXDOMAIN（演示模拟）`];
  result.error = offline ? 'DOMAIN_NOT_FOUND' : null;
  return result;
}

function simulatedTcp(host: string, port: number, startedAt: number): DiagnosticResult {
  const result = baseResult('demo', 'tcp', `${host}:${port}`, startedAt);
  const hash = stableHash(`tcp:${host}:${port}`);
  const offline = isSimulatedOffline(host) || port === 9;
  const commonOpen = [22, 53, 80, 443, 3000, 8006, 8080, 8443].includes(port);
  const open = !offline && (commonOpen || hash % 4 !== 0);
  result.fields = [{ label: '目标主机', value: host }, { label: 'TCP 端口', value: String(port) }, { label: '连接状态', value: open ? '开放 / 可建立连接' : offline ? '不可达' : '连接被拒绝或超时' }];
  result.lines = [open ? `TCP ${host}:${port} 可建立连接（演示模拟）` : offline ? `目标 ${host} 不可达（演示模拟）` : `TCP ${host}:${port} 连接被拒绝（演示模拟）`];
  if (open) {
    result.durationMs = Number((0.8 + (hash % 4200) / 100).toFixed(2));
    result.fields.push({ label: '连接耗时', value: `${result.durationMs} ms` });
    result.ok = true;
    result.summary = `模拟结果：${host}:${port} 可以建立 TCP 连接。`;
  } else {
    result.durationMs = offline ? 2000 : 34 + (hash % 1100);
    result.summary = offline ? `模拟结果：${host} 不可达。` : `模拟结果：${host}:${port} 未开放。`;
    result.error = offline ? 'HOST_UNREACHABLE' : 'CONNECTION_REFUSED';
  }
  return result;
}

interface ExecOutcome {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  missing: boolean;
  timedOut: boolean;
}

function decodeNativeOutput(value: string | Buffer | undefined | null): string {
  if (value === undefined || value === null) return '';
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(String(value));
  if (process.platform !== 'win32') return bytes.toString('utf8');
  // Windows ping/tracert write in the system OEM code page. Decode the common locales instead of
  // displaying replacement characters; numeric fields are additionally parsed locale-tolerantly.
  const locale = Intl.DateTimeFormat().resolvedOptions().locale.toLowerCase();
  const encoding = locale.startsWith('ja') ? 'shift_jis'
    : locale.startsWith('zh-tw') || locale.startsWith('zh-hk') ? 'big5'
      : locale.startsWith('zh') ? 'gbk'
        : locale.startsWith('ko') ? 'euc-kr' : 'windows-1252';
  try {
    return new TextDecoder(encoding).decode(bytes);
  } catch {
    return bytes.toString('utf8');
  }
}

function runProbe(file: string | null, args: string[], timeoutMs: number): Promise<ExecOutcome> {
  if (!file) return Promise.resolve({ stdout: '', stderr: '', exitCode: null, missing: true, timedOut: false });
  return new Promise((resolve) => {
    execFile(file, args, { timeout: timeoutMs, windowsHide: true, maxBuffer: 1024 * 1024, encoding: 'buffer' }, (error, stdout, stderr) => {
      const failure = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: string | null }) | null;
      resolve({
        stdout: decodeNativeOutput(stdout as Buffer | string | undefined),
        stderr: decodeNativeOutput(stderr as Buffer | string | undefined),
        exitCode: failure ? (typeof failure.code === 'number' ? failure.code : null) : 0,
        missing: failure?.code === 'ENOENT',
        timedOut: Boolean(failure?.killed && (failure.signal === 'SIGTERM' || failure.signal === 'SIGKILL')),
      });
    });
  });
}

function parsePingOutput(output: string, fallbackSent: number): { received: number; lossPercent: number; rtts: number[] } {
  const rtts: number[] = [];
  for (const match of output.matchAll(/(?:time|時間)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms/gi)) rtts.push(Number(match[1]));
  // Locale-independent fallback: reply lines carry TTL and a "<n ms"/"=n ms" measurement.
  const replyLines = output.split(/\r?\n/).filter((line) => /\bTTL\s*=\s*\d+/i.test(line));
  if (rtts.length === 0) {
    for (const line of replyLines) {
      const match = RTT_FALLBACK.exec(line);
      RTT_FALLBACK.lastIndex = 0;
      if (match) rtts.push(Number(match[1]));
    }
  }
  const receivedMatch =
    /(?:Received|受信)\s*=\s*(\d+)/i.exec(output) ??
    /(\d+)\s+(?:packets\s+)?received/i.exec(output) ??
    /(\d+)\s+受信/i.exec(output);
  const lossMatch =
    /(\d+(?:\.\d+)?)%\s*(?:packet\s+)?loss/i.exec(output) ??
    /(\d+(?:\.\d+)?)%\s*の損失/i.exec(output) ??
    /(\d+(?:\.\d+)?)%\s+packet\s+loss/i.exec(output);
  const received = receivedMatch ? Number(receivedMatch[1]) : replyLines.length || rtts.length;
  const lossPercent = lossMatch ? Number(lossMatch[1]) : Math.round(((fallbackSent - received) / fallbackSent) * 10000) / 100;
  return { received, lossPercent, rtts };
}

const RTT_FALLBACK = /[=<]\s*(\d+(?:\.\d+)?)\s*ms\b/i;

async function livePing(host: string, count: number, startedAt: number): Promise<DiagnosticResult> {
  const result = baseResult('live', 'ping', host, startedAt);
  const args = process.platform === 'win32' ? ['-n', String(count), '-w', '2000', host] : process.platform === 'darwin' ? ['-n', '-c', String(count), '-W', '2000', host] : ['-n', '-c', String(count), '-W', '2', host];
  const run = await runProbe(resolveSystemExecutable('ping'), args, 12_000);
  result.durationMs = Date.now() - startedAt;
  result.lines = run.stdout.split(/\r?\n/).map((line) => line.trimEnd()).filter(Boolean).slice(0, 20);
  if (run.missing) {
    result.error = 'PING_UNAVAILABLE';
    result.summary = '控制台服务器无法执行 ping 命令。';
    return result;
  }
  if (run.timedOut) {
    result.error = 'TIMEOUT';
    result.summary = '探测超时，未在限定时间内完成。';
    return result;
  }
  const parsed = parsePingOutput(run.stdout, count);
  const rtts = parsed.rtts;
  const avg = rtts.length ? rtts.reduce((sum, value) => sum + value, 0) / rtts.length : null;
  result.fields = [
    { label: '发送', value: String(count) },
    { label: '收到', value: String(parsed.received) },
    { label: '丢包率', value: `${parsed.lossPercent}%` },
    ...(avg === null ? [] : [{ label: '平均 RTT', value: `${avg.toFixed(2)} ms` }]),
    ...(rtts.length ? [{ label: '最小 / 最大 RTT', value: `${Math.min(...rtts).toFixed(2)} / ${Math.max(...rtts).toFixed(2)} ms` }] : []),
  ];
  result.ok = parsed.received > 0 && (run.exitCode === 0 || run.exitCode === 1 && parsed.lossPercent < 100);
  result.summary = result.ok ? `${host} 回复 ${parsed.received}/${count} 个探测，丢包率 ${parsed.lossPercent}%${avg === null ? '' : `，平均 ${avg.toFixed(2)} ms`}。` : `${host} 未响应 ICMP 探测${parsed.lossPercent === 100 ? '（100% 丢包）' : ''}。`;
  result.error = result.ok ? null : 'NO_REPLY';
  return result;
}

async function liveTraceroute(host: string, maxHops: number, startedAt: number): Promise<DiagnosticResult> {
  const result = baseResult('live', 'traceroute', host, startedAt);
  const win = process.platform === 'win32';
  const args = win ? ['-d', '-h', String(maxHops), '-w', '1000', host] : ['-n', '-m', String(maxHops), '-w', '1', '-q', '1', host];
  const run = await runProbe(resolveSystemExecutable('traceroute'), args, 18_000);
  result.durationMs = Date.now() - startedAt;
  result.lines = run.stdout.split(/\r?\n/).map((line) => line.trimEnd()).filter(Boolean).slice(0, 32);
  if (run.missing) {
    result.error = 'TRACEROUTE_UNAVAILABLE';
    result.summary = win ? '控制台服务器未找到 tracert 命令。' : '控制台服务器未安装 traceroute 命令，无法执行路径追踪。';
    return result;
  }
  if (run.timedOut) {
    result.error = 'TIMEOUT';
    result.summary = '路径追踪超时，仅返回已观察到的输出。';
    return result;
  }
  const hops = run.stdout.split(/\r?\n/).filter((line) => /^\s*\d+\s+/.test(line)).length;
  result.fields = [{ label: '最大跳数', value: String(maxHops) }, { label: '观察到跳数', value: String(hops) }, { label: '退出码', value: run.exitCode === null ? '未知' : String(run.exitCode) }];
  result.ok = hops > 0 && run.exitCode === 0;
  result.summary = hops > 0 ? `路径追踪完成，输出包含 ${hops} 跳；请结合逐跳延迟与超时标记判断路径。` : '未观察到有效路由跳，目标可能不可达或 traceroute 被过滤。';
  result.error = result.ok ? null : 'TRACE_INCOMPLETE';
  return result;
}

async function liveDns(hostname: string, type: DnsRecordType, startedAt: number): Promise<DiagnosticResult> {
  const result = baseResult('live', 'dns', hostname, startedAt);
  const resolver = new Resolver({ timeout: 5000, tries: 1 });
  try {
    let records: string[];
    if (type === 'A') records = await resolver.resolve4(hostname);
    else if (type === 'AAAA') records = await resolver.resolve6(hostname);
    else if (type === 'CNAME') records = await resolver.resolveCname(hostname);
    else if (type === 'MX') records = (await resolver.resolveMx(hostname)).map((item) => `${item.priority} ${item.exchange}`);
    else if (type === 'TXT') records = (await resolver.resolveTxt(hostname)).map((chunks) => chunks.join(''));
    else records = await resolver.resolveNs(hostname);
    result.ok = records.length > 0;
    result.durationMs = Date.now() - startedAt;
    result.fields = [{ label: '记录类型', value: type }, { label: '记录数量', value: String(records.length) }];
    result.lines = records.slice(0, 50);
    result.summary = `从控制台服务器系统 DNS 解析到 ${records.length} 条 ${type} 记录。`;
    if (!result.ok) result.error = 'NO_RECORDS';
  } catch (error) {
    result.durationMs = Date.now() - startedAt;
    const code = (error as NodeJS.ErrnoException)?.code ?? 'DNS_ERROR';
    result.error = String(code);
    result.summary = code === 'ENOTFOUND' || code === 'ENODATA' ? `${hostname} 没有可用的 ${type} 记录。` : `DNS 查询失败（${String(code)}）。`;
  }
  return result;
}

async function liveTcp(host: string, port: number, startedAt: number): Promise<DiagnosticResult> {
  const result = baseResult('live', 'tcp', `${host}:${port}`, startedAt);
  const t0 = process.hrtime.bigint();
  const outcome = await new Promise<{ ok: boolean; code: string | null }>((resolve) => {
    let settled = false;
    const socket = createConnection({ host, port });
    const finish = (ok: boolean, code: string | null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ok, code });
    };
    socket.setTimeout(5000, () => finish(false, 'ETIMEDOUT'));
    socket.once('connect', () => finish(true, null));
    socket.once('error', (error: NodeJS.ErrnoException) => finish(false, error.code ?? 'CONNECT_ERROR'));
  });
  result.durationMs = Number((Number(process.hrtime.bigint() - t0) / 1_000_000).toFixed(2));
  result.ok = outcome.ok;
  result.fields = [
    { label: '目标主机', value: host },
    { label: 'TCP 端口', value: String(port) },
    { label: '连接状态', value: outcome.ok ? '开放 / 可建立连接' : '未建立连接' },
    { label: '耗时', value: `${result.durationMs} ms` },
  ];
  result.lines = [outcome.ok ? `已与 ${host}:${port} 建立 TCP 连接，随后主动关闭探测套接字。` : `连接 ${host}:${port} 失败：${outcome.code}`];
  result.summary = outcome.ok ? `${host}:${port} 可以建立 TCP 连接，握手耗时 ${result.durationMs} ms。` : `${host}:${port} 无法建立 TCP 连接（${outcome.code}）。`;
  result.error = outcome.code;
  return result;
}

/** Admin/operator diagnostics. Demo results are explicitly simulated; live probes run from the Vantage host, not the router. */
export class DiagnosticsService {
  constructor(private readonly mode: OperatingMode) {}

  async ping(input: unknown): Promise<DiagnosticResult> {
    const parsed = parseInput(pingSchema, input);
    const host = normalizeDiagnosticHost(parsed.host);
    const startedAt = Date.now();
    const count = parsed.count ?? 3;
    return this.mode === 'demo' ? simulatedPing(host, count, startedAt) : livePing(host, count, startedAt);
  }

  async traceroute(input: unknown): Promise<DiagnosticResult> {
    const parsed = parseInput(traceSchema, input);
    const host = normalizeDiagnosticHost(parsed.host);
    const startedAt = Date.now();
    const maxHops = parsed.maxHops ?? 8;
    return this.mode === 'demo' ? simulatedTraceroute(host, maxHops, startedAt) : liveTraceroute(host, maxHops, startedAt);
  }

  async dns(input: unknown): Promise<DiagnosticResult> {
    const parsed = parseInput(dnsSchema, input);
    const hostname = normalizeDiagnosticHost(parsed.hostname);
    if (isIP(hostname) !== 0) throw new AppError(400, 'VALIDATION_ERROR', 'DNS 记录查询请输入域名而不是 IP 地址。');
    const startedAt = Date.now();
    return this.mode === 'demo' ? simulatedDns(hostname, parsed.type, startedAt) : liveDns(hostname, parsed.type, startedAt);
  }

  async tcp(input: unknown): Promise<DiagnosticResult> {
    const parsed = parseInput(tcpSchema, input);
    const host = normalizeDiagnosticHost(parsed.host);
    const startedAt = Date.now();
    return this.mode === 'demo' ? simulatedTcp(host, parsed.port, startedAt) : liveTcp(host, parsed.port, startedAt);
  }
}
