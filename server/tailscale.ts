import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { posix, win32 } from 'node:path';
import type {
  OperatingMode,
  TailscaleBackendState,
  TailscaleNode,
  TailscaleStatus,
} from '../shared/types';
function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function asStringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && item.length > 0).slice(0, 64) : [];
}

function asNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function asTimestamp(value: unknown): number | null {
  if (typeof value !== 'string' || !value || value.startsWith('0001-01-01')) return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

const BACKEND_STATES: TailscaleBackendState[] = ['Running', 'Starting', 'Stopped', 'NeedsLogin', 'NeedsMachineAuth', 'NoState'];

function parseNode(raw: unknown): { node: TailscaleNode; tags: string[] } {
  const value = asRecord(raw);
  const lastSeenAt = asTimestamp(value.LastSeen);
  const online = value.Online === true;
  const node: TailscaleNode = {
    id: asString(value.ID) ?? asString(value.PublicKey)?.slice(0, 16) ?? 'unknown',
    hostName: asString(value.HostName) ?? 'unknown',
    dnsName: asString(value.DNSName) ?? '',
    ips: asStringList(value.TailscaleIPs),
    os: asString(value.OS) ?? 'unknown',
    online,
    exitNode: value.ExitNode === true,
    exitNodeOption: value.ExitNodeOption === true,
    lastSeenAt: online ? null : lastSeenAt,
    lastHandshakeAt: asTimestamp(value.LastHandshake),
    rxBytes: asNumber(value.RxBytes),
    txBytes: asNumber(value.TxBytes),
    relay: asString(value.Relay),
    currentAddress: asString(value.CurAddr),
    tags: asStringList(value.Tags),
    keyExpiryAt: asTimestamp(value.KeyExpiry),
  };
  return { node, tags: node.tags };
}

/** Convert `tailscale status --json` output into a bounded, non-secret view model. */
export function parseTailscaleStatus(raw: unknown, fetchedAt = Date.now()): TailscaleStatus {
  const root = asRecord(raw);
  const backendRaw = asString(root.BackendState) ?? 'Unknown';
  const backendState: TailscaleBackendState = (BACKEND_STATES as string[]).includes(backendRaw) ? backendRaw as TailscaleBackendState : 'Unknown';
  const selfParsed = root.Self ? parseNode(root.Self) : null;
  const userMap = asRecord(root.User);
  const selfRaw = asRecord(root.Self);
  const selfUser = asString(asRecord(userMap[String(selfRaw.UserID ?? '')]).LoginName);
  const tailnet = asRecord(root.CurrentTailnet);
  const peers: TailscaleNode[] = Object.values(asRecord(root.Peers)).map((item) => parseNode(item).node)
    .sort((a, b) => Number(b.online) - Number(a.online) || a.hostName.localeCompare(b.hostName));
  const health = asStringList(root.Health).map((item) => item.slice(0, 180)).slice(0, 6);
  return {
    mode: 'live',
    source: 'console-host',
    simulated: false,
    available: true,
    version: asString(root.Version) ?? asString(root.ClientVersion),
    backendState,
    tailnetName: asString(tailnet.Name) ?? asString(root.MagicDNSSuffix),
    magicDnsSuffix: asString(tailnet.MagicDNSSuffix) ?? asString(root.MagicDNSSuffix),
    account: selfUser,
    self: selfParsed?.node ?? null,
    peers,
    health,
    error: null,
    fetchedAt,
    notes: [],
  };
}

function demoStatus(): TailscaleStatus {
  const now = Date.now();
  const self: TailscaleNode = {
    id: 'self-edge-gw', hostName: 'edge-gw', dnsName: 'edge-gw.lab-vantage.ts.net.', ips: ['100.101.102.103', 'fd7a:115c:a1e0::1'], os: 'linux', online: true,
    exitNode: false, exitNodeOption: true, lastSeenAt: null, lastHandshakeAt: now - 8_000, rxBytes: 18_420_000, txBytes: 31_980_000, relay: 'tok', currentAddress: '198.51.100.10:41641', tags: ['tag:router'], keyExpiryAt: now + 163 * 86_400_000,
  };
  const peers: TailscaleNode[] = [
    { id: 'peer-laptop', hostName: 'laptop-chen', dnsName: 'laptop-chen.lab-vantage.ts.net.', ips: ['100.101.102.104'], os: 'windows', online: true, exitNode: false, exitNodeOption: false, lastSeenAt: null, lastHandshakeAt: now - 23_000, rxBytes: 7_380_000, txBytes: 12_910_000, relay: 'tok', currentAddress: '198.51.100.22:51820', tags: [], keyExpiryAt: now + 92 * 86_400_000 },
    { id: 'peer-nas', hostName: 'nas-backup', dnsName: 'nas-backup.lab-vantage.ts.net.', ips: ['100.101.102.118'], os: 'linux', online: true, exitNode: false, exitNodeOption: false, lastSeenAt: null, lastHandshakeAt: now - 71_000, rxBytes: 44_120_000, txBytes: 8_820_000, relay: 'hkg', currentAddress: '203.0.113.50:41641', tags: ['tag:nas'], keyExpiryAt: now + 41 * 86_400_000 },
    { id: 'peer-phone', hostName: 'phone-lin', dnsName: 'phone-lin.lab-vantage.ts.net.', ips: ['100.101.102.126'], os: 'iOS', online: false, exitNode: false, exitNodeOption: false, lastSeenAt: now - 3 * 3_600_000, lastHandshakeAt: now - 3 * 3_600_000, rxBytes: 512_000, txBytes: 1_260_000, relay: null, currentAddress: null, tags: [], keyExpiryAt: now + 118 * 86_400_000 },
  ];
  return {
    mode: 'demo', source: 'demo-simulator', simulated: true, available: true, version: '1.78.1-simulated', backendState: 'Running', tailnetName: 'lab-vantage.ts.net',
    magicDnsSuffix: 'lab-vantage.ts.net', account: 'ops@lab.example', self, peers, health: [], error: null, fetchedAt: now,
    notes: ['演示数据：由合成 Tailscale 状态生成，未连接真实 tailscaled 或 tailnet。'],
  };
}

export interface TailscaleOptions {
  mode: OperatingMode;
  bin: string;
  timeoutMs: number;
}

export interface TailscaleExecutableOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  fileExists?: (candidate: string) => boolean;
}

const BARE_EXECUTABLE_NAME = /^[A-Za-z0-9._-]+$/;

function isBareExecutableName(value: string): boolean {
  return BARE_EXECUTABLE_NAME.test(value) && value !== '.' && value !== '..';
}

function windowsDirectory(value: string | undefined, fallback: string): string {
  const dir = value?.trim() ?? '';
  if (!dir || dir.length > 260 || /[\0\r\n]/.test(dir) || !win32.isAbsolute(dir)) return fallback;
  return dir;
}

/** Resolve the Tailscale CLI to an absolute path. Explicit absolute TAILSCALE_BIN wins; bare names only search fixed system directories, never PATH. */
export function resolveTailscaleExecutable(configuredBin: string, options: TailscaleExecutableOptions = {}): string | null {
  if (!configuredBin || configuredBin.length > 260 || /[\0\r\n]/.test(configuredBin)) return null;
  const bin = configuredBin.trim();
  if (!bin) return null;
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const fileExists = options.fileExists ?? existsSync;
  const paths = platform === 'win32' ? win32 : posix;
  if (paths.isAbsolute(bin)) return bin;
  if (!isBareExecutableName(bin)) return null;
  const candidates: string[] = [];
  if (platform === 'win32') {
    const fileName = /\.exe$/i.test(bin) ? bin : `${bin}.exe`;
    const systemRoot = windowsDirectory(env.SystemRoot || env.windir, 'C:\\Windows');
    const programRoot = windowsDirectory(env.ProgramFiles || env.ProgramW6432, 'C:\\Program Files');
    candidates.push(win32.join(systemRoot, 'System32', fileName), win32.join(programRoot, 'Tailscale', fileName));
  } else if (platform === 'darwin') {
    for (const dir of ['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin']) candidates.push(posix.join(dir, bin));
  } else {
    for (const dir of ['/usr/bin', '/usr/local/bin', '/bin', '/usr/sbin', '/sbin', '/snap/bin']) candidates.push(posix.join(dir, bin));
  }
  return candidates.find((candidate) => paths.isAbsolute(candidate) && fileExists(candidate)) ?? null;
}

/** Read-only Tailscale integration. Live mode only runs the fixed command `tailscale status --json` on the console host. */
export class TailscaleService {
  constructor(private readonly options: TailscaleOptions) {}

  async status(): Promise<TailscaleStatus> {
    if (this.options.mode === 'demo') return demoStatus();
    const fetchedAt = Date.now();
    const base: TailscaleStatus = {
      mode: 'live', source: 'console-host', simulated: false, available: false, version: null, backendState: 'Unavailable', tailnetName: null,
      magicDnsSuffix: null, account: null, self: null, peers: [], health: [], error: null, fetchedAt,
      notes: ['Tailscale 状态由安装 Vantage 的控制台主机读取，不是 VyOS 配置 API；Vantage 必须与 tailscaled 同机运行并具有 CLI/socket 权限。'],
    };
    if (!this.options.bin || this.options.bin.length > 260 || /[\0\r\n]/.test(this.options.bin)) {
      return { ...base, error: 'TAILSCALE_BIN 配置无效。' };
    }
    const bin = this.options.bin.trim();
    const isAbsolute = (process.platform === 'win32' ? win32 : posix).isAbsolute(bin);
    if (!bin || (!isAbsolute && !isBareExecutableName(bin))) {
      return { ...base, error: 'TAILSCALE_BIN 配置无效：请指定可执行文件绝对路径或命令名。' };
    }
    const executable = resolveTailscaleExecutable(bin);
    if (!executable) {
      return { ...base, error: '控制台主机未找到 tailscale 命令，可能未安装或不在标准系统目录；请通过 TAILSCALE_BIN 指定可执行文件绝对路径。' };
    }
    const outcome = await new Promise<{ stdout: string; error: NodeJS.ErrnoException | null; timedOut: boolean }>((resolve) => {
      execFile(executable, ['status', '--json'], { timeout: this.options.timeoutMs, windowsHide: true, maxBuffer: 2 * 1024 * 1024, encoding: 'utf8' }, (error, stdout) => {
        const failure = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: string | null }) | null;
        resolve({ stdout: String(stdout ?? ''), error: failure, timedOut: Boolean(failure && (failure.killed || failure.signal === 'SIGTERM' || failure.code === 'ETIMEDOUT')) });
      });
    });
    if (outcome.error) {
      const code = outcome.error.code;
      const error = outcome.timedOut ? 'Tailscale 状态查询超时。' : code === 'ENOENT' ? '控制台主机未找到 tailscale 命令，可能未安装；请检查 TAILSCALE_BIN 绝对路径。' : code === 'EACCES' ? '无权执行 tailscale 命令或访问 tailscaled socket。' : '无法从本机 tailscaled 读取状态（需要已登录且守护进程正在运行）。';
      return { ...base, error };
    }
    try {
      const parsed = JSON.parse(outcome.stdout) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('shape');
      return { ...parseTailscaleStatus(parsed, fetchedAt), notes: base.notes };
    } catch {
      return { ...base, error: 'tailscale status 返回了无法解析的内容。' };
    }
  }
}
