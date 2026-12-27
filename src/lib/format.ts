import type { ChangeStatus, DeviceType, FirewallAction, FlowRange, RiskLevel, Role, SecuritySeverity } from '../../shared/types';

export function formatBits(bps: number | null | undefined): string {
  if (bps === null || bps === undefined || !Number.isFinite(bps)) return '—';
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(bps >= 100_000_000 ? 0 : 1)} Mbps`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(0)} Kbps`;
  return `${Math.round(bps)} bps`;
}

export function formatMbps(mbps: number | null | undefined, digits = 1): string {
  if (mbps === null || mbps === undefined || !Number.isFinite(mbps)) return '—';
  if (mbps >= 1000) return `${(mbps / 1000).toFixed(2)} Gbps`;
  return `${mbps.toFixed(digits)} Mbps`;
}

export function formatBytes(bytes: number | null | undefined, digits = 1): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  if (bytes < 1) return '0 B';
  const exponent = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / 1024 ** exponent;
  const decimals = exponent === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : digits;
  return `${value.toFixed(decimals)} ${units[exponent]}`;
}

export function formatCount(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  if (Math.abs(value) >= 100_000_000) return `${(value / 100_000_000).toFixed(2)} 亿`;
  if (Math.abs(value) >= 10_000) return `${(value / 10_000).toFixed(1)} 万`;
  return new Intl.NumberFormat('zh-CN').format(value);
}

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return new Intl.NumberFormat('zh-CN').format(value);
}

export function pad2(value: number): string {
  return value < 10 ? `0${value}` : String(value);
}

export function formatTime(ts: number | null | undefined, withSeconds = false): string {
  if (!ts) return '—';
  const date = new Date(ts);
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}${withSeconds ? `:${pad2(date.getSeconds())}` : ''}`;
}

export function formatDateTime(ts: number | null | undefined, withYear = false): string {
  if (!ts) return '—';
  const date = new Date(ts);
  const year = withYear ? `${date.getFullYear()}-` : '';
  return `${year}${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

export function formatClock(ts: number, withSeconds = true): string {
  const date = new Date(ts);
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}${withSeconds ? `:${pad2(date.getSeconds())}` : ''}`;
}

export function formatDateHeading(now = new Date()): string {
  const weekdays = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六'];
  return `${now.getMonth() + 1} 月 ${now.getDate()} 日 · ${weekdays[now.getDay()]}`;
}

export function timeAgo(ts: number | null | undefined, now = Date.now()): string {
  if (!ts) return '—';
  const diff = now - ts;
  if (diff < 0) return formatDateTime(ts);
  if (diff < 45_000) return '刚刚';
  if (diff < 3_600_000) return `${Math.max(1, Math.floor(diff / 60_000))} 分钟前`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`;
  if (diff < 7 * 86_400_000) return `${Math.floor(diff / 86_400_000)} 天前`;
  return formatDateTime(ts);
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return '未采集';
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor((seconds % 86_400) / 3_600);
  const minutes = Math.floor((seconds % 3_600) / 60);
  if (days > 0) return `${days} 天 ${hours} 小时`;
  if (hours > 0) return `${hours} 小时 ${minutes} 分钟`;
  return `${minutes} 分钟`;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} 秒`;
  if (ms < 3_600_000) {
    const minutes = Math.floor(ms / 60_000);
    const seconds = Math.round((ms % 60_000) / 1000);
    return `${minutes} 分 ${seconds} 秒`;
  }
  const hours = Math.floor(ms / 3_600_000);
  const minutes = Math.round((ms % 3_600_000) / 60_000);
  return `${hours} 小时 ${minutes} 分`;
}

export function formatCountdown(msRemaining: number): string {
  const totalSeconds = Math.max(0, Math.ceil(msRemaining / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${pad2(minutes)}:${pad2(seconds)}`;
}

export function roleLabel(role: Role): string {
  return { admin: '管理员', operator: '操作员', viewer: '只读访客' }[role];
}

export const RISK_META: Record<RiskLevel, { label: string; tone: string }> = {
  low: { label: '低风险', tone: 'success' },
  medium: { label: '中风险', tone: 'warning' },
  high: { label: '高风险', tone: 'danger' },
  critical: { label: '严重', tone: 'critical' },
};

export const SEVERITY_META: Record<SecuritySeverity, { label: string; tone: string }> = {
  critical: { label: '严重', tone: 'critical' },
  high: { label: '高危', tone: 'danger' },
  medium: { label: '中危', tone: 'warning' },
  low: { label: '低危', tone: 'info' },
};

export const FLOW_ACTION_META: Record<string, { label: string; tone: string }> = {
  allow: { label: '放行', tone: 'success' },
  block: { label: '阻断', tone: 'danger' },
  reject: { label: '拒绝', tone: 'warning' },
};

export const FIREWALL_ACTION_META: Record<FirewallAction, { label: string; tone: string }> = {
  accept: { label: '允许', tone: 'success' },
  drop: { label: '丢弃', tone: 'danger' },
  reject: { label: '拒绝', tone: 'warning' },
};

export const CHANGE_STATUS_META: Record<ChangeStatus, { label: string; tone: string }> = {
  staged: { label: '待应用', tone: 'warning' },
  pending_confirm: { label: '等待确认', tone: 'orange' },
  applied: { label: '已应用', tone: 'success' },
  discarded: { label: '已放弃', tone: 'neutral' },
  reverted: { label: '已回滚', tone: 'danger' },
};

export const CATEGORY_COLORS: Record<string, string> = {
  视频会议: '#3f6b5b',
  影音娱乐: '#627782',
  办公协作: '#77858d',
  云盘备份: '#5c7b78',
  网页浏览: '#946629',
  网络基础: '#7d8780',
  系统服务: '#4f6472',
  可疑流量: '#a63a32',
  远程访问: '#77736f',
  安全隧道: '#527d6d',
  其他: '#8a938c',
};

export function categoryColor(name: string, index = 0): string {
  if (Object.prototype.hasOwnProperty.call(CATEGORY_COLORS, name)) return CATEGORY_COLORS[name];
  const fallback = ['#3f6b5b', '#627782', '#946629', '#a63a32', '#6f7c76', '#77736f'];
  return fallback[index % fallback.length];
}

export const RANGE_LABELS: Record<FlowRange, string> = { '1h': '最近 1 小时', '3h': '最近 3 小时', '24h': '最近 24 小时' };

export function deviceTypeLabel(type: DeviceType): string {
  return (
    {
      laptop: '笔记本',
      desktop: '台式机',
      phone: '手机',
      tablet: '平板',
      tv: '电视 / 盒子',
      printer: '打印机',
      camera: '摄像头',
      server: '服务器',
      nas: '存储',
      iot: 'IoT 设备',
      other: '其他设备',
    }[type] ?? '其他设备'
  );
}

export function deviceTypeLabelEn(type: DeviceType): string {
  return type;
}

export function splitCsvLine(line: string): string[] {
  return line.split(',');
}

export function cx(...items: (string | false | null | undefined)[]): string {
  return items.filter(Boolean).join(' ');
}

export function greetingForHour(hour: number): string {
  if (hour < 6) return '夜深了';
  if (hour < 11) return '早上好';
  if (hour < 13) return '中午好';
  if (hour < 18) return '下午好';
  return '晚上好';
}

export function initials(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return '?';
  if (/^[\x00-\x7f]+$/.test(trimmed)) {
    return trimmed
      .split(/\s+/)
      .slice(0, 2)
      .map((part) => part[0]?.toUpperCase() ?? '')
      .join('');
  }
  return trimmed.slice(0, 1);
}
