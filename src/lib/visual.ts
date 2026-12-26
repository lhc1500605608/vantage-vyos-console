import {
  Activity,
  Briefcase,
  Camera,
  Clapperboard,
  Cloud,
  Cpu,
  Globe2,
  HardDrive,
  Laptop,
  LockKeyhole,
  Monitor,
  Network,
  Printer,
  Server,
  Settings2,
  ShieldAlert,
  Smartphone,
  Tablet,
  Tv,
  Video,
  type LucideIcon,
} from 'lucide-react';
import type { DeviceType } from '../../shared/types';

// Maps (not plain objects) prevent telemetry categories such as "__proto__" or "constructor"
// from resolving to inherited properties and being rendered as React components.
const CATEGORY_ICONS = new Map<string, LucideIcon>([
  ['视频会议', Video],
  ['影音娱乐', Clapperboard],
  ['办公协作', Briefcase],
  ['云盘备份', Cloud],
  ['网页浏览', Globe2],
  ['网络基础', Network],
  ['系统服务', Settings2],
  ['可疑流量', ShieldAlert],
  ['远程访问', Monitor],
  ['安全隧道', LockKeyhole],
  ['其他', Activity],
]);

export function categoryIcon(category: string): LucideIcon {
  return CATEGORY_ICONS.get(category) ?? Activity;
}

const DEVICE_ICONS: Record<DeviceType, LucideIcon> = {
  laptop: Laptop,
  desktop: Monitor,
  phone: Smartphone,
  tablet: Tablet,
  tv: Tv,
  printer: Printer,
  camera: Camera,
  server: Server,
  nas: HardDrive,
  iot: Cpu,
  other: Network,
};

export function deviceIcon(type: DeviceType): LucideIcon {
  return DEVICE_ICONS[type] ?? Network;
}
