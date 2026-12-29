import type { ReactNode } from 'react';
import type { EdacHealth, HealthData } from '../../shared/types';
import { cx, formatBytes, formatCount, formatDateTime, formatNumber } from '../lib/format';

/** Percent text where null/undefined always reads "未采集" — never a fabricated 0. */
export function formatPercent(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '未采集';
  return `${value.toFixed(digits)}%`;
}

/** "used / total" byte pair; either side unknown → "未采集". */
export function formatBytePair(used: number | null | undefined, total: number | null | undefined, digits = 1): string {
  if (used === null || used === undefined || total === null || total === undefined) return '未采集';
  if (!Number.isFinite(used) || !Number.isFinite(total)) return '未采集';
  return `${formatBytes(used, digits)} / ${formatBytes(total, digits)}`;
}

/** EDAC summary; null overall report → "未采集" (hardware without EDAC is not "zero errors"). */
export function edacSummary(edac: EdacHealth | null | undefined): string {
  if (!edac) return '未采集';
  const correctable = edac.correctableErrors === null || edac.correctableErrors === undefined ? '未采集' : formatNumber(edac.correctableErrors);
  const uncorrectable = edac.uncorrectableErrors === null || edac.uncorrectableErrors === undefined ? '未采集' : formatNumber(edac.uncorrectableErrors);
  return `可纠正 ${correctable} · 不可纠正 ${uncorrectable}`;
}

export function edacControllerSummary(edac: EdacHealth | null | undefined): string {
  if (!edac || !Array.isArray(edac.controllers) || edac.controllers.length === 0) return '';
  return edac.controllers
    .map((controller) => {
      const c = controller.correctableErrors === null || controller.correctableErrors === undefined ? '未采集' : formatCount(controller.correctableErrors);
      const u = controller.uncorrectableErrors === null || controller.uncorrectableErrors === undefined ? '未采集' : formatCount(controller.uncorrectableErrors);
      return `${controller.name || '控制器'} 可纠正 ${c} / 不可纠正 ${u}`;
    })
    .join(' · ');
}

/** Swap usage text: missing total → "未采集", zero total → "未启用", otherwise used/total (+ %). */
export function swapSummary(health: HealthData): string {
  const total = health.swapTotalBytes;
  if (total === null || total === undefined) return '未采集';
  if (!Number.isFinite(total)) return '未采集';
  if (total <= 0) return '未启用';
  const used = health.swapUsedBytes;
  const pair = formatBytePair(used, total);
  const percent = health.swapPercent === null || health.swapPercent === undefined ? null : `${health.swapPercent.toFixed(1)}%`;
  if (pair === '未采集') return percent ? `已用量未采集 · ${percent}` : '已用量未采集';
  return percent ? `${pair} · ${percent}` : pair;
}

/** "used / total (pct)" for one disk entry, null-safe. */
export function diskSummary(disk: { usedBytes?: number | null; totalBytes?: number | null; usedPercent?: number | null }): string {
  const pair = formatBytePair(disk.usedBytes, disk.totalBytes);
  const percent = disk.usedPercent === null || disk.usedPercent === undefined ? null : `${disk.usedPercent.toFixed(1)}%`;
  if (pair === '未采集') return percent ? `用量未采集 · ${percent}` : '未采集';
  return percent ? `${pair}（${percent}）` : pair;
}

interface FactRow {
  label: string;
  value: ReactNode;
  mono?: boolean;
}

/**
 * Real host facts collected read-only from the kernel (/proc, sysfs, statfs, EDAC).
 * Every unknown value is rendered as "未采集" so missing hardware data never looks like zero.
 * Legacy/demo payloads without the live fields degrade to "未采集" rather than inventing values.
 */
export function HostHealthDetails({ health, compact = false }: { health: HealthData; compact?: boolean }) {
  const rows: FactRow[] = [];

  rows.push({
    label: 'CPU 核心',
    value: health.cpuCores === null || health.cpuCores === undefined ? '未采集' : `${health.cpuCores} 核`,
    mono: health.cpuCores !== null && health.cpuCores !== undefined,
  });

  const memoryUsed = formatBytePair(health.memoryUsedBytes, health.memoryTotalBytes);
  rows.push({
    label: '内存用量',
    value: memoryUsed === '未采集'
      ? '未采集'
      : `${memoryUsed}${health.memory !== null && health.memory !== undefined ? `（${health.memory.toFixed(0)}%）` : ''}`,
    mono: memoryUsed !== '未采集',
  });

  rows.push({ label: '交换分区', value: swapSummary(health), mono: health.swapTotalBytes !== null && health.swapTotalBytes !== undefined });

  const disks = Array.isArray(health.disks) ? health.disks : [];
  if (disks.length > 0) {
    disks.forEach((disk) => {
      rows.push({
        label: `磁盘 ${disk.path || '分区'}`,
        value: diskSummary(disk),
        mono: true,
      });
    });
  } else {
    rows.push({
      label: '磁盘',
      value: health.disk === null || health.disk === undefined ? '未采集' : `根分区使用率 ${health.disk.toFixed(0)}%（分区明细未采集）`,
    });
  }

  const temperatures = Array.isArray(health.temperatures) ? health.temperatures : [];
  if (temperatures.length > 0) {
    const sorted = [...temperatures].sort((a, b) => b.celsius - a.celsius);
    const shown = compact ? sorted.slice(0, 2) : sorted.slice(0, 4);
    const text = shown
      .map((sensor) => `${sensor.label || sensor.chip || sensor.source || '传感器'} ${sensor.celsius.toFixed(1)}°C`)
      .join(' · ');
    rows.push({
      label: '温度传感器',
      value: `${text}${sorted.length > shown.length ? ` · 另 ${sorted.length - shown.length} 个` : ''}`,
    });
  } else {
    rows.push({
      label: '温度传感器',
      value: health.temperature === null || health.temperature === undefined ? '未采集' : `${health.temperature.toFixed(1)} °C`,
    });
  }

  rows.push({
    label: '系统负载',
    value: health.load && health.load.length >= 3
      ? health.load.slice(0, 3).map((value) => value.toFixed(2)).join(' / ')
      : '未采集',
    mono: Boolean(health.load && health.load.length >= 3),
  });

  const edac = edacSummary(health.edac);
  rows.push({
    label: '内存纠错（EDAC）',
    value: edac === '未采集' ? '未采集（硬件不支持或不可读）' : edac,
    mono: edac !== '未采集',
  });
  const edacControllers = edacControllerSummary(health.edac);
  if (edacControllers) {
    rows.push({ label: 'EDAC 控制器', value: edacControllers, mono: true });
  }

  rows.push({
    label: '采集时间',
    value: health.collectedAt === null || health.collectedAt === undefined ? '未采集' : formatDateTime(health.collectedAt, true),
    mono: health.collectedAt !== null && health.collectedAt !== undefined,
  });

  // Compact (overview) variant: CPU cores, memory, load and collection time are already
  // shown around the gauges, so only the extra hardware detail rows are repeated here.
  const visibleRows = compact
    ? rows.filter((row) => row.label === '交换分区'
      || row.label.startsWith('磁盘')
      || row.label === '温度传感器'
      || row.label === '内存纠错（EDAC）'
      || row.label === 'EDAC 控制器')
    : rows;

  return (
    <dl className={cx('host-facts', compact && 'host-facts-compact')}>
      {visibleRows.map((row) => (
        <div key={row.label} className="host-fact">
          <dt>{row.label}</dt>
          <dd className={cx(row.mono && 'mono')}>{row.value}</dd>
        </div>
      ))}
    </dl>
  );
}
