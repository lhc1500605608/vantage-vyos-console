import type { ReactNode } from 'react';
import type { EdacHealth, HealthData } from '../../shared/types';
import { cx, formatBytes, formatCount, formatDateTime, formatNumber } from '../lib/format';

/** User-facing text for a value the collector did not obtain. Never a fabricated zero. */
export const UNKNOWN_TEXT = '未知';

interface BytePairText {
  used: string;
  total: string;
}

function bytePairText(
  used: number | null | undefined,
  total: number | null | undefined,
  digits = 1,
): BytePairText | null {
  if (used === null || used === undefined || total === null || total === undefined) return null;
  if (!Number.isFinite(used) || !Number.isFinite(total)) return null;
  return { used: formatBytes(used, digits), total: formatBytes(total, digits) };
}

/** Percent text where null/undefined always reads "未知" — never a fabricated 0. */
export function formatPercent(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return UNKNOWN_TEXT;
  return `${value.toFixed(digits)}%`;
}

/** "used / total" byte pair; either side unknown → "未知". */
export function formatBytePair(used: number | null | undefined, total: number | null | undefined, digits = 1): string {
  const pair = bytePairText(used, total, digits);
  return pair ? `${pair.used} / ${pair.total}` : UNKNOWN_TEXT;
}

/** EDAC summary; null overall report → "未知" (hardware without EDAC is not "zero errors"). */
export function edacSummary(edac: EdacHealth | null | undefined): string {
  if (!edac) return UNKNOWN_TEXT;
  const correctable = edac.correctableErrors === null || edac.correctableErrors === undefined
    ? UNKNOWN_TEXT
    : formatNumber(edac.correctableErrors);
  const uncorrectable = edac.uncorrectableErrors === null || edac.uncorrectableErrors === undefined
    ? UNKNOWN_TEXT
    : formatNumber(edac.uncorrectableErrors);
  return `可纠正 ${correctable} · 不可纠正 ${uncorrectable}`;
}

export function edacControllerSummary(edac: EdacHealth | null | undefined): string {
  if (!edac || !Array.isArray(edac.controllers) || edac.controllers.length === 0) return '';
  return edac.controllers
    .map((controller) => {
      const c = controller.correctableErrors === null || controller.correctableErrors === undefined
        ? UNKNOWN_TEXT
        : formatCount(controller.correctableErrors);
      const u = controller.uncorrectableErrors === null || controller.uncorrectableErrors === undefined
        ? UNKNOWN_TEXT
        : formatCount(controller.uncorrectableErrors);
      return `${controller.name || '控制器'} 可纠正 ${c} / 不可纠正 ${u}`;
    })
    .join(' · ');
}

/** Swap usage text: missing total → "未知", zero total → "未启用", otherwise used/total (+ %). */
export function swapSummary(health: HealthData): string {
  const total = health.swapTotalBytes;
  if (total === null || total === undefined || !Number.isFinite(total)) return UNKNOWN_TEXT;
  if (total <= 0) return '未启用';
  const pair = bytePairText(health.swapUsedBytes, total);
  const percent = typeof health.swapPercent === 'number' && Number.isFinite(health.swapPercent)
    ? `${health.swapPercent.toFixed(1)}%`
    : null;
  if (!pair) return percent ? `已用量${UNKNOWN_TEXT} · ${percent}` : `已用量${UNKNOWN_TEXT}`;
  return percent ? `${pair.used} / ${pair.total} · ${percent}` : `${pair.used} / ${pair.total}`;
}

/** "used / total (pct)" for one disk entry, null-safe. */
export function diskSummary(disk: { usedBytes?: number | null; totalBytes?: number | null; usedPercent?: number | null }): string {
  const pair = bytePairText(disk.usedBytes, disk.totalBytes);
  const percent = typeof disk.usedPercent === 'number' && Number.isFinite(disk.usedPercent)
    ? `${disk.usedPercent.toFixed(1)}%`
    : null;
  if (!pair) return percent ? `用量${UNKNOWN_TEXT} · ${percent}` : UNKNOWN_TEXT;
  return percent ? `${pair.used} / ${pair.total}（${percent}）` : `${pair.used} / ${pair.total}`;
}

interface FactRow {
  label: string;
  value: ReactNode;
  mono?: boolean;
  /** Shown in the compact (overview) variant where headline metrics live in the gauges. */
  compact?: boolean;
}

/**
 * Real host facts collected read-only from the kernel (/proc, sysfs, statfs, EDAC).
 * Every unknown value is rendered as "未知" so missing hardware data never looks like zero.
 * Legacy/demo payloads without the live fields degrade to "未知" rather than inventing values.
 */
export function HostHealthDetails({ health, compact = false }: { health: HealthData; compact?: boolean }) {
  const rows: FactRow[] = [];

  rows.push({
    label: 'CPU 核心',
    value: health.cpuCores === null || health.cpuCores === undefined ? UNKNOWN_TEXT : `${health.cpuCores} 核`,
    mono: health.cpuCores !== null && health.cpuCores !== undefined,
  });

  const memoryPair = bytePairText(health.memoryUsedBytes, health.memoryTotalBytes);
  const memoryPercent = health.memory;
  rows.push({
    label: '内存用量',
    value: memoryPair
      ? `${memoryPair.used} / ${memoryPair.total}${
        typeof memoryPercent === 'number' && Number.isFinite(memoryPercent) ? `（${memoryPercent.toFixed(0)}%）` : ''
      }`
      : UNKNOWN_TEXT,
    mono: Boolean(memoryPair),
  });

  rows.push({
    label: '交换分区',
    value: swapSummary(health),
    mono: health.swapTotalBytes !== null && health.swapTotalBytes !== undefined,
    compact: true,
  });

  const disks = Array.isArray(health.disks) ? health.disks : [];
  if (disks.length > 0) {
    disks.forEach((disk) => {
      rows.push({
        label: `磁盘 ${disk.path || '分区'}`,
        value: diskSummary(disk),
        mono: true,
        compact: true,
      });
    });
  } else {
    const legacyDisk = health.disk;
    rows.push({
      label: '磁盘',
      value: typeof legacyDisk === 'number' && Number.isFinite(legacyDisk)
        ? `根分区使用率 ${legacyDisk.toFixed(0)}%（分区明细${UNKNOWN_TEXT}）`
        : UNKNOWN_TEXT,
      compact: true,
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
      compact: true,
    });
  } else {
    const legacyTemperature = health.temperature;
    rows.push({
      label: '温度传感器',
      value: typeof legacyTemperature === 'number' && Number.isFinite(legacyTemperature)
        ? `${legacyTemperature.toFixed(1)} °C`
        : UNKNOWN_TEXT,
      compact: true,
    });
  }

  const loadValues = Array.isArray(health.load) ? health.load.slice(0, 3) : null;
  const loadKnown = loadValues !== null
    && loadValues.length === 3
    && loadValues.every((value) => Number.isFinite(value));
  rows.push({
    label: '系统负载',
    value: loadKnown && loadValues ? loadValues.map((value) => value.toFixed(2)).join(' / ') : UNKNOWN_TEXT,
    mono: loadKnown,
  });

  // Unavailable EDAC is expected on hardware without a controller: keep the
  // full (system page) row as "未知", but do not add a noise row to the compact overview.
  const edacKnown = health.edac !== null && health.edac !== undefined;
  if (!compact || edacKnown) {
    rows.push({
      label: '内存纠错（EDAC）',
      value: edacSummary(health.edac),
      mono: edacKnown,
      compact: true,
    });
  }
  const edacControllers = edacControllerSummary(health.edac);
  if (edacControllers) {
    rows.push({ label: 'EDAC 控制器', value: edacControllers, mono: true, compact: true });
  }

  rows.push({
    label: '采集时间',
    value: health.collectedAt === null || health.collectedAt === undefined ? UNKNOWN_TEXT : formatDateTime(health.collectedAt, true),
    mono: health.collectedAt !== null && health.collectedAt !== undefined,
  });

  const visibleRows = compact ? rows.filter((row) => row.compact) : rows;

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
