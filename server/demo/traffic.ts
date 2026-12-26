import type { TrafficPoint } from '../../shared/types';

function noise(seed: number): number {
  const x = Math.sin(seed * 12.9898 + 78.233) * 43758.5453;
  return x - Math.floor(x);
}

/** Deterministic, time-of-day aware synthetic throughput in Mbps. */
export function trafficAt(ts: number): { down: number; up: number } {
  const date = new Date(ts);
  const hour = date.getHours() + date.getMinutes() / 60 + date.getSeconds() / 3600;
  const dayCurve = 0.5 + 0.5 * Math.sin(((hour - 9) / 24) * Math.PI * 2);
  const eveningBump = 0.22 * Math.exp(-Math.pow((hour - 21) / 2.4, 2));
  const lunchBump = 0.08 * Math.exp(-Math.pow((hour - 12.5) / 1.5, 2));
  const slow = 0.06 * Math.sin(ts / 130_000);
  const fast = 0.025 * Math.sin(ts / 17_000 + 1.3);
  const jitter = (noise(Math.floor(ts / 4000)) - 0.5) * 0.035;
  const down = Math.max(38, 168 + 470 * dayCurve + 160 * eveningBump + 55 * lunchBump + 70 * slow + 30 * fast + downNoise(jitter));
  const up = Math.max(14, down * 0.148 + 18 + 13 * Math.sin(hour * 0.8 + 0.4) + 8 * slow + 5 * fast);
  return { down: Number(down.toFixed(1)), up: Number(up.toFixed(1)) };
}

function downNoise(jitter: number): number {
  return jitter * 420;
}

export function buildTrafficSeries(range: '1h' | '24h', now: number): TrafficPoint[] {
  const span = range === '1h' ? 3600_000 : 86_400_000;
  const steps = range === '1h' ? 30 : 48;
  const series: TrafficPoint[] = [];
  for (let i = 0; i <= steps; i += 1) {
    const t = now - span + (span * i) / steps;
    const point = trafficAt(t);
    series.push({ t: Math.round(t), down: point.down, up: point.up });
  }
  return series;
}
