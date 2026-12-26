import type { AppConfig } from '../config';
import { getSetting, setSetting, withTransaction, type Db } from '../db';
import { AppError } from '../errors';
import type {
  AuditSettings,
  Flow,
  FlowInsights,
  FlowPage,
  FlowRange,
  TrafficPoint,
} from '../../shared/types';

export type FlowInsert = Omit<Flow, 'id'>;

export interface FlowQuery {
  range?: FlowRange;
  q?: string;
  category?: string;
  risk?: string;
  action?: string;
  clientId?: string;
  page?: number;
  pageSize?: number;
}

const RANGE_MS: Record<FlowRange, number> = {
  '1h': 3600_000,
  '3h': 3 * 3600_000,
  '24h': 24 * 3600_000,
};

const ALLOWED_RETENTION = [7, 30, 90];
const MAX_EXPORT_ROWS = 20_000;

function asRange(value: unknown): FlowRange {
  return value === '1h' || value === '3h' || value === '24h' ? value : '3h';
}

function csvCell(value: unknown): string {
  let text = value === null || value === undefined ? '' : String(value);
  // Prevent spreadsheet formula execution when the export is opened in Excel / WPS.
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  if (/[",\r\n]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

export class AuditService {
  private readonly db: Db;
  private readonly config: AppConfig;

  constructor(db: Db, config: AppConfig) {
    this.db = db;
    this.config = config;
  }

  getSettings(): AuditSettings {
    const retentionRaw = Number(getSetting(this.db, 'audit.retentionDays') ?? '30');
    const captureRaw = getSetting(this.db, 'audit.captureDomains') ?? 'true';
    return {
      retentionDays: ALLOWED_RETENTION.includes(retentionRaw) ? retentionRaw : 30,
      captureDomains: captureRaw !== 'false',
      collector: {
        netflow: { enabled: this.config.netflow.port !== null, port: this.config.netflow.port },
        httpIngestEnabled: Boolean(this.config.ingestToken),
      },
    };
  }

  updateSettings(patch: { retentionDays?: number; captureDomains?: boolean }): AuditSettings {
    if (patch.retentionDays !== undefined) {
      if (!ALLOWED_RETENTION.includes(patch.retentionDays)) {
        throw new AppError(400, 'VALIDATION_ERROR', '日志保留天数仅支持 7、30 或 90 天。');
      }
      setSetting(this.db, 'audit.retentionDays', String(patch.retentionDays));
    }
    if (patch.captureDomains !== undefined) {
      setSetting(this.db, 'audit.captureDomains', patch.captureDomains ? 'true' : 'false');
    }
    this.cleanup();
    return this.getSettings();
  }

  cleanup(): number {
    const { retentionDays } = this.getSettings();
    const cutoff = Date.now() - retentionDays * 86_400_000;
    const result = this.db.prepare('DELETE FROM flows WHERE ts < ?').run(cutoff);
    return Number(result.changes);
  }

  insertFlows(flows: FlowInsert[]): number {
    if (flows.length === 0) return 0;
    const { captureDomains } = this.getSettings();
    const insert = this.db.prepare(
      `INSERT INTO flows(ts, client_id, client_name, src_ip, src_port, dst_ip, dst_port, protocol, domain, app, category,
        upload_bytes, download_bytes, packets, duration_ms, action, risk, risk_reason, rule, country, asn)
       VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    let inserted = 0;
    withTransaction(this.db, () => {
      for (const flow of flows) {
        let domain = flow.domain;
        let riskReason = flow.riskReason;
        if (!captureDomains) {
          if (domain && riskReason) riskReason = riskReason.split(domain).join('[域名已隐藏]');
          domain = null;
        }
        insert.run(
          Math.trunc(flow.ts),
          flow.clientId,
          flow.clientName.slice(0, 120),
          flow.srcIp,
          flow.srcPort,
          flow.dstIp,
          flow.dstPort,
          flow.protocol,
          domain,
          flow.app.slice(0, 80),
          flow.category.slice(0, 40),
          Math.max(0, Math.trunc(flow.uploadBytes)),
          Math.max(0, Math.trunc(flow.downloadBytes)),
          Math.max(0, Math.trunc(flow.packets)),
          Math.max(0, Math.trunc(flow.durationMs)),
          flow.action,
          flow.risk,
          riskReason,
          flow.rule,
          flow.country,
          flow.asn,
        );
        inserted += 1;
      }
    });
    return inserted;
  }

  private buildWhere(query: FlowQuery, now = Date.now()): { clause: string; params: (string | number)[] } {
    const range = asRange(query.range);
    const conditions = ['ts >= ?'];
    const params: (string | number)[] = [now - RANGE_MS[range]];
    const q = (query.q ?? '').trim().slice(0, 100);
    if (q) {
      const needle = q.toLowerCase();
      const columns = [
        'client_name',
        'src_ip',
        'dst_ip',
        "IFNULL(domain, '')",
        'app',
        'category',
        "IFNULL(risk_reason, '')",
        "IFNULL(rule, '')",
      ];
      conditions.push(`(${columns.map((column) => `instr(lower(${column}), ?) > 0`).join(' OR ')})`);
      for (let i = 0; i < columns.length; i += 1) params.push(needle);
    }
    if (query.category) {
      conditions.push('category = ?');
      params.push(query.category);
    }
    if (query.risk) {
      if (query.risk === 'high') {
        conditions.push("risk IN ('high', 'critical')");
      } else {
        conditions.push('risk = ?');
        params.push(query.risk);
      }
    }
    if (query.action) {
      conditions.push('action = ?');
      params.push(query.action);
    }
    if (query.clientId) {
      conditions.push('client_id = ?');
      params.push(query.clientId);
    }
    return { clause: conditions.join(' AND '), params };
  }

  private rowToFlow(row: Record<string, unknown>): Flow {
    return {
      id: Number(row.id),
      ts: Number(row.ts),
      clientId: (row.client_id as string | null) ?? null,
      clientName: String(row.client_name),
      srcIp: String(row.src_ip),
      srcPort: Number(row.src_port),
      dstIp: String(row.dst_ip),
      dstPort: Number(row.dst_port),
      protocol: String(row.protocol),
      domain: (row.domain as string | null) ?? null,
      app: String(row.app),
      category: String(row.category),
      uploadBytes: Number(row.upload_bytes),
      downloadBytes: Number(row.download_bytes),
      packets: Number(row.packets),
      durationMs: Number(row.duration_ms),
      action: row.action as Flow['action'],
      risk: row.risk as Flow['risk'],
      riskReason: (row.risk_reason as string | null) ?? null,
      rule: (row.rule as string | null) ?? null,
      country: (row.country as string | null) ?? null,
      asn: (row.asn as string | null) ?? null,
    };
  }

  queryFlows(query: FlowQuery): FlowPage {
    const { clause, params } = this.buildWhere(query);
    const page = Math.max(1, Math.trunc(Number(query.page) || 1));
    const pageSize = Math.min(100, Math.max(1, Math.trunc(Number(query.pageSize) || 20)));
    const total = Number((this.db.prepare(`SELECT COUNT(*) AS n FROM flows WHERE ${clause}`).get(...params) as { n: number }).n);
    const rows = this.db
      .prepare(`SELECT * FROM flows WHERE ${clause} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`)
      .all(...params, pageSize, (page - 1) * pageSize) as Record<string, unknown>[];
    return {
      items: rows.map((row) => this.rowToFlow(row)),
      total,
      page,
      pageSize,
      totalPages: Math.ceil(total / pageSize),
    };
  }

  getFlow(id: number): Flow | null {
    const row = this.db.prepare('SELECT * FROM flows WHERE id = ?').get(id) as Record<string, unknown> | undefined;
    return row ? this.rowToFlow(row) : null;
  }

  getInsights(rangeInput: FlowRange | string): FlowInsights {
    const range = asRange(rangeInput);
    const cutoff = Date.now() - RANGE_MS[range];
    const totals = this.db
      .prepare(
        `SELECT COUNT(*) AS sessions,
                COALESCE(SUM(upload_bytes), 0) AS bytes_up,
                COALESCE(SUM(download_bytes), 0) AS bytes_down,
                COALESCE(SUM(CASE WHEN action != 'allow' THEN 1 ELSE 0 END), 0) AS blocked,
                COALESCE(SUM(CASE WHEN risk IN ('high', 'critical') THEN 1 ELSE 0 END), 0) AS high_risk
         FROM flows WHERE ts >= ?`,
      )
      .get(cutoff) as Record<string, number>;
    const categories = this.db
      .prepare(
        `SELECT category AS name, SUM(upload_bytes + download_bytes) AS bytes, COUNT(*) AS sessions
         FROM flows WHERE ts >= ? GROUP BY category ORDER BY bytes DESC`,
      )
      .all(cutoff) as { name: string; bytes: number; sessions: number }[];
    const apps = this.db
      .prepare(
        `SELECT app AS name, category, SUM(upload_bytes + download_bytes) AS bytes, COUNT(*) AS sessions
         FROM flows WHERE ts >= ? GROUP BY app, category ORDER BY bytes DESC LIMIT 8`,
      )
      .all(cutoff) as { name: string; category: string; bytes: number; sessions: number }[];
    const topDomains = this.db
      .prepare(
        `SELECT domain, category, SUM(upload_bytes + download_bytes) AS bytes, COUNT(*) AS sessions
         FROM flows WHERE ts >= ? AND domain IS NOT NULL AND domain != ''
         GROUP BY domain, category ORDER BY bytes DESC LIMIT 8`,
      )
      .all(cutoff) as { domain: string; category: string; bytes: number; sessions: number }[];
    const topClients = this.db
      .prepare(
        `SELECT client_id, client_name AS name, src_ip AS ip, SUM(upload_bytes) AS bytes_up,
                SUM(download_bytes) AS bytes_down, COUNT(*) AS sessions
         FROM flows WHERE ts >= ? GROUP BY client_id, client_name, src_ip ORDER BY (bytes_up + bytes_down) DESC LIMIT 6`,
      )
      .all(cutoff) as { client_id: string | null; name: string; ip: string; bytes_up: number; bytes_down: number; sessions: number }[];
    return {
      range,
      totals: {
        sessions: Number(totals.sessions ?? 0),
        bytesUp: Number(totals.bytes_up ?? 0),
        bytesDown: Number(totals.bytes_down ?? 0),
        blocked: Number(totals.blocked ?? 0),
        highRisk: Number(totals.high_risk ?? 0),
      },
      categories: categories.map((row) => ({ name: row.name, bytes: Number(row.bytes), sessions: Number(row.sessions) })),
      apps: apps.map((row) => ({ name: row.name, category: row.category, bytes: Number(row.bytes), sessions: Number(row.sessions) })),
      topDomains: topDomains.map((row) => ({ domain: row.domain, category: row.category, bytes: Number(row.bytes), sessions: Number(row.sessions) })),
      topClients: topClients.map((row) => ({
        clientId: row.client_id ?? null,
        name: row.name,
        ip: row.ip,
        bytesUp: Number(row.bytes_up),
        bytesDown: Number(row.bytes_down),
        sessions: Number(row.sessions),
      })),
    };
  }

  exportCsv(query: FlowQuery): { csv: string; count: number; truncated: boolean } {
    const { clause, params } = this.buildWhere(query);
    const total = Number((this.db.prepare(`SELECT COUNT(*) AS n FROM flows WHERE ${clause}`).get(...params) as { n: number }).n);
    const rows = this.db
      .prepare(`SELECT * FROM flows WHERE ${clause} ORDER BY ts DESC, id DESC LIMIT ?`)
      .all(...params, MAX_EXPORT_ROWS) as Record<string, unknown>[];
    const header = [
      '时间 (UTC)',
      '终端',
      '源 IP',
      '源端口',
      '目标 IP',
      '目标端口',
      '协议',
      '域名',
      '应用',
      '类别',
      '上行字节',
      '下行字节',
      '数据包',
      '持续时间 (ms)',
      '处置',
      '风险',
      '风险说明',
      '命中规则',
    ];
    const lines = [header.map(csvCell).join(',')];
    for (const raw of rows) {
      const flow = this.rowToFlow(raw);
      lines.push(
        [
          new Date(flow.ts).toISOString(),
          flow.clientName,
          flow.srcIp,
          flow.srcPort,
          flow.dstIp,
          flow.dstPort,
          flow.protocol,
          flow.domain ?? '',
          flow.app,
          flow.category,
          flow.uploadBytes,
          flow.downloadBytes,
          flow.packets,
          flow.durationMs,
          flow.action,
          flow.risk,
          flow.riskReason ?? '',
          flow.rule ?? '',
        ]
          .map(csvCell)
          .join(','),
      );
    }
    return { csv: `\uFEFF${lines.join('\r\n')}\r\n`, count: rows.length, truncated: total > rows.length };
  }

  countFlows(): number {
    return Number((this.db.prepare('SELECT COUNT(*) AS n FROM flows').get() as { n: number }).n);
  }

  getTrafficSeries(range: '1h' | '24h'): { series: TrafficPoint[]; down: number; up: number } {
    const now = Date.now();
    const rangeMs = range === '1h' ? 3600_000 : 86_400_000;
    const buckets = range === '1h' ? 30 : 24;
    const width = rangeMs / buckets;
    const start = now - rangeMs;
    const rows = this.db
      .prepare(
        `SELECT CAST((ts - ?) / ? AS INTEGER) AS bucket, SUM(upload_bytes) AS up, SUM(download_bytes) AS down
         FROM flows WHERE ts >= ? GROUP BY bucket`,
      )
      .all(start, width, start) as { bucket: number; up: number; down: number }[];
    const byBucket = new Map<number, { up: number; down: number }>();
    for (const row of rows) byBucket.set(Number(row.bucket), { up: Number(row.up), down: Number(row.down) });
    const series: TrafficPoint[] = [];
    for (let i = 0; i < buckets; i += 1) {
      const values = byBucket.get(i) ?? { up: 0, down: 0 };
      const seconds = width / 1000;
      series.push({
        t: Math.round(start + (i + 0.5) * width),
        down: Number(((values.down * 8) / seconds / 1_000_000).toFixed(2)),
        up: Number(((values.up * 8) / seconds / 1_000_000).toFixed(2)),
      });
    }
    const recent = this.db
      .prepare('SELECT COALESCE(SUM(upload_bytes), 0) AS up, COALESCE(SUM(download_bytes), 0) AS down FROM flows WHERE ts >= ?')
      .get(now - 60_000) as { up: number; down: number };
    return {
      series,
      down: Number(((Number(recent.down) * 8) / 60 / 1_000_000).toFixed(2)),
      up: Number(((Number(recent.up) * 8) / 60 / 1_000_000).toFixed(2)),
    };
  }

  getRecentActivity(): { activeClients: number; activeSessions: number } {
    const now = Date.now();
    const clients = this.db
      .prepare('SELECT COUNT(DISTINCT src_ip) AS n FROM flows WHERE ts >= ?')
      .get(now - 15 * 60_000) as { n: number };
    const sessions = this.db.prepare('SELECT COUNT(*) AS n FROM flows WHERE ts >= ?').get(now - 5 * 60_000) as { n: number };
    return { activeClients: Number(clients.n), activeSessions: Number(sessions.n) };
  }
}
