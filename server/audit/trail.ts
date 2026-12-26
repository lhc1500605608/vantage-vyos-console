import type { AuditLogEntry } from '../../shared/types';
import type { Db } from '../db';

export interface AuditTrailInput {
  actorId?: number | null;
  actorName: string;
  action: string;
  target: string;
  result?: 'success' | 'failure';
  detail?: string | null;
  ip?: string | null;
}

export class AuditTrail {
  private readonly db: Db;

  constructor(db: Db) {
    this.db = db;
  }

  log(entry: AuditTrailInput): void {
    this.db
      .prepare(
        `INSERT INTO audit_log(ts, actor_id, actor_name, action, target, result, detail, ip)
         VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        Date.now(),
        entry.actorId ?? null,
        entry.actorName.slice(0, 80),
        entry.action.slice(0, 80),
        entry.target.slice(0, 200),
        entry.result ?? 'success',
        entry.detail ? entry.detail.slice(0, 500) : null,
        entry.ip ?? null,
      );
  }

  list(page = 1, pageSize = 30): { items: AuditLogEntry[]; total: number; page: number; totalPages: number } {
    const size = Math.min(100, Math.max(1, pageSize));
    const safePage = Math.max(1, page);
    const total = Number((this.db.prepare('SELECT COUNT(*) AS n FROM audit_log').get() as { n: number }).n);
    const rows = this.db
      .prepare('SELECT * FROM audit_log ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?')
      .all(size, (safePage - 1) * size) as Record<string, unknown>[];
    return {
      items: rows.map((row) => ({
        id: Number(row.id),
        ts: Number(row.ts),
        actorName: String(row.actor_name),
        action: String(row.action),
        target: String(row.target),
        result: row.result as AuditLogEntry['result'],
        detail: (row.detail as string | null) ?? null,
        ip: (row.ip as string | null) ?? null,
      })),
      total,
      page: safePage,
      totalPages: Math.ceil(total / size),
    };
  }
}
