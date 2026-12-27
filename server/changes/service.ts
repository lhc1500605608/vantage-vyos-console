import { randomUUID } from 'node:crypto';
import type { AppConfig } from '../config';
import type { Db } from '../db';
import { AppError, errorMessage } from '../errors';
import type { AuditTrail } from '../audit/trail';
import type { RouterService } from '../routers/types';
import type { ChangeAction, StoredChange } from './types';
import { confirmWindow } from './confirm';
import type { ChangeRecord, ChangesState, Role, SessionUser } from '../../shared/types';

interface ChangeRow {
  id: string;
  kind: string;
  title: string;
  summary: string;
  risk: ChangeRecord['risk'];
  diff_text: string;
  operations_json: string;
  action_json: string;
  status: ChangeRecord['status'];
  actor_id: number | null;
  actor_name: string;
  created_at: number;
  applied_at: number | null;
  confirm_deadline: number | null;
  confirmed_at: number | null;
  resolved_at: number | null;
  snapshot_json: string | null;
  note: string | null;
}

export class ChangeService {
  private readonly db: Db;
  private readonly router: RouterService;
  private readonly trail: AuditTrail;
  private readonly config: AppConfig;
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private tail: Promise<void> = Promise.resolve();
  private recovery: Promise<void> | null = null;

  constructor(db: Db, router: RouterService, trail: AuditTrail, config: AppConfig) {
    this.db = db;
    this.router = router;
    this.trail = trail;
    this.config = config;
  }

  /** Serializes state transitions. Router calls await, so a plain check-then-insert is not atomic. */
  private async exclusive<T>(task: () => Promise<T> | T): Promise<T> {
    const previous = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await task();
    } finally {
      release();
    }
  }

  /**
   * Recovers unconfirmed changes left behind by a previous process. Live rollback verification
   * can poll the router for up to 120 seconds, so live recovery reserves the exclusive change
   * lock, runs in the background, and lets `initialize()` return promptly for app.listen().
   * Demo snapshot reverts never poll the network, so they are awaited as before.
   */
  async initialize(): Promise<void> {
    let run = this.recovery;
    if (!run) {
      run = this.exclusive(() => this.recoverPending());
      this.recovery = run;
      const clear = (): void => {
        if (this.recovery === run) this.recovery = null;
      };
      run.then(clear, clear);
    }
    if (this.router.mode === 'live') {
      // The lock is already reserved on `tail`; queued stage/apply calls wait behind it.
      // Observe background failures so they are logged and audited instead of unhandled.
      run.catch((error) => this.reportRecoveryFailure(error));
      // Yield at most one event-loop turn: an empty queue or immediately failing revert is
      // already reflected in the database when initialize() resolves, while a real VyOS
      // rollback poll keeps running in the background under the exclusive lock.
      const settled = run.then(
        () => undefined,
        () => undefined,
      );
      await Promise.race([settled, new Promise<void>((resolve) => setImmediate(resolve))]);
      return;
    }
    await run;
  }

  /** Resolves once any background startup recovery has settled. Never rejects; failures are audited. */
  async whenIdle(): Promise<void> {
    const pending = this.recovery;
    if (!pending) return;
    try {
      await pending;
    } catch {
      // reportRecoveryFailure already logged and audited the error.
    }
  }

  private reportRecoveryFailure(error: unknown): void {
    const message = errorMessage(error);
    process.stderr.write(`[vantage] pending change recovery failed: ${message}\n`);
    try {
      this.trail.log({
        actorName: '系统',
        action: 'change.reverted',
        target: '服务重启恢复未确认变更',
        result: 'failure',
        detail: `服务重启恢复未确认变更时出现未处理异常，请立即通过带外通道（SSH/串口/本地控制台）检查路由器：${message}`,
      });
    } catch (auditError) {
      process.stderr.write(`[vantage] failed to audit recovery failure: ${errorMessage(auditError)}\n`);
    }
  }

  private async recoverPending(): Promise<void> {
    const pending = this.db.prepare("SELECT * FROM changes WHERE status = 'pending_confirm'").all() as unknown as ChangeRow[];
    for (const row of pending) {
      const stored = this.rowToStored(row);
      let note = '服务重启时未确认，已自动回滚到应用前配置';
      let result: 'success' | 'failure' = 'success';
      let detail = '服务重启时发现未确认的变更，已自动回滚';
      try {
        await this.router.revertChange(stored, row.snapshot_json);
      } catch (error) {
        // The record is still marked reverted so an operator can inspect what happened, but the
        // rollback could not be verified and must never be reported as a successful recovery.
        note =
          '服务重启时发现未确认变更，自动回滚核对异常：' +
          errorMessage(error) +
          '。未能确认路由器已恢复到应用前配置，请立即通过带外通道（SSH/串口/本地控制台）检查设备。';
        result = 'failure';
        detail = note;
      }
      const updated = this.db
        .prepare("UPDATE changes SET status = 'reverted', resolved_at = ?, note = ? WHERE id = ? AND status = 'pending_confirm'")
        .run(Date.now(), note, row.id);
      if (updated.changes !== 1) continue;
      this.trail.log({
        actorName: '系统',
        action: 'change.reverted',
        target: stored.title,
        result,
        detail,
      });
    }
  }

  private rowToStored(row: ChangeRow): StoredChange {
    return {
      id: row.id,
      kind: row.kind,
      title: row.title,
      summary: row.summary,
      risk: row.risk,
      diff: row.diff_text,
      operationsCount: JSON.parse(row.operations_json).length as number,
      status: row.status,
      actorId: row.actor_id,
      actorName: row.actor_name,
      createdAt: row.created_at,
      appliedAt: row.applied_at,
      confirmDeadline: row.confirm_deadline,
      confirmedAt: row.confirmed_at,
      resolvedAt: row.resolved_at,
      note: row.note,
      action: JSON.parse(row.action_json) as ChangeAction,
      snapshotJson: row.snapshot_json,
    };
  }

  private toPublic(stored: StoredChange): ChangeRecord {
    const { action: _action, snapshotJson: _snapshot, ...record } = stored;
    return record;
  }

  private getStored(id: string): StoredChange {
    const row = this.db.prepare('SELECT * FROM changes WHERE id = ?').get(id) as unknown as ChangeRow | undefined;
    if (!row) throw new AppError(404, 'NOT_FOUND', '未找到该配置变更。');
    return this.rowToStored(row);
  }

  getState(): ChangesState {
    const staged = (this.db.prepare("SELECT * FROM changes WHERE status = 'staged' ORDER BY created_at DESC").all() as unknown as ChangeRow[]).map(
      (row) => this.toPublic(this.rowToStored(row)),
    );
    const pendingRow = this.db
      .prepare("SELECT * FROM changes WHERE status = 'pending_confirm' ORDER BY applied_at DESC LIMIT 1")
      .get() as unknown as ChangeRow | undefined;
    const history = (
      this.db
        .prepare(
          "SELECT * FROM changes WHERE status IN ('applied', 'discarded', 'reverted') ORDER BY COALESCE(resolved_at, confirmed_at, created_at) DESC LIMIT 100",
        )
        .all() as unknown as ChangeRow[]
    ).map((row) => this.toPublic(this.rowToStored(row)));
    return {
      staged,
      pendingConfirm: pendingRow ? this.toPublic(this.rowToStored(pendingRow)) : null,
      history,
      confirmSeconds: confirmWindow(this.router.mode, this.config.confirmSeconds).seconds,
    };
  }

  async stage(input: unknown, user: SessionUser, ip: string | null): Promise<ChangeRecord> {
    return this.exclusive(async () => {
    // One configuration transaction may be in flight at a time. This prevents two staged
    // operations from allocating the same rule number or validating against stale state.
    const active = this.db
      .prepare("SELECT title, status FROM changes WHERE status IN ('staged', 'pending_confirm') ORDER BY created_at DESC LIMIT 1")
      .get() as { title: string; status: 'staged' | 'pending_confirm' } | undefined;
    if (active) {
      if (active.status === 'pending_confirm') {
        throw new AppError(409, 'CHANGE_IN_PROGRESS', '有一项更改正在等待确认保留，请先确认或等待自动回滚后再暂存新的更改。');
      }
      throw new AppError(409, 'CHANGE_IN_PROGRESS', `已有待应用的更改「${active.title}」，请先应用或放弃后再暂存新的更改。`);
    }
    const prepared = await this.router.prepareChange(input);
    const now = Date.now();
    const id = `chg-${randomUUID()}`;
    this.db
      .prepare(
        `INSERT INTO changes(id, kind, title, summary, risk, diff_text, operations_json, action_json, status, actor_id, actor_name, created_at)
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'staged', ?, ?, ?)`,
      )
      .run(
        id,
        prepared.kind,
        prepared.title,
        prepared.summary,
        prepared.risk,
        prepared.diff,
        JSON.stringify(prepared.operations),
        JSON.stringify(prepared.action),
        user.id,
        user.displayName,
        now,
      );
    this.trail.log({
      actorId: user.id,
      actorName: user.displayName,
      action: 'change.staged',
      target: prepared.title,
      detail: `${prepared.operations.length} 项配置操作 · ${prepared.summary}`,
      ip,
    });
    return this.toPublic(this.getStored(id));
    });
  }

  private scheduleExpiry(id: string, delayMs: number): void {
    const existing = this.timers.get(id);
    if (existing) clearTimeout(existing);
    const timer = setTimeout(() => {
      this.timers.delete(id);
      this.expire(id).catch(() => undefined);
    }, Math.max(0, delayMs) + 60);
    timer.unref?.();
    this.timers.set(id, timer);
  }

  async apply(id: string, user: SessionUser, ip: string | null): Promise<ChangeRecord> {
    return this.exclusive(async () => {
    const stored = this.getStored(id);
    if (stored.status !== 'staged') throw new AppError(409, 'INVALID_STATE', '该变更已不在待应用状态。');
    const other = this.db.prepare("SELECT id, title FROM changes WHERE status = 'pending_confirm' LIMIT 1").get() as
      | { id: string; title: string }
      | undefined;
    if (other) {
      throw new AppError(409, 'CONFIRM_IN_PROGRESS', `请先确认或等待当前生效中的更改结束：${other.title}。`);
    }

    let snapshot: string | undefined;
    try {
      const result = await this.router.applyChange(stored);
      snapshot = result.snapshot;
    } catch (error) {
      this.trail.log({
        actorId: user.id,
        actorName: user.displayName,
        action: 'change.apply_failed',
        target: stored.title,
        result: 'failure',
        detail: error instanceof Error ? error.message : String(error),
        ip,
      });
      if (error instanceof AppError) throw error;
      throw new AppError(502, 'ROUTER_APPLY_FAILED', `路由器未能应用该变更：${error instanceof Error ? error.message : '未知错误'}`);
    }

    const now = Date.now();
    const window = confirmWindow(this.router.mode, this.config.confirmSeconds);
    const deadline = now + window.seconds * 1000;
    const updated = this.db
      .prepare(
        "UPDATE changes SET status = 'pending_confirm', applied_at = ?, confirm_deadline = ?, snapshot_json = ? WHERE id = ? AND status = 'staged'",
      )
      .run(now, deadline, snapshot ?? null, id);
    if (updated.changes !== 1) {
      throw new AppError(500, 'CHANGE_STATE_CONFLICT', '路由器已接受变更，但本地状态写入冲突；请立即核对路由器运行配置。');
    }
    this.scheduleExpiry(id, window.seconds * 1000);
    this.trail.log({
      actorId: user.id,
      actorName: user.displayName,
      action: 'change.applied',
      target: stored.title,
      detail: `${window.seconds} 秒内等待确认保留`,
      ip,
    });
    return this.toPublic(this.getStored(id));
    });
  }

  async confirm(id: string, user: SessionUser, ip: string | null): Promise<{ change: ChangeRecord; warnings: string[] }> {
    return this.exclusive(async () => {
    const stored = this.getStored(id);
    if (stored.status !== 'pending_confirm') throw new AppError(409, 'INVALID_STATE', '该变更当前不需要确认，或已自动回滚。');
    if (stored.confirmDeadline !== null && stored.confirmDeadline <= Date.now()) {
      await this.expireCore(id);
      throw new AppError(409, 'CONFIRM_EXPIRED', '确认已超时，路由器已回滚到应用前配置。');
    }
    let warnings: string[] = [];
    try {
      const result = await this.router.confirmChange(stored);
      warnings = result.warnings ?? [];
    } catch (error) {
      if (error instanceof AppError) throw error;
      throw new AppError(502, 'ROUTER_CONFIRM_FAILED', `无法确认或保存配置：${error instanceof Error ? error.message : '未知错误'}`);
    }
    const timer = this.timers.get(id);
    if (timer) clearTimeout(timer);
    this.timers.delete(id);
    const now = Date.now();
    const updated = this.db
      .prepare(
        "UPDATE changes SET status = 'applied', confirmed_at = ?, resolved_at = ?, note = ? WHERE id = ? AND status = 'pending_confirm'",
      )
      .run(now, now, warnings.length > 0 ? warnings.join('；').slice(0, 500) : null, id);
    if (updated.changes !== 1) {
      throw new AppError(500, 'CHANGE_STATE_CONFLICT', '路由器已确认变更，但本地状态写入冲突；请立即核对路由器启动配置。');
    }
    this.trail.log({
      actorId: user.id,
      actorName: user.displayName,
      action: 'change.confirmed',
      target: stored.title,
      detail: warnings.length > 0 ? warnings.join('；') : '更改已确认并保存',
      ip,
    });
    return { change: this.toPublic(this.getStored(id)), warnings };
    });
  }

  async discard(id: string, user: SessionUser, ip: string | null): Promise<ChangeRecord> {
    return this.exclusive(async () => {
      const stored = this.getStored(id);
      if (stored.status !== 'staged') throw new AppError(409, 'INVALID_STATE', '只有尚未应用的更改可以放弃。');
      const now = Date.now();
      const updated = this.db.prepare("UPDATE changes SET status = 'discarded', resolved_at = ? WHERE id = ? AND status = 'staged'").run(now, id);
      if (updated.changes !== 1) throw new AppError(409, 'INVALID_STATE', '该变更已不在待应用状态。');
      this.trail.log({
        actorId: user.id,
        actorName: user.displayName,
        action: 'change.discarded',
        target: stored.title,
        ip,
      });
      return this.toPublic(this.getStored(id));
    });
  }

  async expire(id: string): Promise<void> {
    return this.exclusive(() => this.expireCore(id));
  }

  private async expireCore(id: string): Promise<void> {
    const stored = this.getStored(id);
    if (stored.status !== 'pending_confirm') return;
    const timer = this.timers.get(id);
    if (timer) clearTimeout(timer);
    this.timers.delete(id);
    let note = '超过确认时限，已自动回滚到应用前配置';
    try {
      await this.router.revertChange(stored, stored.snapshotJson);
    } catch (error) {
      note = `超过确认时限，自动回滚时出现异常：${error instanceof Error ? error.message : '未知错误'}`;
    }
    const now = Date.now();
    this.db
      .prepare("UPDATE changes SET status = 'reverted', resolved_at = ?, note = ? WHERE id = ? AND status = 'pending_confirm'")
      .run(now, note, id);
    this.trail.log({
      actorName: '系统',
      action: 'change.reverted',
      target: stored.title,
      result: note.startsWith('超过确认时限，已') ? 'success' : 'failure',
      detail: note,
    });
  }

  canDiscard(change: ChangeRecord, user: SessionUser): boolean {
    return user.role === 'admin' || (user.role === 'operator' && change.actorId === user.id);
  }

  dispose(): void {
    for (const timer of this.timers.values()) clearTimeout(timer);
    this.timers.clear();
  }
}

export function roleCanApply(role: Role): boolean {
  return role === 'admin';
}
