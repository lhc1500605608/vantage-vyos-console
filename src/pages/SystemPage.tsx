import { useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock3,
  Copy,
  Download,
  FileText,
  Globe2,
  History,
  Network,
  RefreshCw,
  Server,
  ShieldCheck,
  SquareTerminal,
  Terminal,
  TriangleAlert,
  XCircle,
  type LucideIcon,
} from 'lucide-react';
import {
  Badge,
  EmptyState,
  ErrorState,
  LoadingState,
  Notice,
  PageHeader,
  Pagination,
  Segmented,
  Spinner,
} from '../components/ui';
import { useApi } from '../hooks/useApi';
import { isAdmin as isAdminRole, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { cx, formatCount, formatDateTime, formatTime, formatUptime, roleLabel } from '../lib/format';
import { HostHealthDetails, UNKNOWN_TEXT, formatBytePair } from '../components/hostHealth';
import { SegmentedMeter } from '../components/charts';
import { AlertsOpsPanel } from '../components/AlertsOpsPanel';
import { BackupCliCard } from '../components/BackupCliCard';
import { BackupManagerPanel } from '../components/BackupManagerPanel';
import { SystemLogsPanel } from '../components/SystemLogsPanel';
import { SystemUpgradeCard } from '../components/SystemUpgradeCard';
import type { AuditLogEntry, SystemData } from '../../shared/types';
import '../styles/secondary.css';

interface AuditLogPage {
  items: AuditLogEntry[];
  total: number;
  page: number;
  totalPages: number;
}

interface ConfigText {
  text: string;
}

const ACTION_LABELS: Record<string, string> = {
  'auth.login.success': '登录成功',
  'auth.login.failure': '登录失败',
  'auth.logout': '退出登录',
  'change.staged': '暂存变更',
  'change.applied': '应用变更',
  'change.confirmed': '确认保留',
  'change.discarded': '放弃变更',
  'change.reverted': '自动回滚',
  'change.apply_failed': '应用失败',
  'security.event.resolved': '更新安全事件',
  'audit.settings.updated': '更新审计策略',
  'flows.exported': '导出审计数据',
  'system.upgrade.apply': '在线版本升级',
  'system.upgrade.upload': '离线包升级',
};

const SERVICE_ICONS: Record<string, LucideIcon> = {
  'vyos-api': Server,
  ssh: SquareTerminal,
  dhcp: Network,
  dns: Globe2,
  'flow-collector': Activity,
  config: FileText,
};

const SERVICE_STATUS: Record<SystemData['services'][number]['status'], { label: string; tone: string }> = {
  running: { label: '运行中', tone: 'success' },
  stopped: { label: '已停止', tone: 'neutral' },
  degraded: { label: '降级', tone: 'warning' },
  unknown: { label: '未知（未知）', tone: 'info' },
};

function actionTone(action: string, result: AuditLogEntry['result']): string {
  if (result === 'failure') return 'danger';
  if (action.startsWith('auth.login') || action === 'flows.exported') return 'info';
  if (action === 'change.applied' || action === 'change.confirmed' || action === 'change.reverted') return 'success';
  if (action === 'change.staged' || action === 'security.event.resolved') return 'warning';
  return 'neutral';
}

export function SystemPage() {
  useDocumentTitle('系统与变更');
  const { user, mode, meta } = useAuth();
  const isAdmin = isAdminRole(user?.role);
  const changes = useChanges();
  const toast = useToast();
  const [tab, setTab] = useState<'audit' | 'syslogs' | 'config'>('audit');
  const [auditPage, setAuditPage] = useState(1);
  // Bumped by the page-level Refresh button so the admin-only alert and backup panels reload with the rest of the page.
  const [adminRefreshToken, setAdminRefreshToken] = useState(0);
  const system = useApi<SystemData>('/system');
  const auditLog = useApi<AuditLogPage>(isAdmin ? `/admin/audit?page=${auditPage}&pageSize=10` : null);
  const config = useApi<ConfigText>(isAdmin && tab === 'config' ? '/config/running' : null);
  const [copying, setCopying] = useState(false);
  const configLines = useMemo(() => (config.data ? config.data.text.replace(/\s+$/, '').split('\n') : []), [config.data]);
  const pendingCount = (changes.state?.staged.length ?? 0) + (changes.state?.pendingConfirm ? 1 : 0);

  const refreshAll = () => {
    system.refetch();
    if (isAdmin) {
      auditLog.refetch();
      setAdminRefreshToken((value) => value + 1);
    }
    if (isAdmin && tab === 'config') config.refetch();
    void changes.refresh();
  };

  const copyConfig = async () => {
    if (!config.data) return;
    try {
      await navigator.clipboard.writeText(config.data.text);
      toast.success(`已复制 ${configLines.length} 行运行配置。`);
    } catch {
      toast.error('浏览器拒绝剪贴板访问，请改用下载。', '复制失败');
    } finally {
      setCopying(false);
    }
  };

  const downloadConfig = () => {
    if (!config.data) return;
    const blob = new Blob([config.data.text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${system.data?.router.hostname ?? 'vyos'}-running.conf`;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast.success('已下载运行配置。');
  };

  const data = system.data;

  // Resource bars derived from real host facts. Unknown stays "未知"/"未启用", never a fabricated 0.
  const resourceRows: { label: string; value: number | null; unit: string; tone: 'green' | 'blue' | 'amber' | 'orange'; detail?: string; display?: string }[] = [];
  if (data) {
    const health = data.health;
    const memoryPair = formatBytePair(health.memoryUsedBytes, health.memoryTotalBytes);
    resourceRows.push({
      label: 'CPU 使用率',
      value: health.cpu ?? null,
      unit: '%',
      tone: 'green',
      detail: health.cpuCores !== null && health.cpuCores !== undefined ? `${health.cpuCores} 核` : undefined,
    });
    resourceRows.push({
      label: '内存使用',
      value: health.memory ?? null,
      unit: '%',
      tone: 'blue',
      detail: memoryPair !== UNKNOWN_TEXT ? memoryPair : undefined,
    });
    const swapTotal = health.swapTotalBytes;
    if (swapTotal === 0) {
      resourceRows.push({ label: '交换分区', value: null, unit: '%', tone: 'blue', display: '未启用' });
    } else {
      const swapPair = formatBytePair(health.swapUsedBytes, swapTotal);
      resourceRows.push({
        label: '交换分区',
        value: health.swapPercent ?? null,
        unit: '%',
        tone: 'blue',
        detail: swapPair !== UNKNOWN_TEXT ? swapPair : undefined,
      });
    }
    const disks = Array.isArray(health.disks) ? health.disks : [];
    if (disks.length > 0) {
      disks.forEach((disk) => {
        const pair = formatBytePair(disk.usedBytes, disk.totalBytes);
        resourceRows.push({
          label: `存储 ${disk.path || ''}`.trim(),
          value: disk.usedPercent ?? null,
          unit: '%',
          tone: 'amber',
          detail: pair !== UNKNOWN_TEXT ? pair : undefined,
        });
      });
    } else {
      resourceRows.push({ label: '存储使用', value: health.disk ?? null, unit: '%', tone: 'amber' });
    }
    resourceRows.push({ label: '最高温度', value: health.temperature ?? null, unit: '°C', tone: 'orange' });
  }

  return (
    <div className="page system-page">
      <PageHeader
        title="系统与变更"
        description="查看设备、服务、存储与操作审计。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => changes.setDrawerOpen(true)}>
              <History size={15} />
              变更中心
              {pendingCount > 0 && <span className="btn-count">{pendingCount}</span>}
            </button>
            <button type="button" className="btn btn-secondary" onClick={refreshAll} disabled={system.refreshing || auditLog.refreshing}>
              <RefreshCw size={15} className={system.refreshing ? 'spin' : undefined} />
              刷新
            </button>
          </>
        }
      />

      {system.loading && !data && <LoadingState label="正在读取系统信息…" rows={5} />}
      {system.error && !data && <ErrorState message={system.error} onRetry={system.refetch} />}

      {data && (
        <>
          {data.notices?.map((notice) => <Notice key={notice} tone="info">{notice}</Notice>)}
          <div className="system-top-grid">
            <section className="card device-card">
              <div className="card-head">
                <div>
                  <div className="card-title"><Server size={16} />设备信息</div>
                  <div className="card-sub">路由器与运行环境</div>
                </div>
              </div>
              <div className="card-body device-body">
                <div className="device-identity">
                  <span className="device-avatar"><Server size={24} /></span>
                  <div>
                    <h2>{data.router.hostname}</h2>
                    <p>{data.router.model} · {data.router.site}</p>
                  </div>
                </div>
                <dl className="device-facts">
                  <div><dt>VyOS 版本</dt><dd>{data.router.version}</dd></div>
                  <div><dt>运行时长</dt><dd>{formatUptime(data.router.uptimeSeconds)}</dd></div>
                  <div><dt>系统时区</dt><dd>{data.router.timezone}</dd></div>
                  <div><dt>管理接口</dt><dd className="mono">{data.storage.apiEndpoint ?? '未提供'}</dd></div>
                </dl>
                <div className="device-health">
                  <div className="device-health-head">
                    <h4>资源使用率</h4>
                    <span className="device-health-time">
                      {data.health.collectedAt !== null && data.health.collectedAt !== undefined
                        ? `采集于 ${formatTime(data.health.collectedAt, true)}`
                        : data.mode === 'live' ? '未知主机数据' : '演示数据'}
                    </span>
                  </div>
                  {resourceRows.map((metric) => (
                    <div key={metric.label} className="device-health-row">
                      <span>
                        {metric.label}
                        {metric.detail && <em className="device-health-detail">{metric.detail}</em>}
                      </span>
                      <SegmentedMeter percent={metric.value} segments={24} tone={metric.tone} compact />
                      <strong className="mono">{metric.display ?? (metric.value === null ? '未知' : `${metric.value.toFixed(metric.unit === '°C' ? 1 : 0)}${metric.unit}`)}</strong>
                    </div>
                  ))}
                  {Array.isArray(data.health.errors) && data.health.errors.length > 0 && (
                    <p className="device-health-errors">采集提示：{data.health.errors.join('；')}</p>
                  )}
                  <HostHealthDetails health={data.health} />
                </div>
              </div>
            </section>

            <section className="card services-card">
              <div className="card-head">
                <div>
                  <div className="card-title"><Activity size={16} />服务状态</div>
                  <div className="card-sub">
                    {data.mode === 'live'
                      ? '来自 systemd 与运行探测；无法确认时显示「未知」'
                      : '演示数据，服务状态为模拟值'}
                  </div>
                </div>
                <span className="table-count">
                  {data.services.filter((service) => service.status === 'running').length} 运行中
                  {data.services.some((service) => service.status === 'unknown') && ` · ${data.services.filter((service) => service.status === 'unknown').length} 未知`}
                  {' '}/ {data.services.length}
                </span>
              </div>
              <div className="card-body services-body">
                {data.services.map((service) => {
                  const Icon = SERVICE_ICONS[service.name] ?? Server;
                  const meta = SERVICE_STATUS[service.status];
                  return (
                    <div key={service.name} className="service-row">
                      <span className={cx('service-icon', `service-${service.status}`)}><Icon size={17} /></span>
                      <div className="service-copy">
                        <strong>{service.label}</strong>
                        <span>{service.detail}</span>
                      </div>
                      <Badge tone={meta.tone} dot>{meta.label}</Badge>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>

          <section className="sec-strip" aria-label="系统策略汇总">
            <span className="sec-stat">
              <span>流记录</span>
              <strong>{formatCount(data.storage.flowRecords)}<small> 条</small></strong>
            </span>
            <span className="sec-stat">
              <span>操作审计条目</span>
              <strong>{formatCount(data.storage.auditLogs)}<small> 条</small></strong>
            </span>
            <span className="sec-stat">
              <span>日志保留</span>
              <strong>{data.storage.retentionDays}<small> 天</small></strong>
            </span>
            <span className="sec-stat">
              <span>提交确认保护</span>
              <strong>{data.storage.confirmSeconds}<small> 秒</small></strong>
            </span>
          </section>

          {/* Admin-only production ops alerts: independent card, never inside .system-log-head tabs.
              The legacy Node backend omits meta.features, so the panel does not issue guaranteed 404s there. */}
          {isAdmin && (
            <AlertsOpsPanel
              backendSupportsAlerts={Boolean(meta?.features)}
              refreshToken={adminRefreshToken}
            />
          )}

          {/* Admin-only encrypted backup management. The Go API advertises meta.features and serves /api/backups/*;
              the legacy Node server has neither, so it keeps only the static CLI reference and is never probed. */}
          {isAdmin && (meta?.features ? (
            <BackupManagerPanel refreshToken={adminRefreshToken} />
          ) : (
            <BackupCliCard />
          ))}

          {isAdmin && meta?.features && (
            <SystemUpgradeCard refreshToken={adminRefreshToken} />
          )}

          <section className="card system-log-card">
            <div className="system-log-head">
              <div>
                <div className="card-title">
                  {tab === 'audit' ? <FileText size={16} /> : tab === 'syslogs' ? <SquareTerminal size={16} /> : <Terminal size={16} />}
                  {tab === 'audit' ? '操作审计日志' : tab === 'syslogs' ? '系统运行日志' : '运行配置快照'}
                </div>
                <div className="card-sub">
                  {!isAdmin
                    ? '仅管理员可查看操作审计、系统日志与运行配置'
                    : tab === 'audit'
                      ? '登录、变更、处置与导出记录'
                      : tab === 'syslogs'
                        ? '实时查看控制台、守卫服务、VyOS 与内核防火墙日志（敏感凭据自动脱敏）'
                        : mode === 'demo'
                          ? '只读预览'
                          : '只读脱敏快照'}
                </div>
              </div>
              {isAdmin && (
                <Segmented
                  ariaLabel="系统日志视图"
                  value={tab}
                  onChange={setTab}
                  options={[
                    { value: 'audit', label: '操作审计', icon: History },
                    { value: 'syslogs', label: '系统日志', icon: SquareTerminal },
                    { value: 'config', label: '运行配置', icon: Terminal },
                  ]}
                />
              )}
            </div>

            {!isAdmin && (
              <div className="card-pad">
                <Notice tone="info">操作审计与运行配置仅对管理员开放。</Notice>
              </div>
            )}

            {isAdmin && tab === 'audit' && (
              <>
                {auditLog.loading && !auditLog.data && <LoadingState label="正在读取审计日志…" rows={4} />}
                {auditLog.error && !auditLog.data && <div className="card-pad"><ErrorState message={auditLog.error} onRetry={auditLog.refetch} /></div>}
                {auditLog.data && auditLog.data.items.length === 0 && (
                  <EmptyState icon={History} title="暂无操作记录" description="登录、变更与处置操作会记录在这里。" />
                )}
                {auditLog.data && auditLog.data.items.length > 0 && (
                  <>
                    <div className="table-wrap">
                      <table className="data-table audit-table">
                        <thead>
                          <tr>
                            <th>时间</th>
                            <th>操作人</th>
                            <th>操作类型</th>
                            <th>对象与详情</th>
                            <th>结果</th>
                            <th>来源 IP</th>
                          </tr>
                        </thead>
                        <tbody>
                          {auditLog.data.items.map((entry) => (
                            <tr key={entry.id}>
                              <td><span className="cell-muted audit-time">{formatDateTime(entry.ts, true)}</span></td>
                              <td><strong className="cell-strong">{entry.actorName}</strong></td>
                              <td><Badge tone={actionTone(entry.action, entry.result)}>{ACTION_LABELS[entry.action] ?? entry.action}</Badge></td>
                              <td>
                                <div className="audit-target">
                                  <strong>{entry.target}</strong>
                                  {entry.detail && <span>{entry.detail}</span>}
                                </div>
                              </td>
                              <td>
                                {entry.result === 'success' ? (
                                  <span className="audit-result success"><CheckCircle2 size={14} /> 成功</span>
                                ) : (
                                  <span className="audit-result failure"><XCircle size={14} /> 失败</span>
                                )}
                              </td>
                              <td><span className="mono cell-muted">{entry.ip ?? '—'}</span></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <Pagination
                      page={auditLog.data.page}
                      pageSize={10}
                      total={auditLog.data.total}
                      totalPages={auditLog.data.totalPages}
                      onPage={setAuditPage}
                    />
                  </>
                )}
              </>
            )}

            {isAdmin && tab === 'syslogs' && (
              <SystemLogsPanel refreshToken={adminRefreshToken} />
            )}

            {isAdmin && tab === 'config' && (
              <div className="config-panel">
                {config.loading && !config.data && <LoadingState label="正在读取 VyOS 运行配置…" rows={7} />}
                {config.error && !config.data && <div className="card-pad"><ErrorState message={config.error} onRetry={config.refetch} /></div>}
                {config.data && (
                  <>
                    <div className="config-toolbar">
                      <div className="config-facts">
                        <Badge tone="neutral"><Terminal size={12} /> {configLines.length} 行</Badge>
                        <Badge tone="neutral"><Clock3 size={12} /> 读取于 {formatTime(Date.now(), true)}</Badge>
                        <span>只读快照 · UTF-8</span>
                      </div>
                      <div className="config-actions">
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => void copyConfig()} disabled={copying}>
                          {copying ? <Spinner size={14} /> : <Copy size={14} />}
                          复制配置
                        </button>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={downloadConfig}>
                          <Download size={14} />
                          下载 .conf
                        </button>
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => config.refetch()} disabled={config.refreshing}>
                          <RefreshCw size={14} className={config.refreshing ? 'spin' : undefined} />
                          重新读取
                        </button>
                      </div>
                    </div>
                    <div className="config-viewer" role="region" aria-label="运行配置内容">
                      <div className="config-gutter" aria-hidden="true">
                        {configLines.map((_, index) => <span key={index}>{index + 1}</span>)}
                      </div>
                      <pre className="config-code"><code>{config.data.text}</code></pre>
                    </div>
                    <div className="config-footnote">
                      <TriangleAlert size={13} />
                      敏感值已隐藏；快照仍含拓扑与地址，请妥善保管。
                    </div>
                  </>
                )}
              </div>
            )}
          </section>

          <div className="system-footer-meta">
            <span><ShieldCheck size={14} /> 当前会话：{user?.displayName}（{user ? roleLabel(user.role) : ''}）</span>
            <span>Vantage Console v0.3.0</span>
            <span>所有时间以浏览器本地时区显示</span>
          </div>
        </>
      )}
    </div>
  );
}
