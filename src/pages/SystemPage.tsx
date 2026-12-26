import { useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock3,
  Copy,
  Database,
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
import type { AuditLogEntry, SystemData } from '../../shared/types';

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
  stopped: { label: '未运行', tone: 'neutral' },
  degraded: { label: '降级', tone: 'warning' },
  unknown: { label: '未探测', tone: 'info' },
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
  const { user, mode } = useAuth();
  const isAdmin = isAdminRole(user?.role);
  const changes = useChanges();
  const toast = useToast();
  const [tab, setTab] = useState<'audit' | 'config'>('audit');
  const [auditPage, setAuditPage] = useState(1);
  const system = useApi<SystemData>('/system');
  const auditLog = useApi<AuditLogPage>(isAdmin ? `/admin/audit?page=${auditPage}&pageSize=10` : null);
  const config = useApi<ConfigText>(isAdmin && tab === 'config' ? '/config/running' : null);
  const [copying, setCopying] = useState(false);
  const configLines = useMemo(() => (config.data ? config.data.text.replace(/\s+$/, '').split('\n') : []), [config.data]);
  const pendingCount = (changes.state?.staged.length ?? 0) + (changes.state?.pendingConfirm ? 1 : 0);

  const refreshAll = () => {
    system.refetch();
    if (isAdmin) auditLog.refetch();
    if (isAdmin && tab === 'config') config.refetch();
    void changes.refresh();
  };

  const copyConfig = async () => {
    if (!config.data) return;
    try {
      await navigator.clipboard.writeText(config.data.text);
      toast.success(`已复制 ${configLines.length} 行运行配置到剪贴板。`);
    } catch {
      toast.error('浏览器拒绝了剪贴板访问，请使用下载按钮保存配置。', '复制失败');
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
    toast.success('运行配置快照已下载。');
  };

  const data = system.data;

  return (
    <div className="page system-page">
      <PageHeader
        eyebrow={<><Server size={13} /> SYSTEM · CONFIGURATION & AUDIT</>}
        title="系统与变更"
        description="查看设备信息、服务状态与存储策略，审计每一次管理操作，并在需要时导出只读运行配置快照。"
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

      {data?.notices?.map((notice) => <Notice key={notice} tone="info">{notice}</Notice>)}
      {system.loading && !data && <LoadingState label="正在读取系统信息…" rows={5} />}
      {system.error && !data && <ErrorState message={system.error} onRetry={system.refetch} />}

      {data && (
        <>
          <div className="system-top-grid">
            <section className="card device-card">
              <div className="card-head">
                <div>
                  <div className="card-title"><Server size={16} />设备信息</div>
                  <div className="card-sub">控制台当前连接的路由器与运行环境</div>
                </div>
                <Badge tone={mode === 'live' ? 'success' : 'warning'} dot>{mode === 'live' ? '实时设备' : '演示设备'}</Badge>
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
                  <div><dt>管理接口</dt><dd className="mono">{data.storage.apiEndpoint ?? '本地演示适配器'}</dd></div>
                </dl>
                <div className="device-health">
                  <h4>资源使用率</h4>
                  {[
                    { label: 'CPU 负载', value: data.health.cpu, unit: '%', tone: 'green' },
                    { label: '内存使用', value: data.health.memory, unit: '%', tone: 'blue' },
                    { label: '存储使用', value: data.health.disk, unit: '%', tone: 'amber' },
                    { label: '核心温度', value: data.health.temperature, unit: '°C', tone: 'orange' },
                  ].map((metric) => (
                    <div key={metric.label} className="device-health-row">
                      <span>{metric.label}</span>
                      <div className="device-health-track"><span className={`tone-${metric.tone}`} style={{ width: `${metric.value === null ? 0 : Math.min(100, Math.max(2, metric.value))}%` }} /></div>
                      <strong>{metric.value === null ? '未采集' : `${metric.value.toFixed(metric.unit === '°C' ? 1 : 0)}${metric.unit}`}</strong>
                    </div>
                  ))}
                </div>
              </div>
            </section>

            <section className="card services-card">
              <div className="card-head">
                <div>
                  <div className="card-title"><Activity size={16} />服务状态</div>
                  <div className="card-sub">当前模式下可观测的组件与服务</div>
                </div>
                <span className="table-count">{data.services.filter((service) => service.status === 'running').length} / {data.services.length} 运行中</span>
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

          <section className="metric-strip" aria-label="系统策略汇总">
            <div className="metric-tile">
              <span className="metric-icon tone-green"><Database size={17} /></span>
              <div>
                <span>流记录条数</span>
                <strong>{formatCount(data.storage.flowRecords)}<small>条</small></strong>
                <em>本地 SQLite 审计库</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-blue"><FileText size={17} /></span>
              <div>
                <span>操作审计条目</span>
                <strong>{formatCount(data.storage.auditLogs)}<small>条</small></strong>
                <em>只追加写入，不记录密码与密钥</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-violet"><Clock3 size={17} /></span>
              <div>
                <span>日志保留策略</span>
                <strong>{data.storage.retentionDays}<small>天</small></strong>
                <em>可在流量审计 → 审计策略中调整</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-amber"><ShieldCheck size={17} /></span>
              <div>
                <span>提交确认保护</span>
                <strong>{data.storage.confirmSeconds}<small>秒</small></strong>
                <em>未确认的配置变更自动回滚</em>
              </div>
            </div>
          </section>

          <section className="card system-log-card">
            <div className="system-log-head">
              <div>
                <div className="card-title">{tab === 'audit' ? <FileText size={16} /> : <Terminal size={16} />}{tab === 'audit' ? '操作审计日志' : '运行配置快照'}</div>
                <div className="card-sub">
                  {!isAdmin ? '仅管理员可查看操作审计与运行配置' : tab === 'audit' ? '记录登录、配置变更、封禁处置与审计数据导出的完整链路' : mode === 'demo' ? '由当前演示运行状态生成的 VyOS 风格配置预览，不代表真实设备配置' : '通过 VyOS API show configuration commands 读取的脱敏只读快照'}
                </div>
              </div>
              {isAdmin && (
                <Segmented
                  ariaLabel="系统日志视图"
                  value={tab}
                  onChange={setTab}
                  options={[
                    { value: 'audit', label: '操作审计', icon: History },
                    { value: 'config', label: '运行配置', icon: Terminal },
                  ]}
                />
              )}
            </div>

            {!isAdmin && (
              <div className="card-pad">
                <Notice tone="info">操作审计日志与运行配置快照仅对管理员开放。当前角色可查看设备状态、服务与存储统计。</Notice>
              </div>
            )}

            {isAdmin && tab === 'audit' && (
              <>
                {auditLog.loading && !auditLog.data && <LoadingState label="正在读取审计日志…" rows={4} />}
                {auditLog.error && !auditLog.data && <div className="card-pad"><ErrorState message={auditLog.error} onRetry={auditLog.refetch} /></div>}
                {auditLog.data && auditLog.data.items.length === 0 && (
                  <EmptyState icon={History} title="暂无操作记录" description="登录、变更与安全处置操作会自动记录在这里。" />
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
                    {mode === 'demo' && (
                      <Notice tone="warning" compact>
                        这是演示状态生成的配置预览。真实模式会通过 VyOS API 获取设备上的运行配置，且 Any 写操作仍需经过应用确认流程。
                      </Notice>
                    )}
                    <div className="config-viewer" role="region" aria-label="运行配置内容">
                      <div className="config-gutter" aria-hidden="true">
                        {configLines.map((_, index) => <span key={index}>{index + 1}</span>)}
                      </div>
                      <pre className="config-code"><code>{config.data.text}</code></pre>
                    </div>
                    <div className="config-footnote">
                      <TriangleAlert size={13} />
                      密码、API Key、预共享密钥与容器环境变量等敏感值已自动隐藏；快照仍包含网络拓扑、地址与路由信息，请妥善保管，不要公开分享。
                    </div>
                  </>
                )}
              </div>
            )}
          </section>

          <div className="system-footer-meta">
            <span><ShieldCheck size={14} /> 当前会话：{user?.displayName}（{user ? roleLabel(user.role) : ''}）</span>
            <span>Vantage Console v0.1.0</span>
            <span>所有时间以浏览器本地时区显示</span>
          </div>
        </>
      )}
    </div>
  );
}
