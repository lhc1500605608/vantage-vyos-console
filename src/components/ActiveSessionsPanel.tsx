import { useState } from 'react';
import { Laptop, LogOut, Monitor, RefreshCw, Smartphone } from 'lucide-react';
import { Badge, ConfirmDialog, EmptyState, Spinner } from './ui';
import { useApi } from '../hooks/useApi';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { formatDateTime, timeAgo } from '../lib/format';

export interface ActiveSessionItem {
  id: string;
  createdAt: number;
  expiresAt: number;
  lastSeenAt: number;
  ip: string;
  userAgent: string;
  current: boolean;
}

function summarizeUserAgent(ua: string): { label: string; mobile: boolean } {
  const lower = ua.toLowerCase();
  const mobile = /iphone|ipad|android|mobile/.test(lower);
  const browser = /edg\//.test(lower)
    ? 'Edge'
    : /firefox\//.test(lower)
      ? 'Firefox'
      : /chrome\//.test(lower)
        ? 'Chrome'
        : /safari\//.test(lower)
          ? 'Safari'
          : '浏览器';
  const os = /windows/.test(lower)
    ? 'Windows'
    : /iphone|ipad/.test(lower)
      ? 'iOS'
      : /mac os x|macintosh/.test(lower)
        ? 'macOS'
        : /android/.test(lower)
          ? 'Android'
          : /linux/.test(lower)
            ? 'Linux'
            : '未知系统';
  return { label: ua ? `${browser} · ${os}` : '未知客户端', mobile };
}

export function ActiveSessionsPanel() {
  const toast = useToast();
  const { data, loading, refreshing, refetch } = useApi<{ sessions: ActiveSessionItem[] }>('/auth/sessions', { refreshMs: 30000 });
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [confirmOthers, setConfirmOthers] = useState(false);
  const [revokingOthers, setRevokingOthers] = useState(false);

  const sessions = data?.sessions ?? [];
  const otherCount = sessions.filter((s) => !s.current).length;

  const revokeOne = async (item: ActiveSessionItem) => {
    setRevokingId(item.id);
    try {
      await api(`/auth/sessions/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
      toast.success('已将该设备会话强制下线。', '会话已吊销');
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '下线失败');
    } finally {
      setRevokingId(null);
    }
  };

  const revokeOthers = async () => {
    setRevokingOthers(true);
    try {
      const res = await api<{ ok: boolean; removed: number }>('/auth/sessions/revoke-others', { method: 'POST', body: {} });
      toast.success(`已踢出其他 ${res.removed} 台活跃设备。`, '会话已清理');
      setConfirmOthers(false);
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '操作失败');
    } finally {
      setRevokingOthers(false);
    }
  };

  return (
    <section className="identity-panel identity-section" aria-labelledby="active-sessions-title">
      <header className="identity-section-head">
        <div className="identity-section-title">
          <span className="identity-section-icon" aria-hidden="true"><Monitor size={18} /></span>
          <div>
            <h2 id="active-sessions-title">活跃登录设备</h2>
            <p className="identity-section-desc">查看当前账号的所有有效登录会话，可随时踢出异常或闲置设备。</p>
          </div>
        </div>
        <div className="identity-actions">
          <button type="button" className="id-btn secondary id-btn-sm" onClick={refetch} disabled={refreshing}>
            <RefreshCw size={14} className={refreshing ? 'spin' : undefined} /> 刷新
          </button>
          {otherCount > 0 && (
            <button type="button" className="id-btn danger id-btn-sm" onClick={() => setConfirmOthers(true)}>
              <LogOut size={14} /> 踢出其他设备（{otherCount}）
            </button>
          )}
        </div>
      </header>

      {loading && sessions.length === 0 ? (
        <div className="inline-loading"><Spinner size={15} /> 正在加载活跃会话…</div>
      ) : sessions.length === 0 ? (
        <EmptyState compact icon={Monitor} title="暂无活跃会话记录" description="请刷新重试。" />
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>设备 / 客户端</th>
                <th>来源 IP</th>
                <th>登录时间</th>
                <th>最近活跃</th>
                <th className="col-action">操作</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((item) => {
                const { label, mobile } = summarizeUserAgent(item.userAgent);
                const DeviceIcon = mobile ? Smartphone : Laptop;
                return (
                  <tr key={item.id}>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <DeviceIcon size={15} aria-hidden="true" />
                        <strong title={item.userAgent}>{label}</strong>
                        {item.current && <Badge tone="success">当前设备</Badge>}
                      </div>
                    </td>
                    <td className="mono">{item.ip || '—'}</td>
                    <td className="cell-muted">{formatDateTime(item.createdAt)}</td>
                    <td className="cell-muted" title={formatDateTime(item.lastSeenAt, true)}>{timeAgo(item.lastSeenAt)}</td>
                    <td className="col-action">
                      {item.current ? (
                        <span className="cell-muted">本机</span>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          disabled={revokingId === item.id}
                          onClick={() => void revokeOne(item)}
                        >
                          {revokingId === item.id ? <Spinner size={13} /> : <LogOut size={13} />} 下线
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={confirmOthers}
        title="踢出其他全部登录设备？"
        description={`将立即吊销除当前浏览器外的其余 ${otherCount} 个活跃会话，这些设备需重新登录。`}
        confirmLabel="全部踢出"
        busy={revokingOthers}
        onClose={() => { if (!revokingOthers) setConfirmOthers(false); }}
        onConfirm={() => void revokeOthers()}
      />
    </section>
  );
}
