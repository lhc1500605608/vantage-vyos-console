import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowLeftRight,
  Bell,
  Boxes,
  Cable,
  ChevronRight,
  CircleHelp,
  Command,
  CornerDownLeft,
  FlaskConical,
  Globe2,
  History,
  LayoutDashboard,
  Layers,
  LockKeyhole,
  LogOut,
  Menu,
  Moon,
  Radio,
  Route,
  Search,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UserCog,
  Users,
  X,
  type LucideIcon,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useApi } from '../hooks/useApi';
import { api, errorMessage } from '../api';
import { SEVERITY_META, cx, initials, roleLabel, timeAgo } from '../lib/format';
import type { SearchResults, SecurityData } from '../../shared/types';
import { ChangesConfirmBanner, ChangesOverlay } from './ChangesOverlay';
import { Spinner } from './ui';

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
  adminOnly?: boolean;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    label: '工作台',
    items: [{ to: '/', label: '概览', icon: LayoutDashboard, end: true }],
  },
  {
    label: '网络',
    items: [
      { to: '/interfaces', label: '接口管理', icon: Cable },
      { to: '/routing', label: '路由管理', icon: Route },
      { to: '/nat', label: 'NAT 转发', icon: ArrowLeftRight },
      { to: '/dhcp', label: 'DHCP 服务', icon: Server },
      { to: '/clients', label: '终端设备', icon: Users },
    ],
  },
  {
    label: '洞察',
    items: [{ to: '/traffic', label: '流量审计', icon: Activity }],
  },
  {
    label: '安全',
    items: [
      { to: '/firewall', label: '防火墙', icon: ShieldCheck, end: true },
      { to: '/firewall/objects', label: '防火墙对象库', icon: Boxes },
      { to: '/security', label: '安全中心', icon: ShieldAlert },
      { to: '/vpn', label: '远程接入', icon: Globe2 },
    ],
  },
  {
    label: '应用',
    items: [
      { to: '/apps', label: 'Docker 商店', icon: Layers },
      { to: '/containers', label: 'Podman 管理', icon: Boxes },
    ],
  },
  {
    label: '系统',
    items: [
      { to: '/diagnostics', label: '网络诊断', icon: Activity },
      { to: '/system', label: '系统与变更', icon: Settings2 },
      { to: '/account/security', label: '账户安全', icon: ShieldCheck },
      { to: '/admin/users', label: '用户与权限', icon: UserCog, adminOnly: true },
      { to: '/admin/secrets', label: '密钥库', icon: LockKeyhole, adminOnly: true },
    ],
  },
];

const SEARCH_PAGES: { path: string; title: string; group: string; icon: LucideIcon; keywords: string; adminOnly?: boolean }[] = [
  { path: '/', title: '网络概览', group: '工作台', icon: LayoutDashboard, keywords: 'dashboard overview 首页 总览 流量 状态' },
  { path: '/interfaces', title: '接口管理', group: '网络', icon: Cable, keywords: 'interface eth0 wan lan 网卡 接口' },
  { path: '/routing', title: '路由管理', group: '网络', icon: Route, keywords: 'route static 静态路由 下一跳 网关' },
  { path: '/nat', title: 'NAT 与端口转发', group: '网络', icon: ArrowLeftRight, keywords: 'nat dnat port forward 映射 端口转发' },
  { path: '/dhcp', title: 'DHCP 服务', group: '网络', icon: Server, keywords: 'dhcp dns 租约 地址池 静态分配' },
  { path: '/clients', title: '终端设备', group: '网络', icon: Users, keywords: 'client device 终端 设备 在线 隔离' },
  { path: '/traffic', title: '流量审计', group: '洞察', icon: Activity, keywords: 'traffic audit flow 会话 审计 应用 域名 日志' },
  { path: '/firewall', title: '防火墙', group: '安全', icon: ShieldCheck, keywords: 'firewall rule 规则 转发 入站 出站 策略 编辑 复制 默认动作' },
  { path: '/firewall/objects', title: '防火墙对象库', group: '安全', icon: Boxes, keywords: 'firewall alias group objects 地址组 网段 端口 端口范围 MAC IP set' },
  { path: '/security', title: '安全中心', group: '安全', icon: ShieldAlert, keywords: 'security threat 威胁 告警 封禁 防护' },
  { path: '/apps', title: 'Docker 商店', group: '应用', icon: Layers, keywords: 'docker store apps marketplace plugins registry image pull adguard home assistant nginx proxy manager uptime kuma file browser syncthing tailscale 应用商店 插件 一键安装 模板 下载镜像' },
  { path: '/containers', title: 'Podman 管理', group: '应用', icon: Boxes, keywords: 'podman docker container service image pull network volume compose stack logs 容器 镜像 下载 占用 健康 在线 Compose 编排 服务台' },
  { path: '/vpn', title: '远程接入', group: '安全', icon: Globe2, keywords: 'vpn wireguard wg tailscale peer 对等端 密钥 握手 远程接入 tailnet 节点' },
  { path: '/diagnostics', title: '网络诊断', group: '系统', icon: Activity, keywords: 'diagnostics ping traceroute tracert dns nslookup tcp port 排障 丢包 延迟 解析 端口探测 wol wake-on-lan 网络唤醒' },
  { path: '/system', title: '系统与变更', group: '系统', icon: Settings2, keywords: 'system settings config change history 系统 配置 审计日志 变更' },
  { path: '/admin/users', title: '用户与权限', group: '系统', icon: UserCog, keywords: 'user users permission permissions role account admin operator viewer 用户 用户管理 权限 授权 账号 角色 管理员 操作员 访客 rbac access', adminOnly: true },
  { path: '/account/security', title: '账户安全', group: '系统', icon: ShieldCheck, keywords: 'account security mfa totp 2fa 双因素 多因素 身份验证器 动态码 两步验证 authenticator 账户安全 安全设置' },
  { path: '/admin/secrets', title: '密钥库', group: '系统', icon: LockKeyhole, keywords: 'secret vault compose password aes 密钥库 密钥 密文 加密 环境变量 凭据 密码 轮换', adminOnly: true },
];

function BrandMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 36 36" width="34" height="34">
        <rect width="36" height="36" rx="11" fill="url(#brandGradient)" />
        <defs>
          <linearGradient id="brandGradient" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
            <stop stopColor="#d7fa7d" />
            <stop offset="1" stopColor="#54d4a4" />
          </linearGradient>
        </defs>
        <path d="M9.5 23.5c5.3-.6 4.1-10.7 10.6-10.7h5.3" fill="none" stroke="#0c241c" strokeWidth="2.8" strokeLinecap="round" />
        <circle cx="9.5" cy="23.5" r="3" fill="#0c241c" />
        <circle cx="25.7" cy="12.8" r="3" fill="#0c241c" />
        <circle cx="17.8" cy="17.8" r="1.9" fill="#0c241c" />
      </svg>
    </span>
  );
}

function Sidebar({
  mobileOpen,
  onClose,
}: {
  mobileOpen: boolean;
  onClose: () => void;
}) {
  const { user, mode, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <aside className={cx('sidebar', mobileOpen && 'is-open')} aria-label="主导航">
      <div className="sidebar-brand">
        <NavLink to="/" className="brand-link" onClick={onClose} aria-label="Vantage 概览">
          <BrandMark />
          <span className="brand-copy">
            <strong>Vantage</strong>
            <span>VYOS NETWORK CONSOLE</span>
          </span>
        </NavLink>
        <button type="button" className="sidebar-mobile-close" onClick={onClose} aria-label="关闭导航">
          <X size={19} />
        </button>
      </div>

      <div className="router-card">
        <span className="router-card-icon">
          <Radio size={16} />
        </span>
        <div className="router-card-copy">
          <strong>{mode === 'live' ? 'VyOS Router' : 'edge-gw-01'}</strong>
          <span>{mode === 'live' ? '实时设备 · HTTPS API' : 'VyOS 1.5 · 上海总部'}</span>
        </div>
        <span className={cx('router-live-dot', mode === 'live' && 'is-live')} title={mode === 'live' ? '已连接实时设备' : '演示设备'} />
      </div>

      <nav className="sidebar-nav">
        {NAV_GROUPS.map((group) => {
          const visibleItems = group.items.filter((item) => !item.adminOnly || user?.role === 'admin');
          if (visibleItems.length === 0) return null;
          return (
            <div className="nav-group" key={group.label}>
              <div className="nav-label">{group.label}</div>
              {visibleItems.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    onClick={onClose}
                    className={({ isActive }) => cx('nav-link', isActive && 'is-active')}
                  >
                    <Icon size={17} strokeWidth={1.9} className="nav-icon" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          );
        })}
      </nav>

      <div className="sidebar-spacer" />

      <div className={cx('env-card', mode === 'live' && 'env-live')}>
        <div className="env-card-title">
          {mode === 'live' ? <Radio size={14} /> : <FlaskConical size={14} />}
          <span>{mode === 'live' ? '实时设备模式' : '演示环境'}</span>
          <span className="env-version">v0.1</span>
        </div>
        <p>
          {mode === 'live'
            ? '通过 VyOS HTTPS API 读取与提交配置，每一项写入都需要二次确认。'
            : '全部数据均为模拟，不会连接或修改任何真实路由器。'}
        </p>
      </div>

      <div className="profile-row">
        <span className="avatar">{initials(user?.displayName ?? 'U')}</span>
        <div className="profile-copy">
          <strong>{user?.displayName}</strong>
          <span>{user ? roleLabel(user.role) : ''}</span>
        </div>
        <button type="button" className="profile-logout" onClick={handleLogout} title="退出登录" aria-label="退出登录">
          <LogOut size={16} />
        </button>
      </div>
    </aside>
  );
}

function Topbar({
  onOpenMenu,
  onOpenSearch,
  theme,
  onToggleTheme,
}: {
  onOpenMenu: () => void;
  onOpenSearch: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}) {
  const { mode } = useAuth();
  const { state, setDrawerOpen } = useChanges();
  const security = useApi<SecurityData>('/security');
  const [notifyOpen, setNotifyOpen] = useState(false);
  const notifyRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const pending = state?.pendingConfirm ?? null;
  const events = (security.data?.events ?? []).filter((event) => !event.resolved).slice(0, 4);
  const hasUnread = Boolean(pending) || (security.data?.stats.unresolved ?? 0) > 0;
  const changeCount = (state?.staged.length ?? 0) + (pending ? 1 : 0);

  useEffect(() => {
    if (!notifyOpen) return;
    security.refetch();
    const handleOutside = (event: MouseEvent) => {
      if (notifyRef.current && !notifyRef.current.contains(event.target as Node)) setNotifyOpen(false);
    };
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setNotifyOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [notifyOpen, security.refetch]);

  return (
    <header className="topbar">
      <button type="button" className="icon-button topbar-menu" onClick={onOpenMenu} aria-label="打开导航">
        <Menu size={19} />
      </button>
      <button type="button" className="topbar-search" onClick={onOpenSearch} aria-label="打开全局搜索">
        <Search size={16} />
        <span className="topbar-search-label">搜索终端、IP、域名或规则…</span>
        <span className="search-shortcut">
          <kbd>Ctrl</kbd>
          <kbd>K</kbd>
        </span>
      </button>

      <div className="topbar-right">
        <span className={cx('mode-pill', mode === 'live' ? 'mode-live' : 'mode-demo')} title={mode === 'live' ? '已连接真实 VyOS 设备' : '当前为模拟数据，不会触碰真实设备'}>
          {mode === 'live' ? <Radio size={13} /> : <FlaskConical size={13} />}
          {mode === 'live' ? '实时模式' : '演示模式'}
        </span>
        <button type="button" className="icon-button topbar-history" title="变更中心" aria-label="打开变更中心" onClick={() => setDrawerOpen(true)}>
          <History size={18} />
          {changeCount > 0 && <span className="topbar-count">{changeCount}</span>}
        </button>
        <button type="button" className="icon-button topbar-help" title="系统与帮助" aria-label="系统与帮助" onClick={() => navigate('/system')}>
          <CircleHelp size={18} />
        </button>
        <button type="button" className="icon-button" onClick={onToggleTheme} title={theme === 'dark' ? '切换到浅色外观' : '切换到深色外观'} aria-label="切换外观主题">
          {theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
        </button>
        <div className="topbar-notify" ref={notifyRef}>
          <button
            type="button"
            className={cx('icon-button', notifyOpen && 'is-active')}
            onClick={() => setNotifyOpen((open) => !open)}
            aria-label="通知中心"
            aria-expanded={notifyOpen}
            title="通知"
          >
            <Bell size={18} />
            {hasUnread && <span className="notify-dot" />}
          </button>
          {notifyOpen && (
            <div className="notify-popover" role="dialog" aria-label="通知中心">
              <div className="notify-head">
                <strong>通知</strong>
                <span>{events.length + (pending ? 1 : 0)} 条未处理</span>
              </div>
              <div className="notify-list">
                {pending && (
                  <button
                    type="button"
                    className="notify-item notify-item-pending"
                    onClick={() => { setNotifyOpen(false); navigate('/system'); }}
                  >
                    <span className="notify-icon"><Layers size={15} /></span>
                    <span className="notify-copy">
                      <strong>更改等待确认保留</strong>
                      <span>{pending.title}</span>
                      <em>请查看页面顶部的确认横幅</em>
                    </span>
                    <ChevronRight size={15} />
                  </button>
                )}
                {events.map((event) => {
                  const severity = SEVERITY_META[event.severity];
                  return (
                    <button
                      key={event.id}
                      type="button"
                      className="notify-item"
                      onClick={() => { setNotifyOpen(false); navigate(`/security?event=${encodeURIComponent(event.id)}`); }}
                    >
                      <span className={`notify-icon severity-${event.severity}`}><ShieldAlert size={15} /></span>
                      <span className="notify-copy">
                        <strong>{event.title}</strong>
                        <span>{event.clientName ?? event.sourceIp} · {timeAgo(event.ts)}</span>
                        <em className={`severity-text-${event.severity}`}>{severity.label} · {event.action === 'blocked' ? '已阻断' : '需关注'}</em>
                      </span>
                      <ChevronRight size={15} />
                    </button>
                  );
                })}
                {!pending && events.length === 0 && (
                  <div className="notify-empty">
                    {security.loading ? <><Spinner size={15} /> 正在读取通知…</> : '暂无新的安全告警。'}
                  </div>
                )}
              </div>
              <button type="button" className="notify-footer" onClick={() => { setNotifyOpen(false); navigate('/security'); }}>
                进入安全中心
                <ChevronRight size={14} />
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}

function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<SearchResults | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setResults(null);
    setError(null);
    const timer = window.setTimeout(() => inputRef.current?.focus(), 40);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('keydown', onKey);
      document.body.style.overflow = previous;
    };
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    const term = query.trim();
    if (!term) {
      setResults(null);
      setLoading(false);
      setError(null);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    const timer = window.setTimeout(async () => {
      try {
        const data = await api<SearchResults>(`/search?q=${encodeURIComponent(term)}`, { signal: controller.signal });
        setResults(data);
        setError(null);
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, 180);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [query, open]);

  const go = useCallback(
    (path: string) => {
      navigate(path);
      onClose();
    },
    [navigate, onClose],
  );

  const term = query.trim().toLowerCase();
  const canSeeAdminPages = user?.role === 'admin';
  const allowedPages = useMemo(
    () => SEARCH_PAGES.filter((page) => !page.adminOnly || canSeeAdminPages),
    [canSeeAdminPages],
  );
  const pages = useMemo(() => {
    if (!term) return allowedPages;
    return allowedPages.filter((page) => `${page.title} ${page.group} ${page.keywords}`.toLowerCase().includes(term));
  }, [term, allowedPages]);

  const dynamicCount = results ? results.clients.length + results.rules.length + results.routes.length + results.flows.length : 0;

  if (!open) return null;

  return createPortal(
    <div className="palette-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="全局搜索">
        <div className="palette-input-row">
          <Search size={19} aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="搜索终端、IP、域名、应用、规则或页面…"
            aria-label="全局搜索"
            spellCheck={false}
            autoComplete="off"
          />
          {loading && <Spinner size={16} />}
          <button type="button" className="palette-close" onClick={onClose} aria-label="关闭搜索">
            Esc
          </button>
        </div>
        <div className="palette-results">
          {!term && (
            <div className="palette-section">
              <div className="palette-section-title">快速跳转</div>
              <div className="palette-grid">
                {pages.map((page) => {
                  const Icon = page.icon;
                  return (
                    <button key={page.path} type="button" className="palette-page" onClick={() => go(page.path)}>
                      <span className="palette-page-icon"><Icon size={16} /></span>
                      <span><strong>{page.title}</strong><em>{page.group}</em></span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {term && pages.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">页面</div>
              {pages.map((page) => {
                const Icon = page.icon;
                return (
                  <button key={page.path} type="button" className="palette-row" onClick={() => go(page.path)}>
                    <span className="palette-row-icon"><Icon size={16} /></span>
                    <span className="palette-row-copy"><strong>{page.title}</strong><em>{page.group}</em></span>
                    <CornerDownLeft size={14} className="palette-row-arrow" />
                  </button>
                );
              })}
            </div>
          )}

          {term && results && results.clients.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">终端设备</div>
              {results.clients.map((client) => (
                <button key={client.id} type="button" className="palette-row" onClick={() => go(`/clients?client=${encodeURIComponent(client.id)}`)}>
                  <span className="palette-row-icon"><Users size={16} /></span>
                  <span className="palette-row-copy"><strong>{client.name}</strong><em>{client.ip}</em></span>
                  <span className={`badge badge-${client.online ? 'success' : 'neutral'}`}>{client.online ? '在线' : '离线'}</span>
                </button>
              ))}
            </div>
          )}

          {term && results && results.rules.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">防火墙规则</div>
              {results.rules.map((rule) => (
                <button key={`${rule.chain}-${rule.id}`} type="button" className="palette-row" onClick={() => go(`/firewall?chain=${rule.chain}&highlight=${rule.id}`)}>
                  <span className="palette-row-icon"><ShieldCheck size={16} /></span>
                  <span className="palette-row-copy"><strong>#{rule.id} · {rule.description}</strong><em>{rule.chain} · {rule.action}</em></span>
                  <ChevronRight size={14} className="palette-row-arrow" />
                </button>
              ))}
            </div>
          )}

          {term && results && results.routes.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">静态路由</div>
              {results.routes.map((route) => (
                <button key={route.destination} type="button" className="palette-row" onClick={() => go(`/routing?highlight=${encodeURIComponent(route.destination)}`)}>
                  <span className="palette-row-icon"><Route size={16} /></span>
                  <span className="palette-row-copy"><strong>{route.destination}</strong><em>下一跳 {route.nextHop}</em></span>
                  <ChevronRight size={14} className="palette-row-arrow" />
                </button>
              ))}
            </div>
          )}

          {term && results && results.flows.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">流量会话</div>
              {results.flows.map((flow) => (
                <button key={flow.id} type="button" className="palette-row" onClick={() => go(`/traffic?flow=${flow.id}`)}>
                  <span className="palette-row-icon"><Activity size={16} /></span>
                  <span className="palette-row-copy"><strong>{flow.label}</strong><em>会话 #{flow.id} · {timeAgo(flow.ts)}</em></span>
                  <ChevronRight size={14} className="palette-row-arrow" />
                </button>
              ))}
            </div>
          )}

          {term && error && <div className="palette-message">{error}</div>}
          {term && results && !loading && pages.length === 0 && dynamicCount === 0 && (
            <div className="palette-empty">
              <span><Globe2 size={24} /></span>
              <strong>没有找到与“{query.trim()}”相关的结果</strong>
              <p>可以尝试完整的 IP 地址、域名、应用名称、终端名称或规则编号。</p>
            </div>
          )}
        </div>
        <div className="palette-footer">
          <span><kbd>Esc</kbd> 关闭</span>
          <span><Command size={13} /> 搜索范围：页面、终端、防火墙规则、路由与流量会话</span>
        </div>
      </div>
    </div>,
    document.body,
  );
}

export function AppShell() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [theme, setTheme] = useState<'light' | 'dark'>(() => (document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'));
  const location = useLocation();

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('vantage-theme', theme);
    } catch {
      // Theme persistence is optional.
    }
  }, [theme]);

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, []);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, [location.pathname]);

  const closeSearch = useCallback(() => setSearchOpen(false), []);
  const toggleTheme = useCallback(() => setTheme((value) => (value === 'dark' ? 'light' : 'dark')), []);

  return (
    <div className="app-shell">
      <Sidebar mobileOpen={mobileOpen} onClose={() => setMobileOpen(false)} />
      {mobileOpen && <div className="mobile-scrim" onClick={() => setMobileOpen(false)} aria-hidden="true" />}
      <div className="main">
        <Topbar onOpenMenu={() => setMobileOpen(true)} onOpenSearch={() => setSearchOpen(true)} theme={theme} onToggleTheme={toggleTheme} />
        <ChangesConfirmBanner />
        <Outlet />
      </div>
      <CommandPalette open={searchOpen} onClose={closeSearch} />
      <ChangesOverlay />
    </div>
  );
}

export function useDocumentTitle(title?: string) {
  useEffect(() => {
    document.title = title ? `${title} · Vantage` : 'Vantage · VyOS 网络控制台';
  }, [title]);
}
