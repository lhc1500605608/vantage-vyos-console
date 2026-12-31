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
  Globe2,
  History,
  LayoutDashboard,
  Layers,
  LockKeyhole,
  LogOut,
  Menu,
  Moon,
  Palette,
  PanelLeftClose,
  PanelLeftOpen,
  RadioTower,
  Route,
  Search,
  Server,
  Settings,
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
import { useAppearance } from '../context/AppearanceContext';
import { useChanges } from '../context/ChangesContext';
import { clearApiCache, useApi } from '../hooks/useApi';
import { api, errorMessage } from '../api';
import { SEVERITY_META, cx, initials, roleLabel, timeAgo } from '../lib/format';
import type { SearchResults, SecurityData } from '../../shared/types';
import { AppearanceBackdrop } from './AppearanceBackdrop';
import { AppearanceDialog } from './AppearanceDialog';
import { ChangesConfirmBanner, ChangesOverlay } from './ChangesOverlay';
import { Spinner } from './ui';

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
  adminOnly?: boolean;
  feature?: 'containers';
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    label: '',
    items: [{ to: '/', label: '概览', icon: LayoutDashboard, end: true }],
  },
  {
    label: '网络',
    items: [
      { to: '/interfaces', label: '接口管理', icon: Cable },
      { to: '/routing', label: '路由管理', icon: Route },
      { to: '/wan', label: 'WAN / 多拨', icon: RadioTower },
      { to: '/nat', label: 'NAT 转发', icon: ArrowLeftRight },
      { to: '/dhcp', label: 'DHCP 服务', icon: Server },
      { to: '/clients', label: '终端设备', icon: Users },
      { to: '/traffic', label: '流量审计', icon: Activity },
    ],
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
      { to: '/apps', label: 'Docker 商店', icon: Layers, feature: 'containers' },
      { to: '/containers', label: 'Podman 管理', icon: Boxes, feature: 'containers' },
    ],
  },
  {
    label: '系统',
    items: [
      { to: '/diagnostics', label: '网络诊断', icon: Activity },
      { to: '/system', label: '系统与变更', icon: Settings2 },
      { to: '/settings', label: '系统设置', icon: Settings },
      { to: '/account/security', label: '账户安全', icon: ShieldCheck },
      { to: '/admin/users', label: '用户与权限', icon: UserCog, adminOnly: true },
      { to: '/admin/secrets', label: '密钥库', icon: LockKeyhole, adminOnly: true },
    ],
  },
];

const SEARCH_PAGES: { path: string; title: string; group: string; icon: LucideIcon; keywords: string; adminOnly?: boolean; feature?: 'containers' }[] = [
  { path: '/', title: '网络概览', group: '控制台', icon: LayoutDashboard, keywords: 'dashboard overview 首页 总览 流量 状态 概览' },
  { path: '/interfaces', title: '接口管理', group: '网络', icon: Cable, keywords: 'interface eth0 wan lan 网卡 接口' },
  { path: '/routing', title: '路由管理', group: '网络', icon: Route, keywords: 'route static 静态路由 下一跳 网关' },
  { path: '/wan', title: '多线接入 · WAN 与 PPPoE', group: '网络', icon: RadioTower, keywords: 'wan pppoe multi-wan 多拨 多线 宽带 拨号 默认出口 默认路由 负载均衡 故障切换 聚合 运行态' },
  { path: '/nat', title: 'NAT 与端口转发', group: '网络', icon: ArrowLeftRight, keywords: 'nat dnat port forward 映射 端口转发' },
  { path: '/dhcp', title: 'DHCP 服务', group: '网络', icon: Server, keywords: 'dhcp dns 租约 地址池 静态分配' },
  { path: '/clients', title: '终端设备', group: '网络', icon: Users, keywords: 'client device 终端 设备 在线 隔离' },
  { path: '/traffic', title: '流量审计', group: '网络', icon: Activity, keywords: 'traffic audit flow 会话 审计 应用 域名 日志' },
  { path: '/firewall', title: '防火墙', group: '安全', icon: ShieldCheck, keywords: 'firewall rule 规则 转发 入站 出站 策略 编辑 复制 默认动作' },
  { path: '/firewall/objects', title: '防火墙对象库', group: '安全', icon: Boxes, keywords: 'firewall alias group objects 地址组 网段 端口 端口范围 MAC IP set' },
  { path: '/security', title: '安全中心', group: '安全', icon: ShieldAlert, keywords: 'security threat 威胁 告警 封禁 防护' },
  { path: '/apps', title: 'Docker 商店', group: '应用', icon: Layers, feature: 'containers', keywords: 'docker store apps marketplace plugins registry image pull adguard home assistant nginx proxy manager uptime kuma file browser syncthing tailscale 应用商店 插件 一键安装 模板 下载镜像' },
  { path: '/containers', title: 'Podman 管理', group: '应用', icon: Boxes, feature: 'containers', keywords: 'podman docker container service image pull network volume compose stack logs 容器 镜像 下载 占用 健康 在线 Compose 编排 服务台' },
  { path: '/vpn', title: '远程接入', group: '安全', icon: Globe2, keywords: 'vpn wireguard wg tailscale peer 对等端 密钥 握手 远程接入 tailnet 节点' },
  { path: '/diagnostics', title: '网络诊断', group: '系统', icon: Activity, keywords: 'diagnostics ping traceroute tracert dns nslookup tcp port 排障 丢包 延迟 解析 端口探测 wol wake-on-lan 网络唤醒' },
  { path: '/system', title: '系统与变更', group: '系统', icon: Settings2, keywords: 'system settings config change history 系统 配置 审计日志 变更' },
  { path: '/settings', title: '系统设置', group: '系统', icon: Settings, keywords: 'settings preferences appearance theme wallpaper registries mirror 系统设置 外观 主题 背景 壁纸 镜像 仓库 设置 偏好' },
  { path: '/admin/users', title: '用户与权限', group: '系统', icon: UserCog, keywords: 'user users permission permissions role account admin operator viewer 用户 用户管理 权限 授权 账号 角色 管理员 操作员 访客 rbac access', adminOnly: true },
  { path: '/account/security', title: '账户安全', group: '系统', icon: ShieldCheck, keywords: 'account security mfa totp 2fa 双因素 多因素 身份验证器 动态码 两步验证 authenticator 账户安全 安全设置' },
  { path: '/admin/secrets', title: '密钥库', group: '系统', icon: LockKeyhole, keywords: 'secret vault compose password aes 密钥库 密钥 密文 加密 环境变量 凭据 密码 轮换', adminOnly: true },
];

function BrandMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <Route size={18} strokeWidth={2.2} />
    </span>
  );
}

function Sidebar({
  mobileOpen,
  collapsed,
  onToggleCollapse,
  onClose,
}: {
  mobileOpen: boolean;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onClose: () => void;
}) {
  const { user, mode, meta, logout } = useAuth();
  const containersEnabled = meta?.features?.containers !== false;
  const navigate = useNavigate();

  const handleLogout = async () => {
    clearApiCache();
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <aside className={cx('sidebar', mobileOpen && 'is-open', collapsed && 'is-collapsed')} aria-label="主导航">
      <div className="sidebar-brand">
        <NavLink to="/" className="brand-link" onClick={onClose} aria-label="Vantage 概览" title="Vantage 概览">
          <BrandMark />
          <span className="brand-copy">
            <strong>Vantage</strong>
          </span>
          <span
            className={cx('sidebar-live-dot', mode === 'live' && 'is-live')}
            title={mode === 'live' ? '已连接实时设备' : '演示设备'}
            aria-label={mode === 'live' ? '已连接实时设备' : '演示设备'}
            role="status"
          />
        </NavLink>
        <button
          type="button"
          className="sidebar-collapse-btn"
          onClick={onToggleCollapse}
          title={collapsed ? '展开侧边栏' : '收起侧边栏'}
          aria-label={collapsed ? '展开侧边栏' : '收起侧边栏'}
          aria-expanded={!collapsed}
        >
          {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
        </button>
        <button type="button" className="sidebar-mobile-close" onClick={onClose} aria-label="关闭导航">
          <X size={19} />
        </button>
      </div>

      <nav className="sidebar-nav" aria-label="功能导航">
        {NAV_GROUPS.map((group) => {
          const visibleItems = group.items.filter((item) => (!item.adminOnly || user?.role === 'admin') && (item.feature !== 'containers' || containersEnabled));
          if (visibleItems.length === 0) return null;
          return (
            <div className={cx('nav-group', !group.label && 'nav-group-lead')} key={group.label || group.items[0]?.to}>
              {group.label && <div className="nav-label">{group.label}</div>}
              {visibleItems.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    onClick={onClose}
                    title={collapsed ? item.label : undefined}
                    className={({ isActive }) => cx('nav-link', isActive && 'is-active')}
                  >
                    <Icon size={17} strokeWidth={1.9} className="nav-icon" />
                    <span className="nav-link-label">{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          );
        })}
      </nav>

      <div className="sidebar-spacer" />

      <div className="profile-row">
        <span className={`avatar${user?.avatarUrl ? ' has-image' : ''}`} title={collapsed ? `${user?.displayName ?? ''} (${user ? roleLabel(user.role) : ''})` : undefined}>
          {user?.avatarUrl ? <img src={user.avatarUrl} alt="" /> : initials(user?.displayName ?? 'U')}
        </span>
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
  onOpenAppearance,
  appearanceOpen,
  theme,
  onToggleTheme,
}: {
  onOpenMenu: () => void;
  onOpenSearch: () => void;
  onOpenAppearance: () => void;
  appearanceOpen: boolean;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}) {
  const { state, drawerOpen, setDrawerOpen } = useChanges();
  const security = useApi<SecurityData>('/security');
  const [notifyOpen, setNotifyOpen] = useState(false);
  const notifyRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const location = useLocation();
  const currentPage = useMemo(
    () => SEARCH_PAGES.find((page) => page.path === location.pathname) ?? null,
    [location.pathname],
  );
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
      {currentPage && (
        <div className="topbar-crumb" aria-label="当前位置">
          <span>{currentPage.group}</span>
          <ChevronRight size={13} aria-hidden="true" />
          <strong>{currentPage.title}</strong>
        </div>
      )}
      <button type="button" className="topbar-search" onClick={onOpenSearch} aria-label="打开全局搜索">
        <Search size={16} />
        <span className="topbar-search-label">搜索终端、IP、域名或规则…</span>
        <span className="search-shortcut">
          <kbd>Ctrl</kbd>
          <kbd>K</kbd>
        </span>
      </button>

      <div className="topbar-right">
        <button
          type="button"
          className={cx('icon-button topbar-history', drawerOpen && 'is-active')}
          title="变更中心"
          aria-label="打开变更中心"
          aria-expanded={drawerOpen}
          onClick={() => setDrawerOpen(true)}
        >
          <History size={18} />
          {changeCount > 0 && <span className="topbar-count">{changeCount}</span>}
        </button>
        <button type="button" className="icon-button topbar-help" title="系统与帮助" aria-label="系统与帮助" onClick={() => navigate('/system')}>
          <CircleHelp size={18} />
        </button>
        <button
          type="button"
          className={cx('icon-button', appearanceOpen && 'is-active')}
          onClick={onOpenAppearance}
          title="外观与主题设置"
          aria-label="外观与主题设置"
          aria-expanded={appearanceOpen}
        >
          <Palette size={18} />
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
                <span className="notify-head-title">
                  <span className="notify-head-icon" aria-hidden="true"><Bell size={15} /></span>
                  <strong>通知中心</strong>
                </span>
                <span className="notify-head-count">{events.length + (pending ? 1 : 0)} 条未处理</span>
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
                      <em>请在页面顶部确认保留</em>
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
                    {security.loading ? <><Spinner size={15} /> 正在读取通知…</> : '暂无安全告警'}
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
  const { user, meta } = useAuth();
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<SearchResults | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setResults(null);
    setError(null);
    setActiveIndex(0);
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
  const containersEnabled = meta?.features?.containers !== false;
  const allowedPages = useMemo(
    () => SEARCH_PAGES.filter((page) => (!page.adminOnly || canSeeAdminPages) && (page.feature !== 'containers' || containersEnabled)),
    [canSeeAdminPages, containersEnabled],
  );
  const pages = useMemo(() => {
    if (!term) return allowedPages;
    return allowedPages.filter((page) => `${page.title} ${page.group} ${page.keywords}`.toLowerCase().includes(term));
  }, [term, allowedPages]);

  const flatTargets = useMemo(() => {
    const items: string[] = pages.map((page) => page.path);
    if (term && results) {
      for (const client of results.clients) items.push(`/clients?client=${encodeURIComponent(client.id)}`);
      for (const rule of results.rules) items.push(`/firewall?chain=${rule.chain}&highlight=${rule.id}`);
      for (const route of results.routes) items.push(`/routing?highlight=${encodeURIComponent(route.destination)}`);
      for (const flow of results.flows) items.push(`/traffic?flow=${flow.id}`);
    }
    return items;
  }, [pages, term, results]);

  useEffect(() => {
    setActiveIndex(0);
  }, [term, results]);

  useEffect(() => {
    if (!open) return;
    const container = listRef.current;
    if (!container) return;
    const el = container.querySelector<HTMLElement>(`[data-palette-index="${activeIndex}"]`);
    el?.scrollIntoView({ block: 'nearest' });
  }, [activeIndex, open]);

  const handleInputKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (flatTargets.length === 0) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActiveIndex((idx) => (idx + 1) % flatTargets.length);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActiveIndex((idx) => (idx - 1 + flatTargets.length) % flatTargets.length);
    } else if (event.key === 'Enter') {
      const target = flatTargets[activeIndex];
      if (target) {
        event.preventDefault();
        go(target);
      }
    }
  };

  const dynamicCount = results ? results.clients.length + results.rules.length + results.routes.length + results.flows.length : 0;
  let itemCursor = 0;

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
            onKeyDown={handleInputKeyDown}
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
        <div className="palette-results" ref={listRef}>
          {!term && (
            <div className="palette-section">
              <div className="palette-section-title">快速跳转</div>
              <div className="palette-grid">
                {pages.map((page) => {
                  const Icon = page.icon;
                  const idx = itemCursor++;
                  return (
                    <button
                      key={page.path}
                      type="button"
                      data-palette-index={idx}
                      className={cx('palette-page', activeIndex === idx && 'is-selected')}
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => go(page.path)}
                    >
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
                const idx = itemCursor++;
                return (
                  <button
                    key={page.path}
                    type="button"
                    data-palette-index={idx}
                    className={cx('palette-row', activeIndex === idx && 'is-selected')}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => go(page.path)}
                  >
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
              {results.clients.map((client) => {
                const idx = itemCursor++;
                return (
                  <button
                    key={client.id}
                    type="button"
                    data-palette-index={idx}
                    className={cx('palette-row', activeIndex === idx && 'is-selected')}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => go(`/clients?client=${encodeURIComponent(client.id)}`)}
                  >
                    <span className="palette-row-icon"><Users size={16} /></span>
                    <span className="palette-row-copy"><strong>{client.name}</strong><em>{client.ip}</em></span>
                    <span className={`badge badge-${client.online ? 'success' : 'neutral'}`}>{client.online ? '在线' : '离线'}</span>
                  </button>
                );
              })}
            </div>
          )}

          {term && results && results.rules.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">防火墙规则</div>
              {results.rules.map((rule) => {
                const idx = itemCursor++;
                return (
                  <button
                    key={`${rule.chain}-${rule.id}`}
                    type="button"
                    data-palette-index={idx}
                    className={cx('palette-row', activeIndex === idx && 'is-selected')}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => go(`/firewall?chain=${rule.chain}&highlight=${rule.id}`)}
                  >
                    <span className="palette-row-icon"><ShieldCheck size={16} /></span>
                    <span className="palette-row-copy"><strong>#{rule.id} · {rule.description}</strong><em>{rule.chain} · {rule.action}</em></span>
                    <ChevronRight size={14} className="palette-row-arrow" />
                  </button>
                );
              })}
            </div>
          )}

          {term && results && results.routes.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">静态路由</div>
              {results.routes.map((route) => {
                const idx = itemCursor++;
                return (
                  <button
                    key={route.destination}
                    type="button"
                    data-palette-index={idx}
                    className={cx('palette-row', activeIndex === idx && 'is-selected')}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => go(`/routing?highlight=${encodeURIComponent(route.destination)}`)}
                  >
                    <span className="palette-row-icon"><Route size={16} /></span>
                    <span className="palette-row-copy"><strong>{route.destination}</strong><em>下一跳 {route.nextHop}</em></span>
                    <ChevronRight size={14} className="palette-row-arrow" />
                  </button>
                );
              })}
            </div>
          )}

          {term && results && results.flows.length > 0 && (
            <div className="palette-section">
              <div className="palette-section-title">流量会话</div>
              {results.flows.map((flow) => {
                const idx = itemCursor++;
                return (
                  <button
                    key={flow.id}
                    type="button"
                    data-palette-index={idx}
                    className={cx('palette-row', activeIndex === idx && 'is-selected')}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => go(`/traffic?flow=${flow.id}`)}
                  >
                    <span className="palette-row-icon"><Activity size={16} /></span>
                    <span className="palette-row-copy"><strong>{flow.label}</strong><em>会话 #{flow.id} · {timeAgo(flow.ts)}</em></span>
                    <ChevronRight size={14} className="palette-row-arrow" />
                  </button>
                );
              })}
            </div>
          )}

          {term && error && <div className="palette-message">{error}</div>}
          {term && results && !loading && pages.length === 0 && dynamicCount === 0 && (
            <div className="palette-empty">
              <span><Globe2 size={24} /></span>
              <strong>没有找到与“{query.trim()}”相关的结果</strong>
              <p>试试 IP、域名、应用名、终端名或规则编号。</p>
            </div>
          )}
        </div>
        <div className="palette-footer">
          <span><kbd>↑</kbd><kbd>↓</kbd> 选择 · <kbd>Enter</kbd> 打开 · <kbd>Esc</kbd> 关闭</span>
          <span><Command size={13} /> 页面、终端、规则、路由与流量会话</span>
        </div>
      </div>
    </div>,
    document.body,
  );
}

export function AppShell() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem('vantage-sidebar-collapsed') === '1';
    } catch {
      return false;
    }
  });
  const [searchOpen, setSearchOpen] = useState(false);
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const [theme, setTheme] = useState<'light' | 'dark'>(() => (document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'));
  const location = useLocation();
  const { config: appearance } = useAppearance();

  const toggleCollapsed = useCallback(() => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('vantage-sidebar-collapsed', next ? '1' : '0');
      } catch {
        // Storage persistence is optional.
      }
      return next;
    });
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('vantage-theme', theme);
    } catch {
      // Theme persistence is optional.
    }
  }, [theme]);

  useEffect(() => {
    const onTheme = (event: Event) => {
      const next = (event as CustomEvent<'light' | 'dark'>).detail;
      if (next === 'light' || next === 'dark') setTheme(next);
    };
    window.addEventListener('vantage:theme-change', onTheme);
    return () => window.removeEventListener('vantage:theme-change', onTheme);
  }, []);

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
  const setThemeDirect = useCallback((next: 'light' | 'dark') => setTheme(next), []);

  return (
    <div className={cx('app-shell', collapsed && 'is-collapsed')}>
      <AppearanceBackdrop image={appearance.pageBackground} layer="app" />
      <Sidebar mobileOpen={mobileOpen} collapsed={collapsed} onToggleCollapse={toggleCollapsed} onClose={() => setMobileOpen(false)} />
      {mobileOpen && <div className="mobile-scrim" onClick={() => setMobileOpen(false)} aria-hidden="true" />}
      <div className="main">
        <Topbar
          onOpenMenu={() => setMobileOpen(true)}
          onOpenSearch={() => setSearchOpen(true)}
          onOpenAppearance={() => setAppearanceOpen(true)}
          appearanceOpen={appearanceOpen}
          theme={theme}
          onToggleTheme={toggleTheme}
        />
        <ChangesConfirmBanner />
        <Outlet />
      </div>
      <CommandPalette open={searchOpen} onClose={closeSearch} />
      {appearanceOpen && (
        <AppearanceDialog theme={theme} onThemeChange={setThemeDirect} onClose={() => setAppearanceOpen(false)} />
      )}
      <ChangesOverlay />
    </div>
  );
}

export function useDocumentTitle(title?: string) {
  useEffect(() => {
    document.title = title ? `${title} · Vantage` : 'Vantage · VyOS 网络控制台';
  }, [title]);
}
