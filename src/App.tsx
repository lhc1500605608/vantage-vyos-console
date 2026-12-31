import { Suspense, lazy } from 'react';
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Compass, Network, RefreshCw, ShieldCheck } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AppearanceProvider } from './context/AppearanceContext';
import { ToastProvider } from './context/ToastContext';
import { ChangesProvider } from './context/ChangesContext';
import { AppShell } from './components/AppShell';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Spinner } from './components/ui';

const LoginPage = lazy(() => import('./pages/LoginPage').then((m) => ({ default: m.LoginPage })));
const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const InterfacesPage = lazy(() => import('./pages/InterfacesPage').then((m) => ({ default: m.InterfacesPage })));
const RoutingPage = lazy(() => import('./pages/RoutingPage').then((m) => ({ default: m.RoutingPage })));
const WanPage = lazy(() => import('./pages/WanPage').then((m) => ({ default: m.WanPage })));
const NatPage = lazy(() => import('./pages/NatPage').then((m) => ({ default: m.NatPage })));
const DhcpPage = lazy(() => import('./pages/DhcpPage').then((m) => ({ default: m.DhcpPage })));
const ClientsPage = lazy(() => import('./pages/ClientsPage').then((m) => ({ default: m.ClientsPage })));
const TrafficPage = lazy(() => import('./pages/TrafficPage').then((m) => ({ default: m.TrafficPage })));
const FirewallPage = lazy(() => import('./pages/FirewallPage').then((m) => ({ default: m.FirewallPage })));
const FirewallObjectsPage = lazy(() => import('./pages/FirewallObjectsPage').then((m) => ({ default: m.FirewallObjectsPage })));
const DiagnosticsPage = lazy(() => import('./pages/DiagnosticsPage').then((m) => ({ default: m.DiagnosticsPage })));
const AppCenterPage = lazy(() => import('./pages/AppCenterPage').then((m) => ({ default: m.AppCenterPage })));
const ContainersPage = lazy(() => import('./pages/ContainersPage').then((m) => ({ default: m.ContainersPage })));
const VpnPage = lazy(() => import('./pages/VpnPage').then((m) => ({ default: m.VpnPage })));
const SecurityPage = lazy(() => import('./pages/SecurityPage').then((m) => ({ default: m.SecurityPage })));
const SystemPage = lazy(() => import('./pages/SystemPage').then((m) => ({ default: m.SystemPage })));
const SettingsPage = lazy(() => import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));
const UsersPage = lazy(() => import('./pages/UsersPage').then((m) => ({ default: m.UsersPage })));
const AccountSecurityPage = lazy(() => import('./pages/AccountSecurityPage').then((m) => ({ default: m.AccountSecurityPage })));
const SecretsPage = lazy(() => import('./pages/SecretsPage').then((m) => ({ default: m.SecretsPage })));

function RouteFallback() {
  return (
    <div className="page route-loading" role="status" aria-live="polite">
      <Spinner size={18} />
      <span>正在加载页面…</span>
    </div>
  );
}

function BootScreen({ error, onRetry }: { error?: string | null; onRetry?: () => void }) {
  return (
    <div className="boot-screen">
      <div className="boot-card">
        <span className="boot-mark brand-mark" aria-hidden="true">
          <Network size={20} strokeWidth={2.2} />
        </span>
        {error ? (
          <>
            <h1>无法连接控制台服务</h1>
            <p>{error}</p>
            <button type="button" className="btn btn-primary" onClick={onRetry}>
              <RefreshCw size={15} /> 重新连接
            </button>
          </>
        ) : (
          <>
            <h1>正在打开 Vantage</h1>
            <p>准备网络运营工作台…</p>
            <span className="boot-loader" aria-hidden="true" />
          </>
        )}
      </div>
    </div>
  );
}

function ProtectedShell() {
  const { user, loading, loadError, reload } = useAuth();
  const location = useLocation();
  if (loading) return <BootScreen />;
  if (loadError) return <BootScreen error={loadError} onRetry={() => void reload()} />;
  if (!user) {
    const from = `${location.pathname}${location.search}`;
    return <Navigate to="/login" replace state={{ from: from === '/' ? '/' : from }} />;
  }
  return (
    <ChangesProvider>
      <AppShell />
    </ChangesProvider>
  );
}

function NotFoundPage() {
  return (
    <div className="page not-found-page">
      <div className="card not-found-card">
        <span className="not-found-icon"><Compass size={34} /></span>
        <div className="eyebrow">404 · ROUTE NOT FOUND</div>
        <h1>这条路由没有下一跳</h1>
        <p>你访问的页面不存在，可能链接已经变更，或该功能尚未启用。</p>
        <Link to="/" className="btn btn-primary">
          <ShieldCheck size={15} /> 返回网络概览
        </Link>
      </div>
    </div>
  );
}

function AppRoutes() {
  const { meta } = useAuth();
  const containersEnabled = meta?.features?.containers !== false;
  return (
    <Suspense fallback={<RouteFallback />}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<ProtectedShell />}>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/interfaces" element={<InterfacesPage />} />
          <Route path="/routing" element={<RoutingPage />} />
          <Route path="/wan" element={<WanPage />} />
          <Route path="/nat" element={<NatPage />} />
          <Route path="/dhcp" element={<DhcpPage />} />
          <Route path="/clients" element={<ClientsPage />} />
          <Route path="/traffic" element={<TrafficPage />} />
          <Route path="/firewall" element={<FirewallPage />} />
          <Route path="/firewall/objects" element={<FirewallObjectsPage />} />
          {containersEnabled && <Route path="/apps" element={<AppCenterPage />} />}
          {containersEnabled && <Route path="/containers" element={<ContainersPage />} />}
          <Route path="/vpn" element={<VpnPage />} />
          <Route path="/diagnostics" element={<DiagnosticsPage />} />
          <Route path="/security" element={<SecurityPage />} />
          <Route path="/system" element={<SystemPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/admin/users" element={<UsersPage />} />
          <Route path="/account/security" element={<AccountSecurityPage />} />
          <Route path="/admin/secrets" element={<SecretsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </Suspense>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <AppearanceProvider>
            <ErrorBoundary>
              <AppRoutes />
            </ErrorBoundary>
          </AppearanceProvider>
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
